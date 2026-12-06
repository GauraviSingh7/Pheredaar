"""
Dedupe runs BEFORE any tokens are spent. That is the whole point: paying an LLM
twice to triage the same problem is pure waste, and it also double-counts in
every eval number.

Two decisions the tests pin down:

* **Cross-scanner collisions keep the most conservative route.** A hardcoded
  key can be reported by both Gitleaks and Semgrep. If Semgrep's record won,
  the finding would route to `patch` and ShipCheck would try to delete the key
  from the working tree — which does nothing, because a key in git history is
  already compromised. So Gitleaks wins, and the finding routes to `secret`.
* **The surviving record keeps the highest severity reported.** Downgrading
  because the second scanner was less alarmed would be the wrong direction.
"""

import random

import pytest

from shipcheck.dedupe import dedupe
from shipcheck.models import Severity, Source, make_finding

SNIPPET = 'cur.execute("SELECT * FROM t WHERE id=" + uid)'


def f(
    rule="py.sqli",
    path="src/app.py",
    line=23,
    source=Source.SEMGREP,
    severity=Severity.HIGH,
    snippet=SNIPPET,
):
    return make_finding(
        source=source, rule=rule, path=path, line=line, severity=severity, snippet=snippet
    )


# ── collapsing ──────────────────────────────────────────────────────────────


def test_identical_findings_collapse_to_one():
    result = dedupe([f(), f()])
    assert len(result.findings) == 1
    assert result.collapsed == 1


def test_a_three_way_duplicate_collapses_to_one():
    result = dedupe([f(), f(), f()])
    assert len(result.findings) == 1
    assert result.collapsed == 2


def test_nothing_to_collapse_reports_zero():
    result = dedupe([f(), f(line=99)])
    assert len(result.findings) == 2
    assert result.collapsed == 0


def test_an_empty_input_is_empty():
    result = dedupe([])
    assert result.findings == ()
    assert result.collapsed == 0


# ── what must NOT collapse ──────────────────────────────────────────────────


def test_different_rules_at_the_same_location_both_survive():
    result = dedupe([f(rule="py.sqli"), f(rule="py.tainted-sql-string")])
    assert len(result.findings) == 2


def test_the_same_rule_on_different_lines_both_survive():
    assert len(dedupe([f(line=23), f(line=24)]).findings) == 2


def test_the_same_rule_in_different_files_both_survive():
    assert len(dedupe([f(path="src/a.py"), f(path="src/b.py")]).findings) == 2


# ── the surviving record ────────────────────────────────────────────────────


def test_a_lone_finding_records_its_single_source():
    assert dedupe([f()]).findings[0]["sources"] == (Source.SEMGREP,)


def test_the_survivor_lists_every_scanner_that_reported_it():
    result = dedupe([f(source=Source.SEMGREP), f(source=Source.GITLEAKS)])
    assert result.findings[0]["sources"] == (Source.GITLEAKS, Source.SEMGREP)


def test_the_most_conservative_source_becomes_the_primary():
    # Gitleaks wins over Semgrep, so the finding routes to `secret` and is
    # never patched. Deleting a committed key from the working tree does not
    # un-compromise it.
    for order in (
        [f(source=Source.SEMGREP), f(source=Source.GITLEAKS)],
        [f(source=Source.GITLEAKS), f(source=Source.SEMGREP)],
    ):
        assert dedupe(order).findings[0]["source"] == Source.GITLEAKS


def test_trivy_outranks_semgrep_but_not_gitleaks():
    assert (
        dedupe([f(source=Source.SEMGREP), f(source=Source.TRIVY)]).findings[0]["source"]
        == Source.TRIVY
    )
    assert (
        dedupe([f(source=Source.TRIVY), f(source=Source.GITLEAKS)]).findings[0]["source"]
        == Source.GITLEAKS
    )


def test_the_highest_severity_reported_survives():
    result = dedupe([f(severity=Severity.LOW), f(severity=Severity.CRITICAL)])
    assert result.findings[0]["severity"] == Severity.CRITICAL


def test_severity_is_not_downgraded_by_a_later_duplicate():
    result = dedupe([f(severity=Severity.CRITICAL), f(severity=Severity.INFO)])
    assert result.findings[0]["severity"] == Severity.CRITICAL


def test_other_fields_are_preserved():
    survivor = dedupe([f(), f()]).findings[0]
    assert survivor["rule"] == "py.sqli"
    assert survivor["path"] == "src/app.py"
    assert survivor["line"] == 23
    assert survivor["snippet"] == SNIPPET
    assert survivor["id"] == f()["id"]


# ── determinism ─────────────────────────────────────────────────────────────


def test_input_order_does_not_change_the_output():
    findings = [
        f(path="src/z.py"),
        f(path="src/a.py", line=5),
        f(rule="py.other"),
        f(source=Source.GITLEAKS),
        f(path="src/a.py", line=5),
    ]
    baseline = dedupe(findings)

    for seed in range(8):
        shuffled = findings[:]
        random.Random(seed).shuffle(shuffled)
        assert dedupe(shuffled) == baseline


def test_output_is_sorted_by_location():
    result = dedupe([f(path="src/z.py"), f(path="src/a.py"), f(path="src/m.py")])
    assert [x["path"] for x in result.findings] == ["src/a.py", "src/m.py", "src/z.py"]


def test_lines_sort_numerically_not_lexically():
    result = dedupe([f(line=100), f(line=9), f(line=20)])
    assert [x["line"] for x in result.findings] == [9, 20, 100]


# ── it must not cost anything ───────────────────────────────────────────────


def test_dedupe_spends_nothing(monkeypatch):
    """The entire reason dedupe comes before triage."""
    import socket
    import subprocess

    def explode(*a, **k):  # pragma: no cover - must never be reached
        raise AssertionError("dedupe must make no network or subprocess calls")

    monkeypatch.setattr(socket, "socket", explode)
    monkeypatch.setattr(subprocess, "run", explode)
    assert dedupe([f(), f()]).collapsed == 1


def test_dedupe_does_not_mutate_its_input():
    original = f()
    before = dict(original)
    dedupe([original, f()])
    assert dict(original) == before


@pytest.mark.parametrize("severity", list(Severity))
def test_every_severity_has_a_rank(severity):
    from shipcheck.models import SEVERITY_RANK

    assert severity in SEVERITY_RANK
