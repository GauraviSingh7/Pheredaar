"""
Which route a finding takes, and who is allowed to decide it.

The spec's first rule is that detection is 100% deterministic and the LLM
never decides whether something is a vulnerability. Routing is where that rule
is either kept or quietly broken, so it is worth being precise about what is
actually a decision here.

Three of the four routes are **not decisions at all** -- they follow from which
scanner reported the finding:

    semgrep  -> patch    (code, fixable by editing it)
    gitleaks -> secret   (a key in git history is already compromised)
    trivy    -> bump     (a version bump computed from the advisory)

A model is never asked to choose between them, and an earlier docstring in
this project calling the route "the LLM's only structural decision" was wrong.
The model's only structural say is `drop`, and even that is bounded: dropping
suppresses *work*, never *visibility*. `report` always runs and lists dropped
findings, so a false positive the model drops is still in front of the human.
That is what keeps rule one meaningful rather than decorative.
"""

from __future__ import annotations

import pytest

from shipcheck.models import Route, Source, Status, make_finding
from shipcheck.routing import (
    UnroutableFinding,
    assign_base_routes,
    base_route,
    is_droppable,
)


def finding(source: Source, **kw):
    defaults = {
        "rule": "some.rule",
        "path": "app.py",
        "line": 10,
        "severity": "high",
        "snippet": "x = 1",
    }
    defaults.update(kw)
    return make_finding(source=source, **defaults)


# ── the route follows the scanner, deterministically ────────────────────────


@pytest.mark.parametrize(
    "source,expected",
    [
        (Source.SEMGREP, Route.PATCH),
        (Source.GITLEAKS, Route.SECRET),
        (Source.TRIVY, Route.BUMP),
    ],
)
def test_the_scanner_determines_the_route(source, expected):
    assert base_route(finding(source)) is expected


def test_every_source_has_a_route():
    """Exhaustive on purpose.

    A scanner added later must fail here rather than fall through to a
    default. A wrong default would be silent: a secret routed to `patch`
    would get a model asked to edit a leaked key out of the working tree,
    which does nothing about the copy already in git history.
    """
    for source in Source:
        assert base_route(finding(source)) in {Route.PATCH, Route.SECRET, Route.BUMP}


def test_the_deterministic_route_is_never_drop():
    """`drop` is a judgement, so it can never come from this function."""
    for source in Source:
        assert base_route(finding(source)) is not Route.DROP


# ── merged findings take the most conservative route ────────────────────────


def test_a_finding_reported_by_several_scanners_routes_by_the_safest():
    """
    Dedupe already keeps the most conservative `source`, but routing does not
    rely on that. Two independent checks of one invariant is the point: if a
    key is reported by both Gitleaks and Semgrep, routing it to `patch` would
    hand a secret to the fix loop.
    """
    merged = finding(Source.SEMGREP, sources=(Source.SEMGREP, Source.GITLEAKS))
    assert base_route(merged) is Route.SECRET


def test_semgrep_and_trivy_together_route_to_bump():
    merged = finding(Source.SEMGREP, sources=(Source.SEMGREP, Source.TRIVY))
    assert base_route(merged) is Route.BUMP


def test_sources_is_optional_and_source_alone_is_enough():
    assert base_route(finding(Source.TRIVY)) is Route.BUMP


def test_an_unknown_source_is_refused_not_guessed():
    broken = dict(finding(Source.SEMGREP))
    broken["source"] = "nessus"  # type: ignore[typeddict-item]
    with pytest.raises(UnroutableFinding, match="nessus"):
        base_route(broken)  # type: ignore[arg-type]


def test_a_finding_with_no_source_at_all_is_refused():
    broken = dict(finding(Source.SEMGREP))
    del broken["source"]
    with pytest.raises(UnroutableFinding):
        base_route(broken)  # type: ignore[arg-type]


# ── what triage is allowed to drop ──────────────────────────────────────────


def test_a_secret_can_never_be_dropped():
    """
    The spec is absolute: a secret is never patched, and it is never dismissed
    either. Gitleaks reporting a key means the key is in the repository. A
    model deciding that looks like a test fixture is a model deciding not to
    tell anyone about a live credential, and it is wrong far more cheaply than
    a human is.
    """
    assert is_droppable(finding(Source.GITLEAKS)) is False


def test_a_dependency_finding_can_never_be_dropped():
    """A CVE in a pinned dependency is a fact from an advisory database, not a
    judgement call. There is nothing for a model to second-guess."""
    assert is_droppable(finding(Source.TRIVY)) is False


def test_only_code_findings_are_droppable():
    """Semgrep is the one scanner whose output is genuinely noisy -- Phase 1
    measured 24.5% precision -- so it is the only place triage can help."""
    assert is_droppable(finding(Source.SEMGREP)) is True


def test_a_merged_secret_is_not_droppable_even_when_source_says_semgrep():
    merged = finding(Source.SEMGREP, sources=(Source.SEMGREP, Source.GITLEAKS))
    assert is_droppable(merged) is False


# ── assigning routes across a batch ─────────────────────────────────────────


def test_assign_base_routes_sets_a_route_on_every_finding():
    findings = [finding(s) for s in Source]
    routed = assign_base_routes(findings)
    assert all("route" in f for f in routed)
    assert len(routed) == len(findings)


def test_assign_base_routes_does_not_mutate_its_input():
    """Nodes return new state rather than editing it, so a replayed node
    cannot compound its own effects."""
    original = finding(Source.SEMGREP)
    assign_base_routes([original])
    assert "route" not in original


def test_assign_base_routes_leaves_status_untouched():
    routed = assign_base_routes([finding(Source.SEMGREP)])
    assert routed[0]["status"] is Status.SCANNED


def test_assign_base_routes_is_order_independent():
    findings = [finding(s, line=i + 1) for i, s in enumerate(Source)]
    forward = {f["id"]: f["route"] for f in assign_base_routes(findings)}
    backward = {f["id"]: f["route"] for f in assign_base_routes(list(reversed(findings)))}
    assert forward == backward


def test_importing_routing_loads_no_language_model_code():
    """
    The structural point of this whole module, asserted rather than asserted
    about: importing `shipcheck.routing` must not pull in any LLM library.

    If it cannot import one, there is no code path by which a prompt -- or
    anything injected into one -- could influence which route a finding takes.
    A subprocess is needed because the rest of this test session has langchain
    loaded already, so checking `sys.modules` in-process would prove nothing.
    """
    import subprocess
    import sys

    probe = (
        "import sys; import shipcheck.routing; "
        "bad = sorted(m for m in sys.modules "
        "if m.split('.')[0] in {'langchain', 'langchain_core', "
        "'langchain_google_genai', 'langgraph'}); "
        "print(','.join(bad))"
    )
    completed = subprocess.run(
        [sys.executable, "-c", probe], capture_output=True, timeout=120, check=True
    )
    loaded = completed.stdout.decode().strip()
    assert loaded == "", f"routing pulled in model code: {loaded}"
