"""
The matching rule, which is where a benchmark quietly starts flattering itself.

Three choices are pinned here deliberately:

* **Matching is bipartite.** If a scanner reports five findings on one labelled
  line, that is one true positive and four false positives — not five true
  positives. Getting this wrong is the single easiest way to publish a
  precision number that is nonsense.
* **Strict and tolerant are both reported.** A line tolerance makes matching
  fair (scanners attribute a multi-line statement differently) but a generous
  tolerance also hides misses. Reporting exact-line numbers alongside keeps the
  tolerance honest.
* **Dependency findings match on package, never on line.** Trivy reports a
  vulnerable package; requirements.txt line attribution is unreliable.
"""

import pytest

from shipcheck.eval.loader import ExpectedFinding
from shipcheck.eval.metrics import aggregate, score_repo
from shipcheck.models import Severity, Source, make_finding


def label(
    id="sqli-1",
    kind="sql-injection",
    path="app.py",
    line=17,
    source=Source.SEMGREP,
    package=None,
):
    return ExpectedFinding(
        id=id,
        kind=kind,
        path=path,
        line=line,
        severity=Severity.HIGH,
        source=source,
        snippet="x",
        package=package,
    )


def finding(rule="py.sqli", path="app.py", line=17, source=Source.SEMGREP, **extra):
    return make_finding(
        source=source,
        rule=rule,
        path=path,
        line=line,
        severity=Severity.HIGH,
        snippet=f"snippet-{rule}-{path}-{line}",
        **extra,
    )


def card(expected, findings, tolerance=3, **kw):
    return score_repo(expected, findings, line_tolerance=tolerance, **kw)


# ── location matching ───────────────────────────────────────────────────────


def test_an_exact_line_match_is_a_true_positive():
    result = card([label(line=17)], [finding(line=17)])
    assert (result.true_positives, result.false_positives, result.false_negatives) == (1, 0, 0)


@pytest.mark.parametrize("offset", [-3, -1, 1, 3])
def test_a_match_within_tolerance_counts(offset):
    result = card([label(line=17)], [finding(line=17 + offset)])
    assert result.true_positives == 1


@pytest.mark.parametrize("offset", [-4, 4, 20])
def test_a_match_outside_tolerance_does_not_count(offset):
    result = card([label(line=17)], [finding(line=17 + offset)])
    assert (result.true_positives, result.false_positives, result.false_negatives) == (0, 1, 1)


def test_zero_tolerance_requires_the_exact_line():
    assert card([label(line=17)], [finding(line=18)], tolerance=0).true_positives == 0
    assert card([label(line=17)], [finding(line=17)], tolerance=0).true_positives == 1


def test_a_finding_in_another_file_never_matches():
    result = card([label(path="app.py")], [finding(path="other.py")])
    assert result.true_positives == 0
    assert result.false_positives == 1
    assert result.false_negatives == 1


# ── the bookkeeping that is easy to get wrong ───────────────────────────────


def test_an_unlabelled_finding_is_a_false_positive():
    result = card([], [finding()])
    assert (result.true_positives, result.false_positives, result.false_negatives) == (0, 1, 0)


def test_a_label_nobody_found_is_a_false_negative():
    result = card([label()], [])
    assert (result.true_positives, result.false_positives, result.false_negatives) == (0, 0, 1)


def test_five_findings_on_one_labelled_line_are_one_hit_and_four_misses():
    findings = [finding(rule=f"rule-{n}", line=17) for n in range(5)]
    result = card([label(line=17)], findings)
    assert result.true_positives == 1
    assert result.false_positives == 4


def test_one_finding_cannot_satisfy_two_labels():
    result = card([label(id="a", line=17), label(id="b", line=18)], [finding(line=17)])
    assert result.true_positives == 1
    assert result.false_negatives == 1


def test_the_closest_finding_wins():
    result = card([label(line=17)], [finding(rule="far", line=20), finding(rule="near", line=17)])
    matched_findings = {fid for _, fid in result.matched}
    assert finding(rule="near", line=17)["id"] in matched_findings


def test_matching_is_recorded_for_auditing():
    result = card([label(id="sqli-1", line=17)], [finding(line=17)])
    assert result.matched == ((("sqli-1"), finding(line=17)["id"]),)


# ── the clean repo ──────────────────────────────────────────────────────────


def test_every_finding_against_a_clean_repo_is_a_false_positive():
    result = card([], [finding(line=1), finding(line=2), finding(line=3)])
    assert result.false_positives == 3
    assert result.precision == 0.0


def test_a_clean_repo_with_no_findings_has_undefined_precision_not_zero():
    # Nothing was reported, so there is no precision to report. Printing 0.0
    # would claim every prediction was wrong; printing 1.0 would claim credit
    # for predicting nothing.
    result = card([], [])
    assert result.precision is None
    assert result.recall is None


def test_recall_is_undefined_when_there_is_nothing_to_find():
    assert card([], [finding()]).recall is None


# ── dependency findings ─────────────────────────────────────────────────────


def test_a_dependency_finding_matches_on_package_not_line():
    result = card(
        [
            label(
                id="dep",
                kind="vulnerable-dependency",
                path="requirements.txt",
                line=1,
                source=Source.TRIVY,
                package="Jinja2",
            )
        ],
        [
            finding(
                rule="CVE-2019-10906",
                path="requirements.txt",
                line=999,
                source=Source.TRIVY,
                package="Jinja2",
            )
        ],
    )
    assert result.true_positives == 1


def test_dependency_package_matching_ignores_case():
    result = card(
        [label(id="dep", path="requirements.txt", source=Source.TRIVY, package="PyYAML")],
        [finding(path="requirements.txt", source=Source.TRIVY, package="pyyaml")],
    )
    assert result.true_positives == 1


def test_the_wrong_package_is_a_false_positive():
    result = card(
        [label(id="dep", path="requirements.txt", source=Source.TRIVY, package="Jinja2")],
        [finding(path="requirements.txt", source=Source.TRIVY, package="requests")],
    )
    assert result.true_positives == 0
    assert result.false_positives == 1
    assert result.false_negatives == 1


def test_two_advisories_for_one_package_are_one_hit_and_one_extra():
    label_one = label(id="dep", path="requirements.txt", source=Source.TRIVY, package="Jinja2")
    findings = [
        finding(rule="CVE-1", path="requirements.txt", source=Source.TRIVY, package="Jinja2"),
        finding(rule="CVE-2", path="requirements.txt", source=Source.TRIVY, package="Jinja2"),
    ]
    result = card([label_one], findings)
    assert (result.true_positives, result.false_positives) == (1, 1)


# ── optional rule-family tightening ─────────────────────────────────────────


def test_without_a_rule_family_map_only_location_is_required():
    # Honest default: we cannot map an arbitrary scanner rule id to a family
    # without a hand-maintained table, so Phase 1 matches on location and the
    # report says so.
    assert (
        card([label(kind="sql-injection")], [finding(rule="py.unused-variable")]).true_positives
        == 1
    )


def test_with_a_rule_family_map_the_family_must_agree():
    families = {"py.unused-variable": "dead-code", "py.sqli": "sql-injection"}
    assert (
        card(
            [label(kind="sql-injection")],
            [finding(rule="py.unused-variable")],
            rule_families=families,
        ).true_positives
        == 0
    )
    assert (
        card(
            [label(kind="sql-injection")],
            [finding(rule="py.sqli")],
            rule_families=families,
        ).true_positives
        == 1
    )


def test_an_unmapped_rule_is_not_credited_when_a_map_is_supplied():
    assert (
        card(
            [label(kind="sql-injection")],
            [finding(rule="py.never-heard-of-it")],
            rule_families={"py.sqli": "sql-injection"},
        ).true_positives
        == 0
    )


# ── arithmetic ──────────────────────────────────────────────────────────────


def test_precision_and_recall_arithmetic():
    labels = [label(id=f"L{n}", line=n * 10) for n in range(1, 5)]
    findings = [finding(line=10), finding(line=20), finding(rule="noise", line=500)]
    result = card(labels, findings)

    assert (result.true_positives, result.false_positives, result.false_negatives) == (2, 1, 2)
    assert result.precision == pytest.approx(2 / 3)
    assert result.recall == pytest.approx(0.5)


# ── determinism and aggregation ─────────────────────────────────────────────


def test_finding_order_does_not_change_the_numbers():
    labels = [label(id="a", line=10), label(id="b", line=50)]
    findings = [finding(line=10), finding(rule="x", line=50), finding(rule="y", line=900)]
    baseline = card(labels, findings)
    assert card(labels, list(reversed(findings))) == baseline


def test_aggregate_sums_across_repos():
    total = aggregate(
        [
            card([label(line=17)], [finding(line=17)]),
            card([], [finding(line=1)]),
            card([label(id="z", line=5)], []),
        ]
    )
    assert (total.true_positives, total.false_positives, total.false_negatives) == (1, 1, 1)
    assert total.precision == pytest.approx(0.5)
    assert total.recall == pytest.approx(0.5)


def test_aggregating_nothing_is_undefined_not_zero():
    total = aggregate([])
    assert total.precision is None and total.recall is None
