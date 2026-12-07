"""
Measuring what triage is worth.

Phase 1 established the baseline: 24.5% precision on the raw scanners. The
only claim Phase 2 gets to make is the difference triage makes to that, and
this is where the difference is computed.

The measurement has one property that matters more than the rest: **a true
positive that triage drops must show up as a lost finding, not as improved
precision.** Scoring only the kept findings against only the kept labels would
be a way of marking your own homework -- drop everything you got wrong and
precision goes to 100%. So the after-triage scorecard is the kept findings
against *all* the labels, which turns a wrongly dropped finding into a false
negative and pushes recall down. Precision can only improve by dropping things
that were genuinely noise.
"""

from __future__ import annotations

import json

from shipcheck.eval.loader import CorpusRepo, ExpectedFinding
from shipcheck.eval.run import run_eval
from shipcheck.llm.client import ScriptedChatModel
from shipcheck.llm.ledger import Ledger
from shipcheck.models import Severity, Source, make_finding
from shipcheck.scanners.base import ScanResult


def expected(line: int, repo_id: str = "label") -> ExpectedFinding:
    return ExpectedFinding(
        id=repo_id,
        kind="sql-injection",
        path="app.py",
        line=line,
        severity=Severity.HIGH,
        source=Source.SEMGREP,
        snippet="x",
    )


def finding(line: int, rule: str = "r"):
    return make_finding(
        source=Source.SEMGREP,
        rule=rule,
        path="app.py",
        line=line,
        severity="high",
        snippet=f"line {line}",
    )


class StubSuite:
    def __init__(self, findings):
        self._findings = findings

    def scan(self, repo):
        return {Source.SEMGREP: ScanResult(findings=tuple(self._findings), errors=())}


def repo(tmp_path, labels) -> CorpusRepo:
    root = tmp_path / "demo"
    root.mkdir(exist_ok=True)
    (root / "app.py").write_text("x = 1\n", encoding="utf-8")
    return CorpusRepo(name="demo", root=root, description="", expected=tuple(labels))


def verdict(is_true_positive, confidence="high", reason="r"):
    return json.dumps(
        {"is_true_positive": is_true_positive, "confidence": confidence, "reason": reason}
    )


# ── without a model, nothing changes ────────────────────────────────────────


def test_without_a_model_there_is_no_triage_scorecard(tmp_path):
    """Phase 1 behaviour has to keep working unchanged: the harness is still
    the thing that produces the baseline."""
    report = run_eval([repo(tmp_path, [expected(10)])], StubSuite([finding(10)]))
    assert report.repos[0].triaged_tolerant is None
    assert report.triaged_tolerant_total is None


# ── the lift ────────────────────────────────────────────────────────────────


def test_dropping_a_false_positive_raises_precision(tmp_path):
    """
    One labelled finding, one spurious one. Triage drops the spurious one, so
    precision goes from one-in-two to one-in-one and recall is untouched.
    """
    model = ScriptedChatModel([verdict(True), verdict(False)])
    report = run_eval(
        [repo(tmp_path, [expected(10)])],
        StubSuite([finding(10), finding(99, rule="noise")]),
        triage_model=model,
        ledger=Ledger(),
    )

    before = report.repos[0].tolerant
    after = report.repos[0].triaged_tolerant
    assert before.precision == 0.5
    assert after is not None and after.precision == 1.0
    assert after.recall == before.recall == 1.0


def test_dropping_a_true_positive_costs_recall(tmp_path):
    """
    The test that stops this measurement from being self-congratulatory.

    Triage drops the one real finding. Scoring the kept findings against the
    kept labels would report perfect precision on an empty set; scoring
    against all the labels reports the miss, which is what happened.
    """
    model = ScriptedChatModel([verdict(False, "high", "wrongly dismissed")])
    report = run_eval(
        [repo(tmp_path, [expected(10)])],
        StubSuite([finding(10)]),
        triage_model=model,
        ledger=Ledger(),
    )

    after = report.repos[0].triaged_tolerant
    assert after is not None
    assert after.recall == 0.0, "a dropped true positive did not cost recall"
    assert after.false_negatives == 1


def test_dropping_everything_does_not_produce_perfect_precision(tmp_path):
    """The degenerate reward hack, asserted against directly."""
    model = ScriptedChatModel([verdict(False), verdict(False)])
    report = run_eval(
        [repo(tmp_path, [expected(10)])],
        StubSuite([finding(10), finding(99)]),
        triage_model=model,
        ledger=Ledger(),
    )
    after = report.repos[0].triaged_tolerant
    assert after is not None
    assert after.recall == 0.0
    assert after.precision is None, "precision on an empty set must be undefined, not 100%"


def test_the_number_of_drops_is_recorded(tmp_path):
    model = ScriptedChatModel([verdict(True), verdict(False)])
    report = run_eval(
        [repo(tmp_path, [expected(10)])],
        StubSuite([finding(10), finding(99)]),
        triage_model=model,
        ledger=Ledger(),
    )
    assert report.repos[0].dropped == 1


def test_strict_scoring_is_triaged_too(tmp_path):
    model = ScriptedChatModel([verdict(True), verdict(False)])
    report = run_eval(
        [repo(tmp_path, [expected(10)])],
        StubSuite([finding(10), finding(99)]),
        triage_model=model,
        ledger=Ledger(),
    )
    assert report.repos[0].triaged_strict is not None


def test_totals_are_aggregated_across_repos(tmp_path):
    model = ScriptedChatModel([verdict(True), verdict(False)])
    report = run_eval(
        [repo(tmp_path, [expected(10)])],
        StubSuite([finding(10), finding(99)]),
        triage_model=model,
        ledger=Ledger(),
    )
    assert report.triaged_tolerant_total is not None
    assert report.triaged_tolerant_total.true_positives == 1


# ── bookkeeping the report needs ────────────────────────────────────────────


def test_tokens_are_attributed_to_the_repo(tmp_path):
    ledger = Ledger()
    run_eval(
        [repo(tmp_path, [expected(10)])],
        StubSuite([finding(10)]),
        triage_model=ScriptedChatModel([verdict(True)]),
        ledger=ledger,
    )
    assert ledger.calls == 1


def test_a_secret_finding_costs_no_calls_in_the_eval(tmp_path):
    """End-to-end version of the rule: the harness must not spend tokens on
    findings that are never sent to a model."""
    secret = make_finding(
        source=Source.GITLEAKS,
        rule="generic-api-key",
        path="app.py",
        line=3,
        severity="critical",
        snippet="generic-api-key:redacted-abc",
    )
    model = ScriptedChatModel([])  # raises if called
    run_eval(
        [repo(tmp_path, [])],
        StubSuite([secret]),
        triage_model=model,
        ledger=Ledger(),
    )
    assert model.call_count == 0
