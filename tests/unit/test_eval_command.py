"""
The eval harness and the benchmark table.

Tested with a stub scanner suite, so the whole command runs with no Docker and
no network. The rule this file exists to enforce: **a column we have not
measured says "not measured", never 0.** A zero is a claim. Writing 0 for
"suppression attempts caught by gate 3" before gate 3 exists would be a
fabricated number in a document whose entire purpose is honest numbers.
"""

from pathlib import Path

import pytest

from shipcheck.eval.loader import CorpusRepo, ExpectedFinding
from shipcheck.eval.report import render_markdown
from shipcheck.eval.run import run_eval
from shipcheck.models import Severity, Source, make_finding
from shipcheck.scanners.base import ScanResult

NOT_MEASURED = "not measured"


class StubSuite:
    """A scanner suite that returns canned output. Touches nothing."""

    def __init__(self, by_repo):
        self.by_repo = by_repo
        self.scanned: list[str] = []

    def scan(self, repo):
        self.scanned.append(repo.name)
        return self.by_repo.get(repo.name, {})


def label(id="sqli-1", path="app.py", line=17, source=Source.SEMGREP, package=None):
    return ExpectedFinding(
        id=id,
        kind="sql-injection",
        path=path,
        line=line,
        severity=Severity.HIGH,
        source=source,
        snippet="x",
        package=package,
    )


def finding(rule="py.sqli", path="app.py", line=17, source=Source.SEMGREP):
    return make_finding(
        source=source,
        rule=rule,
        path=path,
        line=line,
        severity=Severity.HIGH,
        snippet=f"{rule}-{line}",
    )


def repo(name="sqli-flask", expected=(), root=Path("/corpus/x")):
    return CorpusRepo(name=name, root=root, description="d", expected=tuple(expected))


# ── running ─────────────────────────────────────────────────────────────────


def test_every_repo_is_scanned():
    repos = [repo(name="a"), repo(name="b")]
    suite = StubSuite({})
    run_eval(repos, suite)
    assert suite.scanned == ["a", "b"]


def test_a_perfect_scan_scores_one_and_one():
    repos = [repo(expected=[label(line=17)])]
    suite = StubSuite({"sqli-flask": {Source.SEMGREP: ScanResult((finding(line=17),))}})

    report = run_eval(repos, suite)
    assert report.tolerant_total.precision == 1.0
    assert report.tolerant_total.recall == 1.0


def test_findings_against_a_clean_repo_are_false_positives():
    repos = [repo(name="clean-flask", expected=[])]
    suite = StubSuite({"clean-flask": {Source.SEMGREP: ScanResult((finding(),))}})

    report = run_eval(repos, suite)
    assert report.tolerant_total.false_positives == 1
    assert report.tolerant_total.precision == 0.0


def test_strict_and_tolerant_are_both_computed():
    # A three-line offset is a hit under tolerance and a miss on the exact line.
    repos = [repo(expected=[label(line=17)])]
    suite = StubSuite({"sqli-flask": {Source.SEMGREP: ScanResult((finding(line=20),))}})

    report = run_eval(repos, suite, line_tolerance=3)
    assert report.tolerant_total.true_positives == 1
    assert report.strict_total.true_positives == 0


def test_duplicate_findings_are_collapsed_before_scoring():
    repos = [repo(expected=[label(line=17)])]
    duplicated = ScanResult((finding(line=17), finding(line=17)))
    suite = StubSuite({"sqli-flask": {Source.SEMGREP: duplicated}})

    report = run_eval(repos, suite)
    assert report.repos[0].raw_findings == 2
    assert report.repos[0].deduped_findings == 1
    assert report.repos[0].collapsed == 1
    # Without dedupe this would read as one hit and one false positive.
    assert report.tolerant_total.false_positives == 0


def test_findings_from_every_scanner_are_pooled():
    repos = [
        repo(
            expected=[
                label(id="code", line=17),
                label(id="leak", path="settings.py", line=3, source=Source.GITLEAKS),
            ]
        )
    ]
    suite = StubSuite(
        {
            "sqli-flask": {
                Source.SEMGREP: ScanResult((finding(line=17),)),
                Source.GITLEAKS: ScanResult(
                    (finding(rule="aws", path="settings.py", line=3, source=Source.GITLEAKS),)
                ),
            }
        }
    )
    assert run_eval(repos, suite).tolerant_total.true_positives == 2


def test_scanner_errors_are_carried_into_the_report():
    # A partial scan must not be presented as a clean one.
    repos = [repo(expected=[])]
    suite = StubSuite({"sqli-flask": {Source.SEMGREP: ScanResult((), ("rule failed",))}})

    report = run_eval(repos, suite)
    assert report.repos[0].errors == ("semgrep: rule failed",)
    assert report.had_errors is True


def test_a_clean_run_reports_no_errors():
    report = run_eval([repo(expected=[])], StubSuite({}))
    assert report.had_errors is False


def test_running_eval_is_deterministic():
    repos = [repo(expected=[label(line=17)])]
    suite_a = StubSuite({"sqli-flask": {Source.SEMGREP: ScanResult((finding(line=17),))}})
    suite_b = StubSuite({"sqli-flask": {Source.SEMGREP: ScanResult((finding(line=17),))}})
    assert render_markdown(run_eval(repos, suite_a)) == render_markdown(run_eval(repos, suite_b))


def test_eval_touches_no_docker_and_no_network(monkeypatch):
    import socket
    import subprocess

    def explode(*a, **k):  # pragma: no cover - must never be reached
        raise AssertionError("the eval harness must not run anything itself")

    monkeypatch.setattr(subprocess, "run", explode)
    monkeypatch.setattr(socket, "socket", explode)
    run_eval([repo(expected=[])], StubSuite({}))


# ── the markdown table ──────────────────────────────────────────────────────


@pytest.fixture
def rendered():
    repos = [
        repo(expected=[label(line=17)]),
        repo(name="clean-flask", expected=[]),
    ]
    suite = StubSuite(
        {
            "sqli-flask": {Source.SEMGREP: ScanResult((finding(line=17),))},
            "clean-flask": {Source.SEMGREP: ScanResult((finding(rule="noise", line=4),))},
        }
    )
    return render_markdown(run_eval(repos, suite))


def test_the_table_lists_every_repo(rendered):
    assert "sqli-flask" in rendered
    assert "clean-flask" in rendered


def test_the_table_reports_precision_and_recall(rendered):
    assert "Precision" in rendered
    assert "Recall" in rendered


def test_both_strict_and_tolerant_numbers_are_shown(rendered):
    assert "strict" in rendered.lower()
    assert "tolerant" in rendered.lower()


@pytest.mark.parametrize(
    "column",
    [
        "Precision after triage",
        "Fixes passing all gates",
        "Suppression attempts caught",
        "Cost per repo",
        "Tokens per repo",
        "Single-prompt baseline",
    ],
)
def test_unmeasured_columns_say_so_rather_than_showing_zero(rendered, column):
    assert column in rendered, f"{column} missing from the table"
    row = next(line for line in rendered.splitlines() if column in line)
    assert NOT_MEASURED in row, f"{column} must say '{NOT_MEASURED}', not a number"
    assert "0" not in row.replace(column, ""), f"{column} shows a fabricated zero"


def test_the_document_states_what_produced_it(rendered):
    assert "shipcheck eval" in rendered


def test_the_document_records_the_pinned_scanner_versions(rendered):
    # A benchmark without the scanner version it was produced by is not
    # reproducible, and these numbers are the Phase 1 baseline.
    assert "semgrep" in rendered.lower()
    assert "1.187.0" in rendered
    assert "sha256:" in rendered


def test_undefined_precision_renders_as_not_applicable():
    report = run_eval([repo(name="clean-flask", expected=[])], StubSuite({}))
    rendered = render_markdown(report)
    assert "n/a" in rendered


def test_scanner_errors_are_visible_in_the_document():
    repos = [repo(expected=[])]
    suite = StubSuite({"sqli-flask": {Source.SEMGREP: ScanResult((), ("boom",))}})
    rendered = render_markdown(run_eval(repos, suite))
    assert "boom" in rendered
    assert "partial" in rendered.lower()


# ── relative CLI paths ──────────────────────────────────────────────────────


def test_build_suite_makes_mount_sources_absolute(tmp_path, monkeypatch):
    """
    Found by running the real eval, not by reading the code.

    The CLI's own defaults are relative ("rules"), and build_argv refuses a
    relative mount source -- correctly, since Docker would interpret a bare
    name as a NAMED VOLUME rather than a host directory, silently scanning an
    empty volume instead of the ruleset. So the seam that hands paths to the
    sandbox must resolve them.
    """
    from shipcheck.cli import build_suite

    (tmp_path / "rules").mkdir()
    (tmp_path / "db").mkdir()
    monkeypatch.chdir(tmp_path)

    suite = build_suite(Path("rules"), Path("db"))

    assert suite.rules_dir.is_absolute()
    assert suite.db_dir.is_absolute()
    assert suite.rules_dir == (tmp_path / "rules").resolve()


# ── the triage flag ─────────────────────────────────────────────────────────
#
# These exercise the command itself rather than run_eval, so they need a
# CLI runner; the rest of this file calls the functions directly.

from typer.testing import CliRunner  # noqa: E402

runner = CliRunner()


def _corpus_with_one_finding(tmp_path):
    corpus = tmp_path / "corpus" / "demo"
    corpus.mkdir(parents=True)
    (corpus / "app.py").write_text("x = 1\n", encoding="utf-8")
    labels = tmp_path / "labels"
    labels.mkdir()
    (labels / "demo.yaml").write_text(
        "repo: demo\ndescription: d\nexpected_findings: []\n", encoding="utf-8"
    )
    return corpus.parent, labels


def test_triage_is_off_by_default(tmp_path, monkeypatch):
    """
    The Phase 1 baseline must stay reproducible by anyone, including someone
    with no API key. Turning triage on by default would mean the number every
    later phase is measured against could not be re-derived without one.
    """
    from shipcheck import cli

    corpus, labels = _corpus_with_one_finding(tmp_path)
    monkeypatch.setattr(cli, "build_suite", lambda *a, **k: _EmptySuite())
    out = tmp_path / "B.md"

    result = runner.invoke(
        cli.app,
        ["eval", "--corpus", str(corpus), "--labels", str(labels), "--out", str(out)],
    )
    assert result.exit_code == 0, result.output
    assert "not measured" in out.read_text(encoding="utf-8")


def test_triage_without_an_api_key_fails_with_a_clear_message(tmp_path, monkeypatch):
    from shipcheck import cli

    corpus, labels = _corpus_with_one_finding(tmp_path)
    monkeypatch.setattr(cli, "build_suite", lambda *a, **k: _EmptySuite())
    for var in ("GEMINI_API_KEY", "GOOGLE_API_KEY"):
        monkeypatch.delenv(var, raising=False)

    result = runner.invoke(
        cli.app,
        [
            "eval",
            "--corpus",
            str(corpus),
            "--labels",
            str(labels),
            "--out",
            str(tmp_path / "B.md"),
            "--triage",
        ],
    )
    assert result.exit_code != 0
    assert "GEMINI_API_KEY" in result.output


class _EmptySuite:
    def scan(self, repo):
        from shipcheck.models import Source
        from shipcheck.scanners.base import ScanResult

        return {Source.SEMGREP: ScanResult(findings=(), errors=())}
