"""
The `shipcheck eval` command.

Tested with a stub suite injected in place of the Docker one, so the command is
exercised end to end with no Docker, no network and no API key.
"""

import pytest
from typer.testing import CliRunner

from shipcheck import cli
from shipcheck.models import Severity, Source, make_finding
from shipcheck.scanners.base import ScanResult

runner = CliRunner()


class StubSuite:
    def __init__(self, errors=()):
        self.errors = tuple(errors)

    def scan(self, repo):
        if repo.name == "sqli-flask":
            found = make_finding(
                source=Source.SEMGREP,
                rule="py.sqli",
                path="app.py",
                line=17,
                severity=Severity.HIGH,
                snippet="cur.execute(...)",
            )
            return {Source.SEMGREP: ScanResult((found,), self.errors)}
        return {Source.SEMGREP: ScanResult((), self.errors)}


@pytest.fixture
def stubbed(monkeypatch):
    def factory(*a, **k):
        return StubSuite()

    monkeypatch.setattr(cli, "build_suite", factory)
    return factory


def run(tmp_path, *extra):
    out = tmp_path / "BENCHMARKS.md"
    result = runner.invoke(
        cli.app,
        ["eval", "--out", str(out), "--rules", str(tmp_path), "--db", str(tmp_path), *extra],
    )
    return result, out


def test_eval_writes_the_benchmark_document(tmp_path, stubbed):
    result, out = run(tmp_path)
    assert result.exit_code == 0, result.output
    assert out.is_file()
    assert "ShipCheck benchmarks" in out.read_text(encoding="utf-8")


def test_the_document_contains_measured_numbers(tmp_path, stubbed):
    _, out = run(tmp_path)
    text = out.read_text(encoding="utf-8")
    assert "sqli-flask" in text
    assert "clean-flask" in text
    assert "Precision" in text


def test_unmeasured_metrics_are_labelled_in_the_written_file(tmp_path, stubbed):
    _, out = run(tmp_path)
    assert "not measured" in out.read_text(encoding="utf-8")


def test_a_summary_is_printed_to_the_terminal(tmp_path, stubbed):
    result, _ = run(tmp_path)
    assert "precision" in result.output.lower()
    assert "recall" in result.output.lower()


def test_the_output_path_is_reported_so_it_can_be_opened(tmp_path, stubbed):
    result, out = run(tmp_path)
    assert out.name in result.output


def test_a_partial_scan_fails_the_command(tmp_path, monkeypatch):
    # A scan that half-failed reports fewer findings, which looks identical to
    # a clean repository. Exiting 0 would publish understated numbers as if
    # they were complete.
    monkeypatch.setattr(cli, "build_suite", lambda *a, **k: StubSuite(errors=("rule failed",)))
    result, out = run(tmp_path)
    assert result.exit_code != 0
    assert "partial" in result.output.lower()
    # The document is still written, because a partial result is still useful.
    assert out.is_file()


def test_a_partial_scan_can_be_accepted_explicitly(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "build_suite", lambda *a, **k: StubSuite(errors=("rule failed",)))
    result, _ = run(tmp_path, "--allow-partial")
    assert result.exit_code == 0


def test_a_missing_corpus_is_an_error(tmp_path, stubbed):
    out = tmp_path / "B.md"
    result = runner.invoke(
        cli.app,
        [
            "eval",
            "--out",
            str(out),
            "--rules",
            str(tmp_path),
            "--db",
            str(tmp_path),
            "--corpus",
            str(tmp_path / "nope"),
            "--labels",
            str(tmp_path / "nope"),
        ],
    )
    assert result.exit_code != 0


def test_the_line_tolerance_is_configurable_and_recorded(tmp_path, stubbed):
    _, out = run(tmp_path, "--tolerance", "0")
    assert "0 lines" in out.read_text(encoding="utf-8")


def test_eval_does_not_build_a_docker_suite_when_one_is_injected(tmp_path, monkeypatch):
    called = []
    monkeypatch.setattr(cli, "build_suite", lambda *a, **k: called.append(1) or StubSuite())
    run(tmp_path)
    assert called == [1]


def test_help_describes_the_command():
    result = runner.invoke(cli.app, ["--help"])
    assert result.exit_code == 0
    assert "eval" in result.output


def test_rules_sync_is_available():
    result = runner.invoke(cli.app, ["rules", "--help"])
    assert result.exit_code == 0
    assert "sync" in result.output


def test_rules_sync_reports_a_bad_lock_clearly(tmp_path):
    bad = tmp_path / "rules.lock"
    bad.write_text("commit = main\n", encoding="utf-8")
    result = runner.invoke(
        cli.app, ["rules", "sync", "--lock", str(bad), "--target", str(tmp_path / "r")]
    )
    assert result.exit_code != 0
    assert "failed" in result.output.lower()


# ── commands must be registered before the app runs ─────────────────────────


def test_every_command_is_reachable_when_run_as_a_script():
    """
    Found by running it. `record-golden` was defined BELOW the
    `if __name__ == "__main__": app()` block, so running
    `python -m shipcheck.cli` executed app() before the decorator had
    registered the command -- "No such command".

    Importing the module runs the whole file, so every in-process test passed
    while the real CLI was broken. Only a subprocess reproduces it, which is
    why this test spends one.
    """
    import subprocess
    import sys

    completed = subprocess.run(
        [sys.executable, "-m", "shipcheck.cli", "--help"],
        capture_output=True,
        timeout=120,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr.decode("utf-8", "replace")
    helptext = completed.stdout.decode("utf-8", "replace")

    for command in ("eval", "record-golden", "rules"):
        assert command in helptext, f"{command!r} missing from the real CLI's help"
