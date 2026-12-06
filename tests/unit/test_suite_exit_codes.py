"""
A scanner that fails must never read as a clean repository.

`scan()` parses stdout. If a scanner dies after printing valid-but-empty JSON
-- out of memory, DB missing, rules unreadable -- parsing succeeds and the
repo reports zero findings. That is a clean bill of health manufactured by a
crash, and it is exactly the failure a security tool must not have.

So a non-zero exit is recorded as an error even when the output parsed. The
eval command already refuses to publish numbers when any error is present
unless --allow-partial is passed, so this wires straight into the gate.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from shipcheck.eval.loader import CorpusRepo
from shipcheck.models import Source
from shipcheck.scanners.suite import DockerScannerSuite


@pytest.fixture
def repo(tmp_path: Path) -> CorpusRepo:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.py").write_text("x = 1\n", encoding="utf-8")
    return CorpusRepo(name="repo", root=root, description="", expected=())


def _stub_run(monkeypatch, *, stdout: bytes, returncode: int):
    def fake_run(argv, **kwargs):
        return subprocess.CompletedProcess(argv, returncode, stdout, b"boom")

    monkeypatch.setattr(subprocess, "run", fake_run)


def _suite(tmp_path: Path) -> DockerScannerSuite:
    (tmp_path / "rules").mkdir(exist_ok=True)
    (tmp_path / "db").mkdir(exist_ok=True)
    return DockerScannerSuite(rules_dir=tmp_path / "rules", db_dir=tmp_path / "db")


def test_a_nonzero_exit_is_an_error_even_when_the_output_parses(monkeypatch, tmp_path, repo):
    _stub_run(monkeypatch, stdout=b'{"results": [], "errors": []}', returncode=137)
    results = _suite(tmp_path).scan(repo)

    semgrep = results[Source.SEMGREP]
    assert semgrep.errors, "a scanner killed mid-run reported a clean repo"
    assert "137" in " ".join(semgrep.errors)


def test_a_clean_exit_with_no_findings_is_not_an_error(monkeypatch, tmp_path, repo):
    _stub_run(monkeypatch, stdout=b'{"results": [], "errors": []}', returncode=0)
    semgrep = _suite(tmp_path).scan(repo)[Source.SEMGREP]
    assert semgrep.errors == ()
    assert semgrep.findings == ()


def test_stderr_is_surfaced_so_the_cause_is_visible(monkeypatch, tmp_path, repo):
    _stub_run(monkeypatch, stdout=b'{"results": [], "errors": []}', returncode=2)
    assert "boom" in " ".join(_suite(tmp_path).scan(repo)[Source.SEMGREP].errors)


def test_findings_are_kept_alongside_the_error(monkeypatch, tmp_path, repo):
    """Partial output is still evidence; it is reported WITH the warning."""
    payload = (
        b'{"results": [{"check_id": "r", "path": "/src/app.py", '
        b'"start": {"line": 1}, "extra": {"severity": "ERROR", "lines": "x = 1"}}], '
        b'"errors": []}'
    )
    _stub_run(monkeypatch, stdout=payload, returncode=1)
    result = _suite(tmp_path).scan(repo)[Source.SEMGREP]
    assert len(result.findings) == 1
    assert result.errors


# ── the wall-clock timeout ──────────────────────────────────────────────────


def test_a_scanner_that_times_out_is_reported_not_raised(monkeypatch, tmp_path, repo):
    """
    The spec requires a wall-clock timeout that kills on breach. A breach that
    propagates as TimeoutExpired kills the whole eval run instead -- so one
    pathological repo would destroy a measurement of the other seven, and the
    operator would see a traceback rather than a number.

    A timeout is a scan result: no findings, one error.
    """

    def fake_run(argv, **kwargs):
        raise subprocess.TimeoutExpired(cmd=argv, timeout=kwargs.get("timeout", 0))

    monkeypatch.setattr(subprocess, "run", fake_run)

    results = _suite(tmp_path).scan(repo)

    assert set(results) == set(Source), "a timeout dropped scanners from the result"
    for source, result in results.items():
        assert result.findings == ()
        assert result.errors, f"{source} timed out silently"
        assert "timed out" in " ".join(result.errors).lower()


def test_docker_not_being_installed_is_reported_not_raised(monkeypatch, tmp_path, repo):
    """`docker` missing from PATH is an operator problem, reported as one."""

    def fake_run(argv, **kwargs):
        raise FileNotFoundError(2, "No such file or directory", "docker")

    monkeypatch.setattr(subprocess, "run", fake_run)

    result = _suite(tmp_path).scan(repo)[Source.SEMGREP]
    assert result.findings == ()
    assert "docker" in " ".join(result.errors).lower()
