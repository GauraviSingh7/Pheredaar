"""
The tests that actually pull the pinned images and run them.

Everything else in this suite is offline by construction: argv is asserted
without executing, parsers are fed golden bytes. That leaves exactly one
untested claim -- that the argv we so carefully assert actually works against
the real scanners. These tests close that gap, and nothing more.

Marked `docker` so the fast suite stays network-free. They need:
  * Docker running,
  * `shipcheck rules sync` (the pinned Semgrep ruleset),
  * a cached Trivy DB.
Missing prerequisites SKIP rather than fail, because a red suite that means
"you forgot to start Docker" trains people to ignore red.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from shipcheck.cli import DEFAULT_DB, DEFAULT_RULES
from shipcheck.dedupe import dedupe
from shipcheck.eval.loader import load_corpus
from shipcheck.models import Source
from shipcheck.scanners.suite import DockerScannerSuite

pytestmark = pytest.mark.docker


@pytest.fixture(scope="module")
def docker_available() -> None:
    if shutil.which("docker") is None:
        pytest.skip("docker CLI not on PATH")
    probe = subprocess.run(
        ["docker", "version", "--format", "{{.Server.Version}}"],
        capture_output=True,
        timeout=60,
        check=False,
    )
    if probe.returncode != 0:
        pytest.skip("docker engine is not running")


@pytest.fixture(scope="module")
def suite(docker_available) -> DockerScannerSuite:
    rules = DEFAULT_RULES.resolve()
    if not rules.is_dir() or not any(rules.rglob("*.y*ml")):
        pytest.skip("no ruleset installed; run `shipcheck rules sync`")
    db = DEFAULT_DB
    if not (db / "db" / "trivy.db").is_file():
        pytest.skip(f"no cached trivy DB at {db}")
    return DockerScannerSuite(rules_dir=rules, db_dir=db)


@pytest.fixture(scope="module")
def corpus(repo_root: Path):
    return {
        repo.name: repo
        for repo in load_corpus(
            corpus_dir=repo_root / "tests" / "eval" / "corpus",
            labels_dir=repo_root / "tests" / "eval" / "labels",
        )
    }


def _scan(suite, repo):
    results = suite.scan(repo)
    for source, result in results.items():
        assert result.errors == (), f"{source} errored on {repo.name}: {result.errors}"
    return results


# ── each scanner finds what it is for ───────────────────────────────────────


def test_semgrep_finds_the_labelled_sql_injection(suite, corpus):
    repo = corpus["sqli-flask"]
    findings = _scan(suite, repo)[Source.SEMGREP].findings
    lines = {f["line"] for f in findings}
    labelled = {label.line for label in repo.expected}
    # Tolerant, not exact: semgrep attributes taint findings to the source
    # line, which sits a few lines above the sink the label names.
    for line in labelled:
        assert any(abs(line - found) <= 3 for found in lines), (
            f"nothing within 3 lines of labelled line {line}; found {sorted(lines)}"
        )


def test_gitleaks_finds_the_hardcoded_secret(suite, corpus):
    findings = _scan(suite, corpus["secret-hardcoded"])[Source.GITLEAKS].findings
    assert findings, "gitleaks found no secret in the secret corpus"


def test_gitleaks_never_puts_the_raw_secret_in_a_finding(suite, corpus):
    """The redaction claim, checked against real scanner output.

    Unit tests assert this against golden bytes; here it is asserted against
    whatever the real gitleaks actually emits, because a finding is written to
    a PR body and a leaked key must not be copied there.
    """
    repo = corpus["secret-hardcoded"]
    secrets = [
        token
        for path in repo.root.rglob("*.py")
        for line in path.read_text(encoding="utf-8").splitlines()
        for token in line.split('"')[1::2]
        if len(token) >= 16
    ]
    assert secrets, "corpus fixture no longer contains a quoted secret"
    blob = repr(_scan(suite, repo)[Source.GITLEAKS].findings)
    for secret in secrets:
        assert secret not in blob, "a raw secret reached a Finding"


def test_trivy_finds_the_vulnerable_dependencies(suite, corpus):
    repo = corpus["vuln-deps"]
    findings = _scan(suite, repo)[Source.TRIVY].findings
    packages = {(f.get("package") or "").lower() for f in findings}
    for label in repo.expected:
        assert label.package.lower() in packages, (
            f"{label.package} not reported; got {sorted(packages)}"
        )


def test_trivy_captures_the_fixed_version_range(suite, corpus):
    """Phase 3's `bump` route is deterministic only if this field is present."""
    findings = _scan(suite, corpus["vuln-deps"])[Source.TRIVY].findings
    assert any(f.get("fixed_versions") for f in findings)


# ── the sandbox claims ──────────────────────────────────────────────────────


def test_the_scan_container_has_no_network(suite, corpus):
    """`--network=none` asserted by observation, not by reading argv."""
    from shipcheck.config import SEMGREP_IMAGE
    from shipcheck.scanners.docker_runner import ScanInvocation, build_argv

    argv = build_argv(
        ScanInvocation(
            image=SEMGREP_IMAGE,
            command=("python", "-c", "import socket; socket.create_connection(('1.1.1.1',53),3)"),
            repo_path=corpus["clean-flask"].root.resolve(),
        )
    )
    completed = subprocess.run(argv, capture_output=True, timeout=120, check=False)
    assert completed.returncode != 0, "the sandbox reached the network"


def test_the_source_mount_is_read_only(suite, corpus):
    from shipcheck.config import SEMGREP_IMAGE
    from shipcheck.scanners.docker_runner import ScanInvocation, build_argv

    argv = build_argv(
        ScanInvocation(
            image=SEMGREP_IMAGE,
            command=("sh", "-c", "echo pwned > /src/pwned.txt"),
            repo_path=corpus["clean-flask"].root.resolve(),
        )
    )
    completed = subprocess.run(argv, capture_output=True, timeout=120, check=False)
    assert completed.returncode != 0
    assert not (corpus["clean-flask"].root / "pwned.txt").exists()


def test_the_container_does_not_run_as_root(suite, corpus):
    from shipcheck.config import SEMGREP_IMAGE
    from shipcheck.scanners.docker_runner import ScanInvocation, build_argv

    argv = build_argv(
        ScanInvocation(
            image=SEMGREP_IMAGE,
            command=("id", "-u"),
            repo_path=corpus["clean-flask"].root.resolve(),
        )
    )
    completed = subprocess.run(argv, capture_output=True, timeout=120, check=False)
    assert completed.stdout.strip() == b"65534"


# ── the clean repo, which carries the precision signal ──────────────────────


def test_the_clean_repo_scans_without_erroring(suite, corpus):
    """Its finding count is a measurement, reported by eval, not asserted here.

    Asserting zero would hard-code an expectation about third-party rulesets
    that the eval harness exists to MEASURE. A test that pins the number would
    have to be edited whenever the number moves, which is how a measurement
    quietly becomes an assumption.
    """
    results = _scan(suite, corpus["clean-flask"])
    pooled = [f for result in results.values() for f in result.findings]
    assert isinstance(dedupe(pooled).findings, tuple)
