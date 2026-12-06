"""
How each scanner is actually invoked, and the suite that runs all three.

**Why the Semgrep ruleset is vendored.** Semgrep's default `--config=auto`
fetches rules from its registry over the network. That contradicts running the
scan with `--network=none`, and it also means the ruleset changes without
notice -- so a benchmark produced against it is not reproducible even with the
image pinned by digest. The rules therefore live in the repository, mounted
read-only, and the scan has no network at all.

The same applies to Trivy, which needs a vulnerability database it normally
downloads at scan time. It is cached separately and the scan runs with
`--skip-db-update`.

Both fetches are network-on steps that happen deliberately and on their own,
never inside a scan. That is the same install/scan split the sandbox design
uses everywhere else: the moment untrusted code is involved, egress stops.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from shipcheck.config import (
    GITLEAKS_IMAGE,
    SANDBOX,
    SEMGREP_IMAGE,
    TRIVY_IMAGE,
)
from shipcheck.eval.loader import CorpusRepo
from shipcheck.models import Source
from shipcheck.scanners.base import ScanResult
from shipcheck.scanners.docker_runner import ScanInvocation
from shipcheck.scanners.gitleaks import parse_gitleaks
from shipcheck.scanners.semgrep import parse_semgrep
from shipcheck.scanners.trivy import parse_trivy

_RULES_MOUNT = "/rules"
_DB_MOUNT = "/trivy-cache"


def semgrep_invocation(repo_path: Path, *, rules_dir: Path | None) -> ScanInvocation:
    if rules_dir is None:
        raise ValueError(
            "semgrep needs a vendored rules directory: --config=auto would fetch from "
            "the registry over the network, which the scan phase does not have, and "
            "would make the benchmark unreproducible"
        )
    return ScanInvocation(
        image=SEMGREP_IMAGE,
        command=(
            "semgrep",
            "scan",
            f"--config={_RULES_MOUNT}",
            "--json",
            "--quiet",
            "--no-git-ignore",
            "--metrics=off",
            # Measured: without this the scan takes 118s instead of 4.5s on a
            # 12-line file. Semgrep contacts its servers for a version check,
            # and under --network=none that connection has nothing to refuse
            # it, so it hangs until the client gives up. Correct findings,
            # exit 0, and a two-minute delay as the only symptom.
            "--disable-version-check",
            SANDBOX.mount_point,
        ),
        repo_path=repo_path,
        network=False,
        env={
            # Sending telemetry about someone's private repository is not ours
            # to do, and it would be egress from a phase that has none.
            "SEMGREP_SEND_METRICS": "off",
            # The same version check, switched off by environment as well.
            # Two independent switches for one network call that must not
            # happen, because a hang here is invisible in the output.
            "SEMGREP_ENABLE_VERSION_CHECK": "0",
            # The rootfs is read-only; semgrep needs a writable HOME.
            "HOME": "/tmp",
        },
        extra_mounts=((rules_dir, _RULES_MOUNT, "ro"),),
    )


def gitleaks_invocation(repo_path: Path, *, scan_history: bool) -> ScanInvocation:
    """
    ``scan_history=False`` scans the working tree only, which is what the
    tier-one corpus needs: those directories are deliberately not git
    repositories, because a nested repo would become an accidental submodule.

    ``scan_history=True`` walks the git log, which is what real repositories
    need -- the secret route's "already compromised" reasoning depends entirely
    on what is in history, not on what is in the working tree.
    """
    mode = "git" if scan_history else "dir"
    return ScanInvocation(
        image=GITLEAKS_IMAGE,
        command=(
            mode,
            SANDBOX.mount_point,
            "--report-format=json",
            "--report-path=/dev/stdout",
            "--exit-code=0",
            "--no-banner",
        ),
        repo_path=repo_path,
        network=False,
        env={"HOME": "/tmp"},
    )


def trivy_invocation(repo_path: Path, *, db_dir: Path | None) -> ScanInvocation:
    if db_dir is None:
        raise ValueError(
            "trivy needs a cached vulnerability database: downloading it during a scan "
            "would be egress from a phase that has none, and would make the result "
            "depend on whatever the feed said at that moment"
        )
    return ScanInvocation(
        image=TRIVY_IMAGE,
        command=(
            "fs",
            "--format=json",
            "--scanners=vuln",
            "--skip-db-update",
            "--skip-java-db-update",
            f"--cache-dir={_DB_MOUNT}",
            "--quiet",
            SANDBOX.mount_point,
        ),
        repo_path=repo_path,
        network=False,
        env={"HOME": "/tmp"},
        extra_mounts=((db_dir, _DB_MOUNT, "ro"),),
    )


PARSERS = {
    Source.SEMGREP: parse_semgrep,
    Source.GITLEAKS: parse_gitleaks,
    Source.TRIVY: parse_trivy,
}


# Sentinel exit codes for failures that never reached the scanner. They are
# distinct from any real exit status so a report can tell "the scanner said no"
# apart from "the scanner never ran".
TIMEOUT_RETURNCODE = -9
LAUNCH_FAILED_RETURNCODE = -2


@dataclass(frozen=True)
class RawOutput:
    """One scanner's untouched output, plus how the process ended."""

    stdout: bytes
    returncode: int
    stderr: str = ""


class DockerScannerSuite:
    """Runs all three scanners in their pinned images.

    Deliberately thin: everything interesting is either in the invocation
    builders above (tested without Docker) or in the parsers (tested against
    golden output). What is left here is process handling, which is what the
    docker-marked integration tests cover.
    """

    def __init__(self, *, rules_dir: Path, db_dir: Path, scan_history: bool = False) -> None:
        self.rules_dir = Path(rules_dir)
        self.db_dir = Path(db_dir)
        self.scan_history = scan_history

    def invocations(self, repo_path: Path) -> Mapping[Source, ScanInvocation]:
        return {
            Source.SEMGREP: semgrep_invocation(repo_path, rules_dir=self.rules_dir),
            Source.GITLEAKS: gitleaks_invocation(repo_path, scan_history=self.scan_history),
            Source.TRIVY: trivy_invocation(repo_path, db_dir=self.db_dir),
        }

    def raw(self, repo_path: Path) -> Mapping[Source, RawOutput]:
        """Run every scanner and return its output untouched.

        This is the single place a scanner process is started. `scan` parses
        what this returns, so there is exactly one code path to the sandbox and
        a recorded golden is the same bytes a scan sees -- not a second,
        slightly different invocation that happens to be spelled alike.
        """
        import subprocess

        from shipcheck.scanners.docker_runner import build_argv

        outputs: dict[Source, RawOutput] = {}
        for source, invocation in self.invocations(Path(repo_path).resolve()).items():
            try:
                completed = subprocess.run(  # noqa: S603 - argv list, never a shell
                    build_argv(invocation),
                    capture_output=True,
                    timeout=SANDBOX.timeout_seconds,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                # --rm means the breached container is reaped by Docker, which
                # is the "kill on breach" the sandbox spec asks for. What
                # matters here is that one pathological repo does not destroy
                # the measurement of every other repo in the run.
                outputs[source] = RawOutput(
                    stdout=b"",
                    returncode=TIMEOUT_RETURNCODE,
                    stderr=f"timed out after {SANDBOX.timeout_seconds}s",
                )
                continue
            except OSError as exc:
                # docker missing from PATH, or unable to start. An operator
                # problem, reported as one rather than as a traceback.
                outputs[source] = RawOutput(
                    stdout=b"",
                    returncode=LAUNCH_FAILED_RETURNCODE,
                    stderr=f"could not start docker: {exc}",
                )
                continue

            outputs[source] = RawOutput(
                stdout=completed.stdout,
                returncode=completed.returncode,
                stderr=completed.stderr.decode("utf-8", "replace")[:400],
            )
        return outputs

    def scan(self, repo: CorpusRepo) -> Mapping[Source, ScanResult]:
        results: dict[Source, ScanResult] = {}
        for source, output in self.raw(repo.root).items():
            try:
                parsed = PARSERS[source](output.stdout)
            except Exception as exc:  # noqa: BLE001 - reported, never swallowed
                results[source] = ScanResult(
                    findings=(),
                    errors=(
                        f"could not read output (exit {output.returncode}): {exc}; "
                        f"stderr: {output.stderr}",
                    ),
                )
                continue

            # A scanner that died may still have printed valid, empty JSON.
            # Parsing it successfully would turn a crash into a clean bill of
            # health, so the exit code is checked independently of the parse.
            # All three scanners are invoked so that findings alone never set a
            # non-zero status (gitleaks gets --exit-code=0; semgrep and trivy
            # exit 0 with findings by default), which makes any non-zero exit a
            # real failure rather than a signal.
            if output.returncode != 0:
                parsed = ScanResult(
                    findings=parsed.findings,
                    errors=(
                        *parsed.errors,
                        f"scanner exited {output.returncode} (findings may be "
                        f"incomplete); stderr: {output.stderr}",
                    ),
                )
            results[source] = parsed
        return results
