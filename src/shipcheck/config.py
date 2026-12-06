"""
Pinned scanner images and sandbox limits.

Images are pinned **by digest**, not by tag. A tag is mutable: if
``semgrep/semgrep:1.187.0`` is ever re-pushed, every benchmark number in
docs/BENCHMARKS.md silently stops being reproducible. The digest is what makes
"identical scanner bytes on Windows and in CI" an actual claim rather than a
hope.

To move a scanner version, resolve the new digest from the registry and change
both fields together. The docker-marked integration test re-resolves the digest
and fails if config has drifted from the registry.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ScannerImage:
    repository: str
    #: Recorded for humans and for the upgrade path. Never used to pull.
    tag: str
    digest: str

    @property
    def reference(self) -> str:
        """What actually gets pulled: immutable, content-addressed."""
        return f"{self.repository}@{self.digest}"


# Resolved from the Docker Hub registry on 2026-12-06.
SEMGREP_IMAGE = ScannerImage(
    repository="semgrep/semgrep",
    tag="1.187.0",
    digest="sha256:0c8dfa7aa1ca8c50233ec9110e8cd88d139dedd603d56507493f74c6f4b3e062",
)
GITLEAKS_IMAGE = ScannerImage(
    repository="zricethezav/gitleaks",
    tag="v8.30.1",
    digest="sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f",
)
TRIVY_IMAGE = ScannerImage(
    repository="aquasec/trivy",
    tag="0.76.2",
    digest="sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb",
)

ALL_IMAGES = (SEMGREP_IMAGE, GITLEAKS_IMAGE, TRIVY_IMAGE)


@dataclass(frozen=True, slots=True)
class SandboxLimits:
    """Hard caps on anything run against an untrusted repository."""

    memory: str = "2g"
    cpus: str = "2"
    #: Equal to `memory` disables swap, so the memory cap cannot be spilled past.
    pids: int = 512
    tmpfs_size: str = "256m"
    #: Wall clock. A scan that exceeds it is killed, not waited on.
    timeout_seconds: int = 300
    #: nobody:nogroup in every mainstream base image.
    uid: int = 65534
    gid: int = 65534
    mount_point: str = "/src"


SANDBOX = SandboxLimits()


@dataclass(frozen=True, slots=True)
class RepoLimits:
    """Refuse oversized repositories rather than trying and timing out."""

    max_files: int = 5_000
    max_loc: int = 400_000
    #: Files bigger than this are skipped when counting lines; a 50 MB vendored
    #: bundle is not source we can meaningfully scan.
    max_file_bytes: int = 2_000_000


REPO_LIMITS = RepoLimits()
