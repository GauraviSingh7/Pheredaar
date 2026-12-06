"""
Construct the ``docker run`` argv for a scan.

Split deliberately into *building* the argv and *running* it. The entire
security contract lives in the argv, so it can be asserted on every push with
no Docker engine present — see tests/unit/test_docker_runner.py.

argv is handed to subprocess as a list and never passes through a shell, so
paths containing spaces need no quoting and cannot be split.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from shipcheck.config import SANDBOX, ScannerImage

#: Substrings that make an environment variable name look like a credential.
#: The container gets no git, cloud or API credentials, ever.
_CREDENTIAL_MARKERS = (
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "CREDENTIAL",
    "API_KEY",
    "APIKEY",
    "_KEY",
    "KEY_",
    "AUTH",
    "SESSION",
    "COOKIE",
    "AWS",
    "GITHUB",
    "GITLAB",
    "GOOGLE",
    "AZURE",
    "GCP",
    "NPM",
    "DOCKER",
)

_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


class UnsafeInvocation(Exception):
    """Refused before anything ran. Never downgraded to a warning."""


@dataclass(frozen=True, slots=True)
class ScanInvocation:
    image: ScannerImage
    #: Argv *inside* the container.
    command: tuple[str, ...]
    #: Absolute host path of the repository under examination.
    repo_path: Path
    #: Only the install phase may reach the network. Scanning and testing never
    #: do, because at that point we are running code from an untrusted lockfile.
    network: bool = False
    #: Fixed KEY=VALUE pairs only. Never used to forward host variables.
    env: Mapping[str, str] = field(default_factory=dict)
    #: Additional read-only mounts: (host path, container path[, mode]).
    #: Needed for the vendored Semgrep ruleset and Trivy's cached database,
    #: both of which must be present without the scan reaching the network.
    extra_mounts: tuple[tuple, ...] = ()


def build_argv(invocation: ScanInvocation) -> list[str]:
    """The full ``docker run`` argv. Executes nothing."""
    image = invocation.image
    if not _DIGEST_RE.match(image.digest):
        raise UnsafeInvocation(f"image digest is not a sha256 digest: {image.digest!r}")

    repo_path = invocation.repo_path
    # Mount specs are POSIX even on Windows. Docker Desktop handles a
    # backslash host path inconsistently: a read-only mount works, while a
    # writable one can silently write nowhere -- the container sees its own
    # files and the host directory stays empty. A mount that is quietly a
    # no-op is the worst failure mode a sandbox can have.
    if not repo_path.is_absolute():
        # A relative path would mount whatever the process happened to be
        # standing next to.
        raise UnsafeInvocation(f"repo_path must be absolute, got {str(repo_path)!r}")

    argv = [
        "docker",
        "run",
        "--rm",
        f"--user={SANDBOX.uid}:{SANDBOX.gid}",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--read-only",
        f"--tmpfs=/tmp:rw,noexec,nosuid,size={SANDBOX.tmpfs_size}",
        f"--memory={SANDBOX.memory}",
        # Equal to --memory disables swap, making the cap real.
        f"--memory-swap={SANDBOX.memory}",
        f"--cpus={SANDBOX.cpus}",
        f"--pids-limit={SANDBOX.pids}",
    ]

    if not invocation.network:
        argv.append("--network=none")

    for name, value in invocation.env.items():
        argv.extend(["-e", _safe_env(name, value)])

    for mount in invocation.extra_mounts:
        host, container, *rest = mount
        mode = rest[0] if rest else "ro"
        host = Path(host)
        if not host.is_absolute():
            raise UnsafeInvocation(f"extra mount source must be absolute, got {str(host)!r}")
        if str(container).rstrip("/") == SANDBOX.mount_point.rstrip("/"):
            # Mounting over the source would replace the repository under
            # examination, so the scan would not be of the repo at all.
            raise UnsafeInvocation(
                f"extra mount may not shadow the source mount at {SANDBOX.mount_point}"
            )
        argv.extend(["-v", f"{host.as_posix()}:{container}:{mode}"])

    argv.extend(
        [
            "-v",
            f"{repo_path.as_posix()}:{SANDBOX.mount_point}:ro",
            "-w",
            SANDBOX.mount_point,
            image.reference,
            *invocation.command,
        ]
    )
    return argv


def _safe_env(name: str, value: object) -> str:
    if value is None:
        # `-e NAME` with no value is the form that copies a variable in from the
        # host environment. That is exactly what must never happen.
        raise UnsafeInvocation(
            f"environment entry {name!r} has no value; a bare name would forward "
            f"the host's variable into the container"
        )
    upper = name.upper()
    if any(marker in upper for marker in _CREDENTIAL_MARKERS):
        raise UnsafeInvocation(
            f"refusing to set {name!r}: the name looks like a credential, and the "
            f"sandbox is given no credentials of any kind"
        )
    return f"{name}={value}"
