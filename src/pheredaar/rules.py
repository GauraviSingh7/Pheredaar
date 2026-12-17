"""
The pinned Semgrep ruleset: fetched, never vendored.

Two independent reasons it is not committed here.

**Licensing.** semgrep-rules carries the Semgrep Rules License v1.0, which is
not an OSI licence. Committing hundreds of someone else's licensed rule files
into this repository would be redistributing them. Fetching them at setup is
the intended use and redistributes nothing.

**Reproducibility.** Semgrep's `--config=auto` fetches whatever the registry
serves at that moment, over a network the scan phase does not have. Pinning a
commit makes the ruleset behind a benchmark number as fixed as the scanner
image digest.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

_COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
_REQUIRED = ("repository", "commit", "subdirectory")


class RulesLockError(Exception):
    """The ruleset could not be pinned. Always fatal: an unpinned ruleset makes
    every number produced against it meaningless."""


@dataclass(frozen=True, slots=True)
class RulesLock:
    repository: str
    commit: str
    subdirectory: str


def read_lock(path: Path | str) -> RulesLock:
    path = Path(path)
    if not path.is_file():
        raise RulesLockError(f"rules lock file not found: {path}")

    values: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, _, value = stripped.partition("=")
        values[key.strip()] = value.strip()

    for field in _REQUIRED:
        if not values.get(field):
            raise RulesLockError(f"rules.lock is missing {field!r}")

    repository = values["repository"]
    if not repository.startswith("https://"):
        raise RulesLockError(
            f"repository must be https, got {repository!r}; the ruleset is fetched over "
            f"the public internet and its integrity is the benchmark's integrity"
        )

    commit = values["commit"]
    if not _COMMIT_RE.match(commit):
        raise RulesLockError(
            f"commit must be a full 40-character sha, got {commit!r}. A branch name "
            f"moves, and a benchmark against a moving ruleset is not reproducible"
        )

    subdirectory = values["subdirectory"].replace("\\", "/")
    if subdirectory.startswith("/") or any(part == ".." for part in subdirectory.split("/")):
        raise RulesLockError(f"subdirectory escapes the checkout: {subdirectory!r}")

    return RulesLock(repository=repository, commit=commit, subdirectory=subdirectory)


def sync_argv(lock: RulesLock, checkout: Path | str) -> list[list[str]]:
    """The git commands that put the pinned revision on disk.

    Fetching one commit rather than cloning a branch: there is no branch name
    anywhere in this, so there is nothing that can move under us.
    """
    checkout = str(checkout)
    return [
        ["git", "init", "--quiet", checkout],
        ["git", "-C", checkout, "remote", "add", "origin", lock.repository],
        ["git", "-C", checkout, "fetch", "--quiet", "--depth", "1", "origin", lock.commit],
        ["git", "-C", checkout, "checkout", "--quiet", "FETCH_HEAD"],
    ]


#: Extensions that are actual Semgrep rules. semgrep-rules ships deliberately
#: vulnerable source next to each rule as a test fixture; none of it belongs in
#: an installed ruleset.
_RULE_SUFFIXES = (".yaml", ".yml")


def install_rules(checkout: Path | str, subdirectory: str, target: Path | str) -> int:
    """Copy the pinned ruleset out of a checkout. Returns the file count.

    The target is replaced rather than merged: a stale rule left behind from a
    previous revision would silently change every number measured afterwards.
    """
    import shutil

    checkout = Path(checkout)
    target = Path(target)
    source = checkout / subdirectory
    if not source.is_dir():
        raise RulesLockError(f"subdirectory {subdirectory!r} is not in the checkout at {checkout}")

    if target.exists():
        shutil.rmtree(target)
    target.mkdir(parents=True)

    installed = 0
    for path in sorted(source.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in _RULE_SUFFIXES:
            continue
        destination = target / path.relative_to(source)
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, destination)
        installed += 1

    if installed == 0:
        # An empty ruleset reports nothing, which would make every repository
        # in the corpus look clean.
        raise RulesLockError(f"no rule files found under {source}")

    return installed


def sync_rules(lock: RulesLock, *, checkout: Path, target: Path) -> int:
    """Fetch the pinned revision and install it. The one network-on step."""
    import subprocess

    checkout = Path(checkout)
    checkout.parent.mkdir(parents=True, exist_ok=True)
    if checkout.exists():
        import shutil

        shutil.rmtree(checkout, ignore_errors=True)

    for command in sync_argv(lock, checkout):
        completed = subprocess.run(command, capture_output=True, check=False)
        if completed.returncode != 0:
            raise RulesLockError(
                f"{' '.join(command)} failed: {completed.stderr.decode('utf-8', 'replace')[:400]}"
            )

    return install_rules(checkout, lock.subdirectory, target)
