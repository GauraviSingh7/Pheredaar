"""
Refuse oversized repositories instead of attempting them.

A scan that times out halfway produces a partial result, and a partial result
looks exactly like a clean one. Refusing up front is the honest outcome.

Split as everywhere else: ``measure_repo`` walks the disk, ``check_repo_size``
judges numbers. The judge is pure and is where the policy is tested.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from shipcheck.config import REPO_LIMITS, RepoLimits

#: Directories that are never the repository's own source.
_SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".tox",
        ".nox",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "site-packages",
        "dist",
        "build",
        ".eggs",
    }
)


@dataclass(frozen=True, slots=True)
class RepoSize:
    files: int
    loc: int
    #: Counted as files, but too large to read for a line count.
    skipped_large_files: int


@dataclass(frozen=True, slots=True)
class Refusal:
    reason: str


def check_repo_size(size: RepoSize, limits: RepoLimits = REPO_LIMITS) -> Refusal | None:
    """``None`` when the repo is within limits, otherwise why it was refused."""
    if size.files > limits.max_files:
        return Refusal(
            reason=(
                f"refusing this repository: {size.files} files exceeds the limit of "
                f"{limits.max_files}. Raise max_files in config if this is expected."
            )
        )
    if size.loc > limits.max_loc:
        return Refusal(
            reason=(
                f"refusing this repository: {size.loc} lines of code exceeds the limit "
                f"of {limits.max_loc}. Raise max_loc in config if this is expected."
            )
        )
    return None


def measure_repo(root: Path | str, limits: RepoLimits = REPO_LIMITS) -> RepoSize:
    """Count files and lines, skipping directories that are never own source."""
    root = Path(root)
    files = 0
    loc = 0
    skipped = 0

    for path in _walk(root):
        files += 1
        try:
            if path.stat().st_size > limits.max_file_bytes:
                skipped += 1
                continue
            # A vendored bundle or a binary blob contributes nothing meaningful;
            # undecodable bytes must not abort measurement either.
            text = path.read_text(encoding="utf-8", errors="strict")
        except (OSError, UnicodeDecodeError):
            continue
        loc += len(text.splitlines())

    return RepoSize(files=files, loc=loc, skipped_large_files=skipped)


def _walk(root: Path):
    """Every file under root, skipping uninteresting directories."""
    stack = [root]
    while stack:
        current = stack.pop()
        try:
            entries = list(current.iterdir())
        except OSError:
            continue
        for entry in entries:
            if entry.is_symlink():
                # Following symlinks out of the repo would count someone else's
                # files, and can loop.
                continue
            if entry.is_dir():
                if entry.name not in _SKIP_DIRS:
                    stack.append(entry)
            elif entry.is_file():
                yield entry
