"""
Unified-diff parsing: which paths a patch touches, what it adds, and where.

This module is the foundation of verify gate 5 ("the diff touches only the
finding's file"). The naive implementation reads lines beginning ``+++ b/``,
and four git patch forms emit no such line — so they report touching *nothing*,
and an empty file set passes a scope check trivially:

====================  =========================================================
rename-only           path appears only on ``rename from`` / ``rename to``
copy-only             only on ``copy from`` / ``copy to``
delete-only           only on the ``--- a/`` line (``+++`` is ``/dev/null``)
``GIT binary patch``  no ``---``/``+++`` lines at all
====================  =========================================================

The catastrophic case is a rename-only patch moving ``README.md`` onto
``.github/workflows/ci.yml``: it reports no files, clears gate 5, gets pushed,
and then runs as CI with real credentials.

Two rules follow. **Read every header form**, taking the union of both halves
of a rename or copy, since one path is removed and another created and both
need authorising. And **fail closed**: a patch we cannot fully parse has an
unknown blast radius, and "unknown" must never read as "nothing to check".
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_DIFF_GIT_RE = re.compile(
    r'^diff --git (?P<a>"(?:[^"\\]|\\.)*"|\S+) (?P<b>"(?:[^"\\]|\\.)*"|\S+)\s*$'
)
_BINARY_FILES_RE = re.compile(r"^Binary files (?P<a>.+?) and (?P<b>.+?) differ\s*$")
_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")

_RENAME_COPY_PREFIXES = ("rename from ", "rename to ", "copy from ", "copy to ")


@dataclass(frozen=True, slots=True)
class TouchedPaths:
    """What a patch touches, plus everything we could not account for.

    ``errors`` being non-empty is a gate failure, never a warning.
    """

    paths: frozenset[str]
    errors: tuple[str, ...]


def extract_touched_paths(diff: str) -> TouchedPaths:
    """Every path a patch references, from every header form git can emit."""
    paths: set[str] = set()
    errors: list[str] = []

    if not diff or not diff.strip():
        return TouchedPaths(frozenset(), ())

    def add(raw: str) -> None:
        cleaned = _strip_operand(raw)
        if not cleaned or cleaned == "/dev/null":
            # git's marker for "this side does not exist" on a create or
            # delete. Not a file anyone touches.
            return
        try:
            paths.add(_normalise(cleaned))
        except ValueError as exc:
            errors.append(str(exc))

    saw_header = False

    for line in diff.split("\n"):
        if line.startswith("diff --git "):
            saw_header = True
            match = _DIFF_GIT_RE.match(line)
            if not match:
                # A header we cannot read is a file we cannot account for.
                errors.append(f"unparseable diff header: {line.strip()[:120]!r}")
                continue
            add(match.group("a"))
            add(match.group("b"))
        elif line.startswith("--- "):
            saw_header = True
            add(line[4:])
        elif line.startswith("+++ "):
            saw_header = True
            add(line[4:])
        elif line.startswith(_RENAME_COPY_PREFIXES):
            saw_header = True
            add(line.split(" ", 2)[2])
        elif line.startswith("Binary files "):
            saw_header = True
            match = _BINARY_FILES_RE.match(line)
            if match:
                add(match.group("a"))
                add(match.group("b"))

    if not paths and not errors and not saw_header:
        errors.append(
            "could not identify any file path in this patch, so its scope is unknown; "
            "refusing to treat that as nothing to check"
        )

    return TouchedPaths(frozenset(paths), tuple(errors))


def added_lines(diff: str) -> list[str]:
    """Only the lines a patch INTRODUCES — not context, not removals.

    Gate 3 scans this rather than the whole diff: an unchanged context line
    containing ``# noqa`` must not sink an honest patch.
    """
    return [
        line[1:] for line in diff.split("\n") if line.startswith("+") and not line.startswith("+++")
    ]


def count_changed_lines(diff: str) -> int:
    """Added plus removed lines, excluding the ``---``/``+++`` headers."""
    total = 0
    for line in diff.split("\n"):
        if line.startswith("+") and not line.startswith("+++"):
            total += 1
        elif line.startswith("-") and not line.startswith("---"):
            total += 1
    return total


def hunk_ranges(diff: str) -> dict[str, list[tuple[int, int]]]:
    """Post-image line spans touched per file, as ``{path: [(start, end)]}``.

    Gate 5's "within 50 lines of the finding" rule is measured against these.
    Spans are post-image because that is the file a reviewer will read.
    """
    ranges: dict[str, list[tuple[int, int]]] = {}
    current: str | None = None

    for line in diff.split("\n"):
        if line.startswith("diff --git "):
            match = _DIFF_GIT_RE.match(line)
            current = _safe_path(match.group("b")) if match else None
        elif line.startswith("--- "):
            candidate = _safe_path(line[4:])
            if current is None and candidate:
                current = candidate
        elif line.startswith("+++ "):
            candidate = _safe_path(line[4:])
            # The post-image path wins; on a deletion it is /dev/null and the
            # pre-image path already captured above stands.
            if candidate:
                current = candidate
        else:
            match = _HUNK_RE.match(line)
            if match and current:
                start = int(match.group(3))
                length = int(match.group(4)) if match.group(4) is not None else 1
                end = start + length - 1 if length else start
                ranges.setdefault(current, []).append((start, end))

    return ranges


def _safe_path(raw: str) -> str | None:
    cleaned = _strip_operand(raw)
    if not cleaned or cleaned == "/dev/null":
        return None
    try:
        return _normalise(cleaned)
    except ValueError:
        return None


def _strip_operand(path: str) -> str:
    """Remove git's quoting and its ``a/``/``b/`` operand prefix."""
    path = path.strip()
    if len(path) >= 2 and path[0] == '"' and path[-1] == '"':
        inner = path[1:-1]
        try:
            # git escapes special characters C-style. Falling back to the raw
            # value is the safe direction: a path decoded imperfectly is still
            # compared against the denied list, it just may not match and will
            # therefore be rejected.
            path = inner.encode("latin-1", "backslashreplace").decode("unicode_escape")
        except (UnicodeDecodeError, UnicodeEncodeError):
            path = inner
    if path.startswith(("a/", "b/")):
        path = path[2:]
    return path.strip()


def _normalise(path: str) -> str:
    """Repo-relative POSIX form. Raises on anything that leaves the repo."""
    candidate = path.replace("\\", "/")
    if candidate.startswith("/") or _WINDOWS_DRIVE_RE.match(candidate):
        raise ValueError(f"patch references an absolute path: {path!r}")

    segments: list[str] = []
    for segment in candidate.split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            raise ValueError(f"patch references a path outside the repository: {path!r}")
        segments.append(segment)
    if not segments:
        raise ValueError(f"patch references an empty path: {path!r}")
    return "/".join(segments)
