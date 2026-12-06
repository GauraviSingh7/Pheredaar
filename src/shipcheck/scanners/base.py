"""
Shared parser plumbing.

Every scanner adapter splits into *running* (impure, Docker) and *parsing*
(pure, ``bytes -> ScanResult``). Only the parsing half carries the
normalisation logic, which is why all of it is tested offline.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from shipcheck.models import Finding, normalize_path


class ScannerOutputError(Exception):
    """Scanner output could not be trusted.

    Raised rather than returning nothing, because a scan that silently yields
    no findings is indistinguishable from a clean repository.
    """


@dataclass(frozen=True, slots=True)
class ScanResult:
    findings: tuple[Finding, ...]
    #: Non-fatal problems the scanner itself reported. Non-empty means the scan
    #: was partial, and a partial scan must never be presented as a clean one.
    errors: tuple[str, ...] = ()


def load_json(raw: bytes | str, scanner: str) -> Any:
    """Decode scanner output, or raise a typed error naming the scanner."""
    if isinstance(raw, bytes):
        try:
            raw = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ScannerOutputError(f"{scanner} output was not valid UTF-8") from exc
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ScannerOutputError(
            f"{scanner} output was not valid JSON ({exc.msg} at line {exc.lineno})"
        ) from exc


def repo_relative(path: str, mount_point: str) -> str:
    """Strip the container mount point so paths match the repository's own.

    Scanners run with the repo mounted at /src and report ``/src/app.py``,
    while labels and the host both say ``app.py``. Without this the two never
    match and every finding looks like a false positive.
    """
    candidate = str(path).replace("\\", "/")
    mount = mount_point.rstrip("/")
    if mount and candidate.startswith(f"{mount}/"):
        candidate = candidate[len(mount) + 1 :]
    elif mount and candidate == mount:
        candidate = ""
    return normalize_path(candidate)


def coerce_line(value: object) -> int:
    try:
        return max(int(value), 0)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 0
