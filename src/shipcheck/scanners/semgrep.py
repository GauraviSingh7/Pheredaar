"""Semgrep JSON -> findings. Pure."""

from __future__ import annotations

from shipcheck.config import SANDBOX
from shipcheck.models import Finding, Severity, Source, make_finding
from shipcheck.scanners.base import (
    ScannerOutputError,
    ScanResult,
    coerce_line,
    load_json,
    repo_relative,
)

#: Semgrep emits ERROR/WARNING/INFO; newer rule metadata also uses the
#: CRITICAL/HIGH/MEDIUM/LOW spelling. Both are accepted.
_SEVERITY = {
    "ERROR": Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "INFO": Severity.LOW,
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}


def parse_semgrep(raw: bytes | str, *, mount_point: str = SANDBOX.mount_point) -> ScanResult:
    document = load_json(raw, "semgrep")
    if not isinstance(document, dict) or "results" not in document:
        raise ScannerOutputError(
            "semgrep output has no 'results' key; refusing to read that as a clean scan"
        )

    findings: list[Finding] = []
    for result in document["results"] or []:
        extra = result.get("extra") or {}
        if extra.get("is_ignored"):
            # An existing suppression comment in someone else's repository. Not
            # a finding we can act on, and including it would make the pre/post
            # rescan comparison in gate 2 unstable.
            continue
        findings.append(
            make_finding(
                source=Source.SEMGREP,
                rule=str(result.get("check_id") or "semgrep-unknown-rule"),
                path=repo_relative(result.get("path") or "", mount_point),
                line=coerce_line((result.get("start") or {}).get("line")),
                severity=_SEVERITY.get(str(extra.get("severity", "")).upper(), Severity.INFO),
                snippet=str(extra.get("lines") or ""),
            )
        )

    errors = tuple(
        str(error.get("message") or error) if isinstance(error, dict) else str(error)
        for error in document.get("errors") or []
    )
    return ScanResult(findings=tuple(findings), errors=errors)
