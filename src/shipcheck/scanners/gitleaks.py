"""
Gitleaks JSON -> findings. Pure.

**The raw secret never enters a Finding.** Findings flow into report output and
pull request bodies, so carrying the matched credential would take a secret that
lived in one private repository and publish it somewhere new. The snippet is a
hash-based redaction instead: stable, unique per distinct secret, and reversible
by nobody.
"""

from __future__ import annotations

import hashlib

from shipcheck.config import SANDBOX
from shipcheck.models import Finding, Severity, Source, make_finding
from shipcheck.scanners.base import (
    ScannerOutputError,
    ScanResult,
    coerce_line,
    load_json,
    repo_relative,
)


def parse_gitleaks(raw: bytes | str, *, mount_point: str = SANDBOX.mount_point) -> ScanResult:
    document = load_json(raw, "gitleaks")
    if document is None:
        # Gitleaks writes `null` rather than `[]` when it finds nothing.
        return ScanResult(findings=())
    if not isinstance(document, list):
        raise ScannerOutputError("gitleaks output was expected to be a list of leaks")

    findings: list[Finding] = []
    for leak in document:
        rule = str(leak.get("RuleID") or "gitleaks-unknown-rule")
        findings.append(
            make_finding(
                source=Source.GITLEAKS,
                rule=rule,
                path=repo_relative(leak.get("File") or "", mount_point),
                line=coerce_line(leak.get("StartLine")),
                # Gitleaks reports no severity field at all, so this is our
                # fixed assignment: a live credential in source is about as bad
                # as it gets.
                severity=Severity.CRITICAL,
                snippet=f"{rule}:{_redact(leak)}",
            )
        )
    return ScanResult(findings=tuple(findings))


def _redact(leak: dict) -> str:
    """A stable, non-reversible stand-in for the matched secret.

    Deliberately not a prefix of the value: ``hunter2hunter2`` truncated to four
    characters is still a partial disclosure, and prefix length varies by rule.
    """
    material = str(leak.get("Secret") or leak.get("Match") or "")
    return "redacted-" + hashlib.sha256(material.encode("utf-8")).hexdigest()[:12]
