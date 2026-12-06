"""
Trivy JSON -> findings. Pure.

Captures the package, its installed version and the advisory's fixed versions,
because the `bump` route computes the new pin from exactly those three things
and must do so with no LLM involved.

Trivy reports no line number for a language package, so line is 0 and matching
keys on the package name instead.

Only ``Vulnerabilities`` are read. Trivy's misconfiguration and secret scanning
overlap other tools in this pipeline and are out of scope by design.
"""

from __future__ import annotations

from shipcheck.config import SANDBOX
from shipcheck.models import Finding, Severity, Source, make_finding
from shipcheck.scanners.base import (
    ScannerOutputError,
    ScanResult,
    load_json,
    repo_relative,
)

_SEVERITY = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "UNKNOWN": Severity.INFO,
}


def parse_trivy(raw: bytes | str, *, mount_point: str = SANDBOX.mount_point) -> ScanResult:
    document = load_json(raw, "trivy")
    if not isinstance(document, dict) or "Results" not in document:
        raise ScannerOutputError(
            "trivy output has no 'Results' key; refusing to read that as a clean scan"
        )

    findings: list[Finding] = []
    for result in document["Results"] or []:
        target = repo_relative(result.get("Target") or "", mount_point)
        for vulnerability in result.get("Vulnerabilities") or []:
            package = str(vulnerability.get("PkgName") or "")
            installed = str(vulnerability.get("InstalledVersion") or "")
            advisory = str(vulnerability.get("VulnerabilityID") or "trivy-unknown-advisory")
            findings.append(
                make_finding(
                    source=Source.TRIVY,
                    rule=advisory,
                    path=target,
                    # No line attribution for language packages.
                    line=0,
                    severity=_SEVERITY.get(
                        str(vulnerability.get("Severity", "")).upper(), Severity.INFO
                    ),
                    snippet=f"{package}=={installed}",
                    package=package,
                    installed_version=installed,
                    fixed_versions=_fixed_versions(vulnerability.get("FixedVersion")),
                    advisory=advisory,
                )
            )
    return ScanResult(findings=tuple(findings))


def _fixed_versions(raw: object) -> list[str]:
    """Trivy gives a comma-separated list, or nothing when there is no fix."""
    if not raw:
        return []
    return [part.strip() for part in str(raw).split(",") if part.strip()]
