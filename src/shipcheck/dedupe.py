"""
Collapse duplicate findings by fingerprint, before anything is spent on them.

Dedupe runs ahead of triage deliberately. Paying a model twice to reason about
the same problem is pure waste, and a duplicate also double-counts in every
eval number.

**Known limitation, stated so the benchmark can measure it.** This is *exact
fingerprint* dedupe, and the fingerprint includes the rule id. Two different
scanners reporting the same underlying problem almost always use different rule
names, so they will NOT collapse. Collapsing those would need a hand-maintained
rule-family mapping, which is more than Phase 1 should invent and which would
itself become a source of silent wrongness. The cost shows up honestly as
duplicate findings in the precision number rather than being hidden here.

What this does catch is same-rule duplicates, which are common: two Semgrep
configs covering one rule, or a path scanned twice through different roots.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from shipcheck.models import (
    SEVERITY_RANK,
    SOURCE_PRECEDENCE,
    Finding,
    Source,
)


@dataclass(frozen=True, slots=True)
class DedupeResult:
    #: Sorted by location, so reports and benchmarks are byte-stable.
    findings: tuple[Finding, ...]
    #: How many records were absorbed into another. Reported, not hidden —
    #: a surprising number here means a scanner is being invoked twice.
    collapsed: int


def dedupe(findings: Iterable[Finding]) -> DedupeResult:
    """Merge findings sharing a fingerprint. Pure: no network, no subprocess."""
    merged: dict[str, Finding] = {}
    collapsed = 0

    for finding in findings:
        key = finding["id"]
        existing = merged.get(key)
        if existing is None:
            merged[key] = {**finding, "sources": (finding["source"],)}
            continue
        collapsed += 1
        merged[key] = _merge(existing, finding)

    ordered = sorted(
        merged.values(),
        key=lambda f: (f["path"], f["line"], f["rule"], str(f["source"])),
    )
    return DedupeResult(findings=tuple(ordered), collapsed=collapsed)


def _merge(existing: Finding, incoming: Finding) -> Finding:
    """Keep the most conservative source and the worst severity reported."""
    incoming_wins = (
        SOURCE_PRECEDENCE[Source(incoming["source"])]
        > SOURCE_PRECEDENCE[Source(existing["source"])]
    )
    base = incoming if incoming_wins else existing

    sources = {*existing.get("sources", (existing["source"],)), incoming["source"]}
    severity = max(
        (existing["severity"], incoming["severity"]),
        key=lambda s: SEVERITY_RANK[s],
    )

    return {
        **base,
        "sources": tuple(sorted(sources, key=lambda s: s.value)),
        "severity": severity,
    }
