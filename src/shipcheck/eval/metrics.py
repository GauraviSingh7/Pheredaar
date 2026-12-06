"""
Scoring scanner output against ground truth.

Three decisions live here, and each one is a way a benchmark can quietly
flatter itself:

**Matching is bipartite.** Each label is satisfied by at most one finding and
each finding satisfies at most one label. Five findings on one labelled line are
one true positive and four false positives. Counting them as five true
positives is the easiest way to publish a precision figure that means nothing.

**Assignment is greedy by distance, with deterministic tie-breaks.** Closest
line wins; ties break on label id then finding id, so the numbers never depend
on the order findings arrived in.

**Precision and recall are `None`, not `0.0`, when undefined.** A clean repo
with no findings has no precision: 0.0 would claim every prediction was wrong
and 1.0 would claim credit for predicting nothing. The report prints "n/a".

Dependency findings match on package name and ignore the line entirely, because
Trivy reports a vulnerable package and requirements.txt line attribution is
unreliable.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field

from shipcheck.eval.loader import ExpectedFinding
from shipcheck.models import Finding, Source


@dataclass(frozen=True, slots=True)
class Scorecard:
    true_positives: int
    false_positives: int
    false_negatives: int
    #: (label id, finding id) pairs, sorted. Kept so a surprising number can be
    #: audited rather than merely disbelieved.
    matched: tuple[tuple[str, str], ...] = field(default_factory=tuple)
    repo: str = ""

    @property
    def precision(self) -> float | None:
        reported = self.true_positives + self.false_positives
        return self.true_positives / reported if reported else None

    @property
    def recall(self) -> float | None:
        actual = self.true_positives + self.false_negatives
        return self.true_positives / actual if actual else None


def score_repo(
    expected: Sequence[ExpectedFinding],
    findings: Sequence[Finding],
    *,
    line_tolerance: int,
    rule_families: Mapping[str, str] | None = None,
    repo: str = "",
) -> Scorecard:
    """Score one repository's findings against its labels."""
    candidates: list[tuple[int, str, str, int, int]] = []

    for label_index, label in enumerate(expected):
        for finding_index, found in enumerate(findings):
            distance = _compatible(label, found, line_tolerance, rule_families)
            if distance is None:
                continue
            candidates.append((distance, label.id, str(found["id"]), label_index, finding_index))

    # Closest first; ties broken on ids so the result never depends on the
    # order findings arrived in.
    candidates.sort()

    used_labels: set[int] = set()
    used_findings: set[int] = set()
    matched: list[tuple[str, str]] = []

    for _, label_id, finding_id, label_index, finding_index in candidates:
        if label_index in used_labels or finding_index in used_findings:
            continue
        used_labels.add(label_index)
        used_findings.add(finding_index)
        matched.append((label_id, finding_id))

    return Scorecard(
        true_positives=len(matched),
        false_positives=len(findings) - len(used_findings),
        false_negatives=len(expected) - len(used_labels),
        matched=tuple(sorted(matched)),
        repo=repo,
    )


def aggregate(cards: Iterable[Scorecard]) -> Scorecard:
    """Sum scorecards across repositories."""
    cards = list(cards)
    matched: list[tuple[str, str]] = []
    for card in cards:
        matched.extend(card.matched)
    return Scorecard(
        true_positives=sum(c.true_positives for c in cards),
        false_positives=sum(c.false_positives for c in cards),
        false_negatives=sum(c.false_negatives for c in cards),
        matched=tuple(sorted(matched)),
    )


def _compatible(
    label: ExpectedFinding,
    found: Finding,
    line_tolerance: int,
    rule_families: Mapping[str, str] | None,
) -> int | None:
    """Distance if this finding could satisfy this label, else ``None``."""
    if label.path != found["path"]:
        return None

    if label.source is Source.TRIVY:
        # Package, never line. CVE rule ids cannot be mapped to a family, so
        # the rule-family tightening does not apply to dependency findings.
        package = found.get("package")
        if not package or not label.package:
            return None
        return 0 if package.lower() == label.package.lower() else None

    if rule_families is not None:
        # An unmapped rule is not credited: crediting it would let any rule
        # match any label, which is the thing the map exists to prevent.
        if rule_families.get(str(found["rule"])) != label.kind:
            return None

    distance = abs(int(found["line"]) - label.line)
    return distance if distance <= line_tolerance else None
