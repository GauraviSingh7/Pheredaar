"""
Run the scanners over a labelled corpus and score the result.

The harness itself executes nothing: it is handed a *suite* that knows how to
scan a repo, so the whole command is testable with a stub and no Docker.

Dedupe runs before scoring, exactly as it does in the real graph. Without it a
finding reported twice would count as one hit and one false positive, and the
precision number would be wrong in a way nobody would notice.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol

from shipcheck.dedupe import dedupe
from shipcheck.eval.loader import CorpusRepo
from shipcheck.eval.metrics import Scorecard, aggregate, score_repo
from shipcheck.models import Finding, Source, Status
from shipcheck.scanners.base import ScanResult

if TYPE_CHECKING:  # pragma: no cover - typing only
    from langchain_core.language_models.chat_models import BaseChatModel

    from shipcheck.llm.ledger import Ledger

#: Lines of slack allowed when matching a finding to a label. Scanners
#: attribute a multi-line statement to different lines, so some tolerance is
#: fair -- but it also hides misses, which is why strict numbers are reported
#: alongside and never replaced by these.
DEFAULT_LINE_TOLERANCE = 3


class ScannerSuite(Protocol):
    """Anything that can scan a corpus repo and return per-scanner output."""

    def scan(self, repo: CorpusRepo) -> Mapping[Source, ScanResult]: ...


@dataclass(frozen=True, slots=True)
class RepoReport:
    repo: str
    #: Matching on the exact line.
    strict: Scorecard
    #: Matching within DEFAULT_LINE_TOLERANCE lines.
    tolerant: Scorecard
    raw_findings: int
    deduped_findings: int
    collapsed: int
    #: Non-fatal scanner problems, prefixed with the scanner that reported them.
    errors: tuple[str, ...]
    labelled_findings: int

    #: Scored again after triage, against **all** the labels rather than only
    #: the surviving ones. A true positive that triage drops therefore becomes
    #: a false negative and costs recall, so precision can only improve by
    #: dropping genuine noise. None when no model was supplied.
    triaged_strict: Scorecard | None = None
    triaged_tolerant: Scorecard | None = None
    dropped: int = 0


@dataclass(frozen=True, slots=True)
class EvalReport:
    repos: tuple[RepoReport, ...]
    strict_total: Scorecard
    tolerant_total: Scorecard
    line_tolerance: int
    triaged_strict_total: Scorecard | None = None
    triaged_tolerant_total: Scorecard | None = None

    @property
    def had_errors(self) -> bool:
        """True when any scan was partial. A partial scan that reports nothing
        looks exactly like a clean one, so this is surfaced, never swallowed."""
        return any(report.errors for report in self.repos)


def run_eval(
    repos: Sequence[CorpusRepo],
    suite: ScannerSuite,
    *,
    line_tolerance: int = DEFAULT_LINE_TOLERANCE,
    rule_families: Mapping[str, str] | None = None,
    triage_model: BaseChatModel | None = None,
    ledger: Ledger | None = None,
) -> EvalReport:
    """Scan, dedupe and score; with a model supplied, triage and score again.

    The triage pass is additive. Without a model the report is exactly the
    Phase 1 baseline, which is the number every later phase is measured
    against and so must stay reproducible.
    """
    reports: list[RepoReport] = []

    for repo in repos:
        results = suite.scan(repo)

        pooled = [finding for result in results.values() for finding in result.findings]
        errors = tuple(
            f"{source.value}: {message}"
            for source, result in sorted(results.items(), key=lambda kv: kv[0].value)
            for message in result.errors
        )

        deduped = dedupe(pooled)

        triaged_strict = triaged_tolerant = None
        dropped = 0
        if triage_model is not None:
            from shipcheck.llm.ledger import Ledger as _Ledger
            from shipcheck.nodes.triage import triage

            judged = triage(
                deduped.findings,
                model=triage_model,
                ledger=ledger if ledger is not None else _Ledger(),
                label=repo.name,
            )
            kept: list[Finding] = [f for f in judged if f.get("status") is not Status.DROPPED]
            dropped = len(judged) - len(kept)
            triaged_strict = score_repo(
                repo.expected,
                kept,
                line_tolerance=0,
                rule_families=rule_families,
                repo=repo.name,
            )
            triaged_tolerant = score_repo(
                repo.expected,
                kept,
                line_tolerance=line_tolerance,
                rule_families=rule_families,
                repo=repo.name,
            )

        reports.append(
            RepoReport(
                repo=repo.name,
                strict=score_repo(
                    repo.expected,
                    deduped.findings,
                    line_tolerance=0,
                    rule_families=rule_families,
                    repo=repo.name,
                ),
                tolerant=score_repo(
                    repo.expected,
                    deduped.findings,
                    line_tolerance=line_tolerance,
                    rule_families=rule_families,
                    repo=repo.name,
                ),
                raw_findings=len(pooled),
                deduped_findings=len(deduped.findings),
                collapsed=deduped.collapsed,
                errors=errors,
                labelled_findings=len(repo.expected),
                triaged_strict=triaged_strict,
                triaged_tolerant=triaged_tolerant,
                dropped=dropped,
            )
        )

    return EvalReport(
        repos=tuple(reports),
        strict_total=aggregate(r.strict for r in reports),
        tolerant_total=aggregate(r.tolerant for r in reports),
        line_tolerance=line_tolerance,
        triaged_strict_total=(
            aggregate(r.triaged_strict for r in reports if r.triaged_strict)
            if triage_model is not None
            else None
        ),
        triaged_tolerant_total=(
            aggregate(r.triaged_tolerant for r in reports if r.triaged_tolerant)
            if triage_model is not None
            else None
        ),
    )
