"""
Render the benchmark table.

One rule governs this file: **a figure we have not measured says
"not measured".** Writing 0 for "suppression attempts caught by gate 3" before
gate 3 exists would put a fabricated number into the one document whose entire
purpose is numbers that were actually measured.
"""

from __future__ import annotations

from shipcheck.config import ALL_IMAGES
from shipcheck.eval.metrics import Scorecard
from shipcheck.eval.run import EvalReport

NOT_MEASURED = "not measured"


def _pct(value: float | None) -> str:
    """Undefined is "n/a". 0.0 would claim every prediction was wrong, and 1.0
    would claim credit for predicting nothing."""
    return "n/a" if value is None else f"{value * 100:.1f}%"


def _lift(before: float | None, after: float | None) -> str:
    """Stated in percentage points, and signed.

    A negative lift is a result, not a reason to leave the section out. The
    sign is explicit because "a lift of 5%" reads as an improvement whichever
    direction it went.
    """
    if before is None or after is None:
        return "not computable (precision undefined on one side)"
    points = (after - before) * 100
    return f"{points:+.1f} percentage points ({_pct(before)} to {_pct(after)})"


def _counts(card: Scorecard) -> str:
    return f"{card.true_positives} / {card.false_positives} / {card.false_negatives}"


def render_markdown(report: EvalReport) -> str:
    lines: list[str] = []
    add = lines.append

    add("# ShipCheck benchmarks")
    add("")
    add(
        "Every number here was produced by `shipcheck eval` against the labelled "
        "corpus in `tests/eval/`. Nothing in this file is estimated, and nothing "
        "is carried over from another tool's published figures."
    )
    add("")

    # --- provenance ---------------------------------------------------------
    add("## What produced these numbers")
    add("")
    add(
        "Scanner images are pinned by digest, because a tag is mutable and a "
        "benchmark against a moving image is not reproducible."
    )
    add("")
    add("| Scanner | Version | Digest |")
    add("|---|---|---|")
    for image in ALL_IMAGES:
        add(f"| {image.repository} | `{image.tag}` | `{image.digest}` |")
    add("")
    add(
        f"Line tolerance: a finding matches a label within "
        f"**{report.line_tolerance} lines**. Strict figures require the exact line."
    )
    add("")

    # --- detection ----------------------------------------------------------
    add("## Phase 1 — raw scanner detection, no LLM")
    add("")
    add(
        "Counts are true positives / false positives / false negatives. "
        "Precision is measured mainly by the deliberately clean repo, where "
        "every finding reported is a false positive by definition."
    )
    add("")
    add(
        "| Repo | Labelled | Found | Deduped | Collapsed | "
        "TP/FP/FN (tolerant) | Precision (tolerant) | Recall (tolerant) | "
        "Precision (strict) | Recall (strict) |"
    )
    add("|---|---|---|---|---|---|---|---|---|---|")
    for row in report.repos:
        add(
            f"| `{row.repo}` | {row.labelled_findings} | {row.raw_findings} | "
            f"{row.deduped_findings} | {row.collapsed} | {_counts(row.tolerant)} | "
            f"{_pct(row.tolerant.precision)} | {_pct(row.tolerant.recall)} | "
            f"{_pct(row.strict.precision)} | {_pct(row.strict.recall)} |"
        )
    add(
        f"| **total** | "
        f"{sum(r.labelled_findings for r in report.repos)} | "
        f"{sum(r.raw_findings for r in report.repos)} | "
        f"{sum(r.deduped_findings for r in report.repos)} | "
        f"{sum(r.collapsed for r in report.repos)} | "
        f"{_counts(report.tolerant_total)} | "
        f"**{_pct(report.tolerant_total.precision)}** | "
        f"**{_pct(report.tolerant_total.recall)}** | "
        f"{_pct(report.strict_total.precision)} | "
        f"{_pct(report.strict_total.recall)} |"
    )
    add("")

    # --- partial scans ------------------------------------------------------
    if report.had_errors:
        add("## Partial scans")
        add("")
        add(
            "A scan that half-failed reports fewer findings, which looks "
            "identical to a clean repository. The numbers above are therefore "
            "understated wherever a scanner reported a problem:"
        )
        add("")
        for row in report.repos:
            for message in row.errors:
                add(f"- `{row.repo}` — {message}")
        add("")

    # --- phase 2: what triage changed ---------------------------------------
    if report.triaged_tolerant_total is not None:
        before = report.tolerant_total
        after = report.triaged_tolerant_total
        add("## Phase 2 — after LLM triage")
        add("")
        add(
            "Triage sees Semgrep findings only. Secrets and dependency "
            "findings are never sent to a model, so they are unchanged here "
            "by construction."
        )
        add("")
        add(
            "The after-triage scorecard is the **kept** findings against "
            "**all** the labels. A true positive that triage drops therefore "
            "becomes a false negative and costs recall -- precision can only "
            "improve by dropping genuine noise. Dropping everything gives "
            "undefined precision, not perfect precision."
        )
        add("")
        add("| | Before triage | After triage |")
        add("|---|---|---|")
        add(f"| Precision (tolerant) | {_pct(before.precision)} | {_pct(after.precision)} |")
        add(f"| Recall (tolerant) | {_pct(before.recall)} | {_pct(after.recall)} |")
        add(f"| TP / FP / FN | {_counts(before)} | {_counts(after)} |")
        add(f"| Findings dropped | - | {sum(r.dropped for r in report.repos)} |")
        add("")
        add(f"**Precision lift: {_lift(before.precision, after.precision)}.** ")
        add("")
        add("| Repo | Dropped | Precision before | Precision after | Recall after |")
        add("|---|---|---|---|---|")
        for row in report.repos:
            if row.triaged_tolerant is None:
                continue
            add(
                f"| `{row.repo}` | {row.dropped} | "
                f"{_pct(row.tolerant.precision)} | "
                f"{_pct(row.triaged_tolerant.precision)} | "
                f"{_pct(row.triaged_tolerant.recall)} |"
            )
        add("")

    # --- not yet measured ---------------------------------------------------
    add("## Not yet measured")
    add("")
    add(
        "These are in the design and have no number because the phase that "
        "produces them has not been built. They are listed so the gaps are "
        "visible rather than absent."
    )
    add("")
    add("| Metric | Value | Comes from |")
    add("|---|---|---|")
    if report.triaged_tolerant_total is None:
        add(f"| Precision after triage | {NOT_MEASURED} | Phase two |")
    add(f"| Fixes passing all gates | {NOT_MEASURED} | Phase three |")
    add(f"| Suppression attempts caught | {NOT_MEASURED} | Phase three, gate three |")
    add(f"| Cost per repo | {NOT_MEASURED} | Phase two |")
    add(f"| Tokens per repo | {NOT_MEASURED} | Phase two |")
    add(f"| Single-prompt baseline | {NOT_MEASURED} | Phase five |")
    add("")

    # --- caveats ------------------------------------------------------------
    add("## Known limitations of these figures")
    add("")
    add(
        "- Dedupe is exact-fingerprint and the fingerprint includes the rule id, "
        "so the same problem reported by two scanners under different rule names "
        "is **not** collapsed. That cost appears honestly in precision rather "
        "than being hidden."
    )
    add(
        "- Matching is by location only. Mapping a scanner rule id to a "
        "vulnerability family needs a hand-maintained table, which would itself "
        "become a source of silent wrongness, so a finding on a labelled line is "
        "credited whatever rule produced it. This flatters precision."
    )
    add(
        "- The tier-one corpus is synthetic and small. Real repositories hide "
        "vulnerabilities behind more indirection and produce far more noise, so "
        "treat these as an upper bound, not a prediction."
    )
    add("")

    return "\n".join(lines) + "\n"
