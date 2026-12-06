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
