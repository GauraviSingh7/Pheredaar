"""
Rendering the triage section.

The rule this file inherits is unchanged: a figure that has not been measured
says "not measured". The new obligation is the mirror of it -- once triage has
run, the row must stop saying "not measured" and start carrying the figure,
including when the figure is bad news.

So there are two tests here that matter more than the formatting ones: the
lift is reported even when it is negative, and the recall cost of triage is
printed next to the precision gain rather than left out of the table.
"""

from __future__ import annotations

from shipcheck.eval.metrics import Scorecard
from shipcheck.eval.report import render_markdown
from shipcheck.eval.run import EvalReport, RepoReport


def card(tp: int, fp: int, fn: int) -> Scorecard:
    return Scorecard(
        true_positives=tp, false_positives=fp, false_negatives=fn, matched=(), repo="demo"
    )


def report(*, triaged: bool, tp=1, fp=0, fn=0, dropped=1) -> EvalReport:
    raw = card(1, 1, 0)
    after = card(tp, fp, fn) if triaged else None
    row = RepoReport(
        repo="demo",
        strict=raw,
        tolerant=raw,
        raw_findings=2,
        deduped_findings=2,
        collapsed=0,
        errors=(),
        labelled_findings=1,
        triaged_strict=after,
        triaged_tolerant=after,
        dropped=dropped if triaged else 0,
    )
    return EvalReport(
        repos=(row,),
        strict_total=raw,
        tolerant_total=raw,
        line_tolerance=3,
        triaged_strict_total=after,
        triaged_tolerant_total=after,
    )


# ── before triage has ever run ──────────────────────────────────────────────


def test_without_triage_the_row_still_says_not_measured():
    text = render_markdown(report(triaged=False))
    assert "| Precision after triage | not measured |" in text


def test_without_triage_there_is_no_triage_section():
    assert "## Phase 2" not in render_markdown(report(triaged=False))


# ── once it has ─────────────────────────────────────────────────────────────


def test_the_measured_precision_replaces_not_measured():
    text = render_markdown(report(triaged=True))
    assert "| Precision after triage | not measured |" not in text
    assert "100.0%" in text


def test_the_lift_is_stated():
    text = render_markdown(report(triaged=True))
    assert "## Phase 2" in text
    assert "lift" in text.lower()


def test_the_recall_cost_is_printed_beside_the_precision_gain():
    """
    Precision alone is a number triage can always improve by dropping more.
    Printing recall next to it is what makes the pair meaningful, so the table
    must carry both or neither.
    """
    text = render_markdown(report(triaged=True, tp=0, fp=0, fn=1, dropped=2))
    section = text.split("## Phase 2")[1].split("##")[0]
    assert "recall" in section.lower()


def test_a_negative_lift_is_reported_not_hidden():
    """
    The test that keeps this honest. Triage that makes precision worse is a
    result, and it is the result that would most tempt someone to leave the
    section out until the prompt is better.
    """
    text = render_markdown(report(triaged=True, tp=1, fp=3, fn=0, dropped=0))
    section = text.split("## Phase 2")[1].split("##")[0]
    assert "25.0%" in section


def test_the_number_dropped_is_shown():
    section = render_markdown(report(triaged=True, dropped=7)).split("## Phase 2")[1]
    assert "7" in section


def test_dropping_everything_shows_undefined_precision_not_perfect():
    """Scoring an empty set must read as n/a. A table saying 100% here would
    be the reward hack printed as a success."""
    text = render_markdown(report(triaged=True, tp=0, fp=0, fn=1, dropped=2))
    section = text.split("## Phase 2")[1].split("##")[0]
    assert "n/a" in section
