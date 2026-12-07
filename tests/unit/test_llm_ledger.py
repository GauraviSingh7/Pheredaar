"""
The token and cost ledger.

The spec wants cost and token count per repo in the benchmark table. Two
decisions here are about honesty rather than arithmetic.

**A call whose usage the provider did not report is not a free call.** It is
counted separately as unknown, because recording it as zero tokens would
understate spend by exactly the amount nobody noticed.

**Prices are not hard-coded.** Published rates change, and a stale constant in
this file would misreport cost confidently and indefinitely. With no rate
configured, cost is `None`, which the report renders as `not measured` --
consistent with the rule that no number appears which was not measured. Supply
a rate and the arithmetic happens.
"""

from __future__ import annotations

import pytest
from langchain_core.messages import AIMessage

from shipcheck.llm.ledger import Ledger, Rate, Usage, usage_from_message

# ── reading usage off a reply ───────────────────────────────────────────────


def test_usage_is_read_from_the_providers_metadata():
    message = AIMessage(
        content="hi",
        usage_metadata={"input_tokens": 120, "output_tokens": 30, "total_tokens": 150},
    )
    assert usage_from_message(message) == Usage(input_tokens=120, output_tokens=30)


def test_a_reply_with_no_usage_metadata_reports_none_not_zero():
    """
    Zero would be a lie that balances the books. None says "the provider did
    not tell us", which is a different and reportable fact.
    """
    assert usage_from_message(AIMessage(content="hi")) is None


def test_a_genuine_zero_is_read_as_zero_not_as_missing():
    """Distinct from the case above: here the provider did report, and what
    it reported was nothing. That is a measurement, not an absence."""
    message = AIMessage(
        content="hi",
        usage_metadata={"input_tokens": 5, "output_tokens": 0, "total_tokens": 5},
    )
    assert usage_from_message(message) == Usage(input_tokens=5, output_tokens=0)


# ── totals ──────────────────────────────────────────────────────────────────


def test_tokens_add_up_across_calls():
    ledger = Ledger()
    ledger.record(label="repo-a", model="m", usage=Usage(10, 2))
    ledger.record(label="repo-a", model="m", usage=Usage(5, 1))
    assert ledger.total == Usage(input_tokens=15, output_tokens=3)


def test_an_empty_ledger_totals_zero():
    assert Ledger().total == Usage(0, 0)


def test_usage_is_attributed_per_label():
    ledger = Ledger()
    ledger.record(label="repo-a", model="m", usage=Usage(10, 2))
    ledger.record(label="repo-b", model="m", usage=Usage(1, 1))
    assert ledger.by_label()["repo-a"] == Usage(10, 2)
    assert ledger.by_label()["repo-b"] == Usage(1, 1)


def test_calls_are_counted():
    ledger = Ledger()
    ledger.record(label="r", model="m", usage=Usage(1, 1))
    ledger.record(label="r", model="m", usage=None)
    assert ledger.calls == 2


def test_a_call_with_unreported_usage_is_counted_as_unknown():
    ledger = Ledger()
    ledger.record(label="r", model="m", usage=None)
    assert ledger.unknown_calls == 1
    assert ledger.total == Usage(0, 0)


def test_cache_hits_are_counted_apart_from_real_calls():
    """A measurement served entirely from cache is a different claim from a
    fresh one, so the report has to be able to say which it was."""
    ledger = Ledger()
    ledger.record(label="r", model="m", usage=Usage(10, 2))
    ledger.record_cache_hit(label="r", model="m")
    assert (ledger.calls, ledger.cache_hits) == (1, 1)
    assert ledger.total == Usage(10, 2), "a cache hit must not add tokens"


# ── cost ────────────────────────────────────────────────────────────────────


def test_cost_is_none_when_no_rate_is_configured():
    ledger = Ledger()
    ledger.record(label="r", model="gemini-2.5-flash", usage=Usage(1_000, 1_000))
    assert ledger.cost_usd() is None


def test_cost_is_computed_from_a_supplied_rate():
    ledger = Ledger(rates={"m": Rate(input_per_mtok=1.0, output_per_mtok=10.0)})
    ledger.record(label="r", model="m", usage=Usage(1_000_000, 1_000_000))
    assert ledger.cost_usd() == pytest.approx(11.0)


def test_cost_is_prorated_below_a_million_tokens():
    ledger = Ledger(rates={"m": Rate(input_per_mtok=2.0, output_per_mtok=0.0)})
    ledger.record(label="r", model="m", usage=Usage(500_000, 0))
    assert ledger.cost_usd() == pytest.approx(1.0)


def test_cost_is_none_if_any_model_used_has_no_rate():
    """
    Partial arithmetic is worse than none. Summing the models we happen to
    have a rate for produces a confident number that is quietly too small.
    """
    ledger = Ledger(rates={"known": Rate(1.0, 1.0)})
    ledger.record(label="r", model="known", usage=Usage(10, 10))
    ledger.record(label="r", model="unpriced", usage=Usage(10, 10))
    assert ledger.cost_usd() is None


def test_cost_per_label_follows_the_same_rule():
    ledger = Ledger(rates={"m": Rate(input_per_mtok=1.0, output_per_mtok=0.0)})
    ledger.record(label="repo-a", model="m", usage=Usage(1_000_000, 0))
    ledger.record(label="repo-b", model="m", usage=Usage(0, 0))
    assert ledger.cost_usd(label="repo-a") == pytest.approx(1.0)
    assert ledger.cost_usd(label="repo-b") == pytest.approx(0.0)


def test_unknown_usage_makes_cost_unmeasurable():
    """
    If the provider did not report usage for a call, the cost of that call is
    genuinely unknown, so the total cannot be stated. Saying so beats
    reporting the cost of the calls we did see as if it were the whole bill.
    """
    ledger = Ledger(rates={"m": Rate(1.0, 1.0)})
    ledger.record(label="r", model="m", usage=Usage(10, 10))
    ledger.record(label="r", model="m", usage=None)
    assert ledger.cost_usd() is None


def test_a_ledger_with_no_calls_costs_nothing_rather_than_unknown():
    """Phase 1 ran no model calls at all, and zero is the honest figure for
    that -- distinct from "we could not tell"."""
    assert Ledger(rates={}).cost_usd() == 0.0
