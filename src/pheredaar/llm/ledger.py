"""
Token and cost accounting.

Two honesty rules are built in.

A call whose usage the provider did not report is counted as *unknown*, never
as zero. Zero would be a lie that balances the books, and it would understate
spend by exactly the amount nobody noticed.

Prices are supplied, not hard-coded. Published rates move, and a stale
constant here would misreport cost confidently and forever. With no rate
configured, `cost_usd` returns None and the report renders `not measured`.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from langchain_core.messages import BaseMessage

_PER_MILLION = 1_000_000


@dataclass(frozen=True)
class Usage:
    """Tokens for one call, or a total."""

    input_tokens: int = 0
    output_tokens: int = 0

    @property
    def total_tokens(self) -> int:
        return self.input_tokens + self.output_tokens

    def __add__(self, other: Usage) -> Usage:
        return Usage(
            input_tokens=self.input_tokens + other.input_tokens,
            output_tokens=self.output_tokens + other.output_tokens,
        )


@dataclass(frozen=True)
class Rate:
    """Price in US dollars per million tokens."""

    input_per_mtok: float
    output_per_mtok: float

    def cost(self, usage: Usage) -> float:
        return (
            usage.input_tokens * self.input_per_mtok + usage.output_tokens * self.output_per_mtok
        ) / _PER_MILLION


def usage_from_message(message: BaseMessage) -> Usage | None:
    """Read token counts off a reply, or None if the provider reported none."""
    metadata: Any = getattr(message, "usage_metadata", None)
    if not isinstance(metadata, dict):
        return None
    return Usage(
        input_tokens=int(metadata.get("input_tokens") or 0),
        output_tokens=int(metadata.get("output_tokens") or 0),
    )


@dataclass
class _Entry:
    label: str
    model: str
    usage: Usage | None
    cache_hit: bool = False


@dataclass
class Ledger:
    """Records every model call, so the benchmark can state what it cost."""

    rates: dict[str, Rate] = field(default_factory=dict)
    entries: list[_Entry] = field(default_factory=list)

    def record(self, *, label: str, model: str, usage: Usage | None) -> None:
        self.entries.append(_Entry(label=label, model=model, usage=usage))

    def record_cache_hit(self, *, label: str, model: str) -> None:
        """A hit costs nothing but is not the same as never having asked."""
        self.entries.append(_Entry(label=label, model=model, usage=Usage(0, 0), cache_hit=True))

    def record_message(self, *, label: str, model: str, message: BaseMessage) -> None:
        self.record(label=label, model=model, usage=usage_from_message(message))

    # ── counts ──────────────────────────────────────────────────────────────

    @property
    def calls(self) -> int:
        """Real calls to a provider. Cache hits are not calls."""
        return sum(1 for entry in self.entries if not entry.cache_hit)

    @property
    def cache_hits(self) -> int:
        return sum(1 for entry in self.entries if entry.cache_hit)

    @property
    def unknown_calls(self) -> int:
        return sum(1 for entry in self.entries if entry.usage is None)

    @property
    def total(self) -> Usage:
        total = Usage(0, 0)
        for entry in self.entries:
            if entry.usage is not None:
                total = total + entry.usage
        return total

    def by_label(self) -> dict[str, Usage]:
        totals: dict[str, Usage] = {}
        for entry in self.entries:
            if entry.usage is None:
                continue
            totals[entry.label] = totals.get(entry.label, Usage(0, 0)) + entry.usage
        return totals

    # ── cost ────────────────────────────────────────────────────────────────

    def cost_usd(self, *, label: str | None = None) -> float | None:
        """Dollars spent, or None when that cannot honestly be stated.

        None is returned when any relevant call used a model with no
        configured rate, or when any relevant call had no usage reported.
        Partial arithmetic is worse than none: summing only the priced calls
        produces a confident number that is quietly too small.
        """
        relevant = [e for e in self.entries if label is None or e.label == label]
        if any(entry.usage is None for entry in relevant):
            return None

        cost = 0.0
        for entry in relevant:
            assert entry.usage is not None  # narrowed above
            if entry.cache_hit:
                continue
            rate = self.rates.get(entry.model)
            if rate is None:
                return None
            cost += rate.cost(entry.usage)
        return cost
