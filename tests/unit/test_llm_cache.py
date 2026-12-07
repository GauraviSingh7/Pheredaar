"""
The response cache.

Two reasons it exists, and the second is the one that matters.

Free-tier Gemini is rate-limited to single-digit requests per minute, so
re-running the eval over a corpus would take longer than the measurement is
worth. That is the obvious reason.

The real reason is reproducibility. `docs/BENCHMARKS.md` must be re-derivable,
and a figure that shifts between runs because a model answered differently is
reporting noise. Temperature zero narrows that; a cache keyed on the exact
prompt closes it. A rerun that hits the cache produces the same numbers by
construction, and a rerun that misses is visible as a miss rather than
silently different.

One deliberate property: the cache stores a *hash* of the prompt, never the
prompt. Prompts are built from repository source, so a cache that kept them
would be an unencrypted second copy of someone's private code sitting in a
state directory, outliving the scan that produced it.
"""

from __future__ import annotations

import sqlite3

import pytest
from langchain_core.messages import HumanMessage

from shipcheck.llm.cache import CachedChatModel, ResponseCache
from shipcheck.llm.client import ScriptedChatModel


@pytest.fixture
def cache(tmp_path) -> ResponseCache:
    return ResponseCache(tmp_path / "responses.sqlite")


# ── the cache itself ────────────────────────────────────────────────────────


def test_a_stored_reply_comes_back(cache):
    cache.put("k", "the reply")
    assert cache.get("k") == "the reply"


def test_an_unknown_key_is_a_miss_not_an_error(cache):
    assert cache.get("never-stored") is None


def test_the_cache_persists_across_instances(cache, tmp_path):
    cache.put("k", "durable")
    assert ResponseCache(tmp_path / "responses.sqlite").get("k") == "durable"


def test_the_key_is_a_hash_of_everything_that_changes_the_answer(cache):
    a = cache.key(model="gemini-2.5-flash", prompt="p", schema="Triage")
    b = cache.key(model="gemini-2.5-flash", prompt="p", schema="Triage")
    assert a == b


@pytest.mark.parametrize(
    "changed",
    [
        {"model": "gemini-9.9-pro"},
        {"prompt": "a different prompt"},
        {"schema": "Explanation"},
    ],
)
def test_changing_any_input_changes_the_key(cache, changed):
    base = {"model": "gemini-2.5-flash", "prompt": "p", "schema": "Triage"}
    assert cache.key(**base) != cache.key(**{**base, **changed})


def test_switching_models_does_not_reuse_the_old_answer(cache):
    """
    The subtle one. Comparing two models on the same corpus is the whole
    point of a benchmark, and a cache keyed only on the prompt would serve
    the first model's answers to the second and report them as its own.
    """
    old = cache.key(model="a", prompt="p", schema="S")
    cache.put(old, "answer from model a")
    assert cache.get(cache.key(model="b", prompt="p", schema="S")) is None


# ── the prompt itself is never written down ─────────────────────────────────


def test_the_prompt_text_is_never_stored(cache, tmp_path):
    """Prompts are built from repository source. A cache that kept them would
    be a second, unencrypted copy of someone's private code."""
    secret_source = "SECRET_BUSINESS_LOGIC_MARKER"
    key = cache.key(model="m", prompt=f"review this: {secret_source}", schema="S")
    cache.put(key, "fine")

    raw = (tmp_path / "responses.sqlite").read_bytes()
    assert secret_source.encode() not in raw


def test_stored_keys_are_fixed_length_digests(cache):
    key = cache.key(model="m", prompt="x" * 10_000, schema="S")
    assert len(key) == 64 and all(c in "0123456789abcdef" for c in key)


# ── wrapping a model ────────────────────────────────────────────────────────


def test_a_repeated_prompt_does_not_reach_the_model(cache):
    inner = ScriptedChatModel(["only answered once"])
    wrapped = CachedChatModel(inner=inner, store=cache)

    first = wrapped.invoke([HumanMessage("same prompt")])
    second = wrapped.invoke([HumanMessage("same prompt")])

    assert first.content == second.content == "only answered once"
    assert inner.call_count == 1, "the second call was not served from cache"


def test_a_different_prompt_does_reach_the_model(cache):
    inner = ScriptedChatModel(["a", "b"])
    wrapped = CachedChatModel(inner=inner, store=cache)
    wrapped.invoke([HumanMessage("one")])
    wrapped.invoke([HumanMessage("two")])
    assert inner.call_count == 2


def test_the_cache_survives_a_new_wrapper(cache):
    """A rerun of `shipcheck eval` is a new process, which is the case that
    matters -- otherwise the cache saves nothing."""
    first = ScriptedChatModel(["cached reply"])
    CachedChatModel(inner=first, store=cache).invoke([HumanMessage("p")])

    second = ScriptedChatModel([])  # would raise if called
    assert CachedChatModel(inner=second, store=cache).invoke([HumanMessage("p")]).content == (
        "cached reply"
    )
    assert second.call_count == 0


def test_hits_and_misses_are_counted(cache):
    """The eval report should be able to say how much of a run was cached;
    a measurement that was 100% cache is a different claim from a fresh one."""
    wrapped = CachedChatModel(inner=ScriptedChatModel(["a"]), store=cache)
    wrapped.invoke([HumanMessage("p")])
    wrapped.invoke([HumanMessage("p")])
    assert (wrapped.hits, wrapped.misses) == (1, 1)


def test_a_failing_call_is_not_cached(cache):
    """Caching a failure would make one rate-limit error permanent."""
    inner = ScriptedChatModel([])  # raises: script exhausted
    wrapped = CachedChatModel(inner=inner, store=cache)
    with pytest.raises(AssertionError):
        wrapped.invoke([HumanMessage("p")])

    recovered = ScriptedChatModel(["worked this time"])
    assert (
        CachedChatModel(inner=recovered, store=cache).invoke([HumanMessage("p")]).content
        == "worked this time"
    )


def test_a_corrupt_cache_file_is_reported_not_ignored(tmp_path):
    """
    Silently treating a corrupt cache as empty would turn a bad state
    directory into a surprise bill and a slow run, with no indication why.
    """
    path = tmp_path / "broken.sqlite"
    path.write_bytes(b"this is not a database")
    with pytest.raises(sqlite3.DatabaseError):
        ResponseCache(path).get("k")


def test_the_cache_can_be_disabled(cache):
    """A fresh measurement has to be possible on demand."""
    inner = ScriptedChatModel(["a", "b"])
    wrapped = CachedChatModel(inner=inner, store=cache, enabled=False)
    wrapped.invoke([HumanMessage("p")])
    wrapped.invoke([HumanMessage("p")])
    assert inner.call_count == 2
