"""
The seam every LLM node is built on.

Nodes never construct a model. One is handed to them, typed as langchain's
`BaseChatModel`, which buys three things that matter more than convenience:

  * every node is testable offline, with no API key and no network;
  * the spec's rule that untrusted text must not reach `verify` or `open_pr`
    becomes testable, by handing those a model that raises on any call;
  * swapping Gemini for something else later touches one module.

`ForbiddenChatModel` is the load-bearing one. The spec's third rule --
untrusted repo text must never influence whether a patch passes the gates --
is unsatisfiable read literally, because the patch *is* untrusted-derived text
and it has to be pushed. The enforceable version is "no LLM call is reachable
from verify or open_pr", and that is only enforceable if calling one is loud.
"""

from __future__ import annotations

import pytest
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, HumanMessage

from shipcheck.llm.client import (
    ForbiddenChatModel,
    ForbiddenModelCall,
    ScriptedChatModel,
    build_gemini,
)

# ── the scripted model, used by every node test ─────────────────────────────


def test_scripted_model_returns_its_script_in_order():
    model = ScriptedChatModel(["first", "second"])
    assert model.invoke([HumanMessage("a")]).content == "first"
    assert model.invoke([HumanMessage("b")]).content == "second"


def test_scripted_model_is_a_real_chat_model():
    """Nodes are typed against BaseChatModel, so the fake must genuinely be
    one -- otherwise the tests exercise a different interface than production."""
    assert isinstance(ScriptedChatModel(["x"]), BaseChatModel)


def test_scripted_model_records_what_it_was_asked():
    """Prompt-containment tests need to inspect the exact text sent."""
    model = ScriptedChatModel(["ok"])
    model.invoke([HumanMessage("the prompt body")])
    assert "the prompt body" in model.prompts[0]


def test_running_out_of_script_is_an_error_not_a_repeat():
    """
    A fake that repeats its last answer forever hides the bug where a node
    calls the model more times than intended -- which, on a metered API, is
    the bug you find out about from the bill.
    """
    model = ScriptedChatModel(["only one"])
    model.invoke([HumanMessage("a")])
    with pytest.raises(AssertionError, match="exhausted"):
        model.invoke([HumanMessage("b")])


def test_scripted_model_counts_calls():
    model = ScriptedChatModel(["a", "b"])
    model.invoke([HumanMessage("1")])
    assert model.call_count == 1


def test_scripted_model_accepts_ai_messages_too():
    model = ScriptedChatModel([AIMessage("prebuilt")])
    assert model.invoke([HumanMessage("a")]).content == "prebuilt"


# ── the forbidden model: the rule-three enforcement ─────────────────────────


def test_the_forbidden_model_raises_on_any_call():
    with pytest.raises(ForbiddenModelCall):
        ForbiddenChatModel().invoke([HumanMessage("anything")])


def test_the_forbidden_model_names_where_it_was_called_from():
    """The failure has to say which stage broke the rule, or the test that
    catches it is a puzzle rather than a report."""
    with pytest.raises(ForbiddenModelCall, match="verify"):
        ForbiddenChatModel(stage="verify").invoke([HumanMessage("x")])


def test_the_forbidden_model_is_also_a_real_chat_model():
    assert isinstance(ForbiddenChatModel(), BaseChatModel)


def test_the_forbidden_model_does_not_echo_the_prompt_in_its_error():
    """
    It must refuse without quoting the message content.

    The prompts that reach this model are built from untrusted repository
    text. An error that echoes them copies that text into a traceback, a CI
    log, and quite possibly a pull request comment -- which is the kind of
    reach the rule exists to prevent.
    """
    secret_ish = "ATTACKER-CONTROLLED-MARKER"
    with pytest.raises(ForbiddenModelCall) as caught:
        ForbiddenChatModel(stage="open_pr").invoke([HumanMessage(secret_ish)])
    assert secret_ish not in str(caught.value)


# ── the real client ─────────────────────────────────────────────────────────


def test_building_gemini_without_a_key_is_a_clear_error(monkeypatch):
    for var in ("GOOGLE_API_KEY", "GEMINI_API_KEY"):
        monkeypatch.delenv(var, raising=False)
    with pytest.raises(RuntimeError, match="GEMINI_API_KEY"):
        build_gemini()


def test_building_gemini_reads_the_key_from_the_environment(monkeypatch):
    """Never a function argument and never a file in the repo: a key passed
    around as a value is a key that ends up in a log or a traceback."""
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)
    monkeypatch.setenv("GEMINI_API_KEY", "test-key-not-real")
    model = build_gemini()
    assert isinstance(model, BaseChatModel)


def test_gemini_temperature_is_zero_by_default(monkeypatch):
    """
    Benchmarks have to be reproducible. A non-zero temperature means the
    precision figure moves between runs for reasons that have nothing to do
    with the code, and `docs/BENCHMARKS.md` would be reporting noise.
    """
    monkeypatch.setenv("GEMINI_API_KEY", "test-key-not-real")
    assert build_gemini().temperature == 0.0


def test_the_model_name_is_pinned_not_latest(monkeypatch):
    """
    Same reasoning as pinning the scanner images by digest: an alias that
    moves under you makes every past measurement unreproducible.
    """
    monkeypatch.setenv("GEMINI_API_KEY", "test-key-not-real")
    name = build_gemini().model
    assert "latest" not in name, f"{name} is a moving alias"


def test_the_key_is_not_repeated_in_the_repr(monkeypatch):
    """A model object ends up in a traceback or a log line eventually."""
    monkeypatch.setenv("GEMINI_API_KEY", "sk-should-never-appear")
    assert "sk-should-never-appear" not in repr(build_gemini())
