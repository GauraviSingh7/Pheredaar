"""
The chat-model seam.

Nodes never build a model; one is handed to them as a `BaseChatModel`. That
keeps every node testable with no key and no network, and it makes the
untrusted-text rule enforceable: hand `verify` and `open_pr` a
`ForbiddenChatModel` and any prompt they try to send becomes a loud failure
rather than a quiet API call.
"""

from __future__ import annotations

import json
import os
from collections.abc import Sequence
from typing import Any

from langchain_core.callbacks import CallbackManagerForLLMRun
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from langchain_core.runnables import Runnable, RunnableLambda
from pydantic import BaseModel, Field, ValidationError

#: Pinned for the same reason the scanner images are pinned by digest: an
#: alias that moves under us makes every past measurement unreproducible.
#: Overridable so a different tier can be measured without editing code.
DEFAULT_GEMINI_MODEL = "gemini-2.5-flash"

_KEY_VARS = ("GEMINI_API_KEY", "GOOGLE_API_KEY")


class ForbiddenModelCall(RuntimeError):
    """A stage that must never prompt a model tried to.

    Deliberately carries the stage name and nothing else. The prompts reaching
    these stages are built from untrusted repository text, and an error that
    quoted them would copy that text into a traceback, a CI log, and possibly
    a pull request comment.
    """


class StructuredOutputError(ValueError):
    """A model reply that did not validate against the requested schema."""


class ScriptedChatModel(BaseChatModel):
    """A chat model that returns canned replies, in order.

    Genuinely a `BaseChatModel`, so node tests exercise the same interface as
    production. Running past the end of the script is an error rather than a
    repeat of the last reply: a fake that repeats forever hides the bug where
    a node calls the model more often than intended, which on a metered API is
    the bug you learn about from the bill.
    """

    responses: list[Any] = Field(default_factory=list)
    prompts: list[str] = Field(default_factory=list)
    call_count: int = 0

    def __init__(self, responses: Sequence[Any] | None = None, **kwargs: Any) -> None:
        super().__init__(responses=list(responses or ()), **kwargs)

    @property
    def _llm_type(self) -> str:
        return "scripted"

    def _generate(
        self,
        messages: list[BaseMessage],
        stop: list[str] | None = None,
        run_manager: CallbackManagerForLLMRun | None = None,
        **kwargs: Any,
    ) -> ChatResult:
        self.prompts.append("\n".join(str(message.content) for message in messages))
        if self.call_count >= len(self.responses):
            raise AssertionError(
                f"script exhausted: the node made call {self.call_count + 1} "
                f"but only {len(self.responses)} reply/replies were scripted"
            )
        reply = self.responses[self.call_count]
        self.call_count += 1
        message = reply if isinstance(reply, BaseMessage) else AIMessage(content=str(reply))
        return ChatResult(generations=[ChatGeneration(message=message)])

    def with_structured_output(
        self, schema: type[BaseModel], **kwargs: Any
    ) -> Runnable[Any, BaseModel]:
        """Validate the scripted reply against the schema.

        The fake validates rather than trusting its own script, so a test
        cannot accidentally assert on a shape the real schema would reject.
        """

        def parse(messages: Any) -> BaseModel:
            raw = self.invoke(messages).content
            return validate_structured(str(raw), schema)

        return RunnableLambda(parse)


class ForbiddenChatModel(BaseChatModel):
    """A model that refuses every call, naming the stage that made it.

    This is how the spec's third rule is enforced. Read literally the rule is
    unsatisfiable -- the patch *is* untrusted-derived text and it has to be
    pushed -- so the enforceable version is "no LLM call is reachable from
    verify or open_pr". That is only enforceable if making one is loud.
    """

    stage: str = "a stage that must not prompt a model"

    @property
    def _llm_type(self) -> str:
        return "forbidden"

    def _generate(
        self,
        messages: list[BaseMessage],
        stop: list[str] | None = None,
        run_manager: CallbackManagerForLLMRun | None = None,
        **kwargs: Any,
    ) -> ChatResult:
        raise ForbiddenModelCall(
            f"{self.stage} attempted a model call; untrusted repository text "
            f"must not be able to influence this stage"
        )

    def with_structured_output(
        self, schema: type[BaseModel], **kwargs: Any
    ) -> Runnable[Any, BaseModel]:
        return RunnableLambda(lambda _messages: self.invoke([]))


def validate_structured(raw: str, schema: type[BaseModel]) -> BaseModel:
    """Turn a model's reply into a schema instance, or fail.

    The spec requires structured output rather than prose parsing. What makes
    that real is this function: the reply is JSON, validated against a pydantic
    schema, and anything else is an error. No regex over prose, and no
    "best effort" field extraction that silently invents a default.
    """
    text = raw.strip()
    # Models wrap JSON in a fenced block often enough that refusing it would
    # be pedantry rather than safety. The fence is stripped; the contents
    # still have to validate.
    if text.startswith("```"):
        text = text.split("\n", 1)[-1] if "\n" in text else ""
        if text.rstrip().endswith("```"):
            text = text.rstrip()[: -len("```")]
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise StructuredOutputError(f"reply was not JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise StructuredOutputError(f"reply was {type(payload).__name__}, expected an object")
    try:
        return schema.model_validate(payload)
    except ValidationError as exc:
        raise StructuredOutputError(f"reply did not match {schema.__name__}: {exc}") from exc


def build_gemini(*, model: str | None = None, temperature: float = 0.0) -> BaseChatModel:
    """The real client. Reads the key from the environment, never an argument.

    A key passed around as a function argument is a key that turns up in a
    traceback or a log line. `temperature` defaults to 0 because
    `docs/BENCHMARKS.md` has to be reproducible -- a figure that moves between
    runs for reasons unrelated to the code is reporting noise.
    """
    key = next((os.environ[var] for var in _KEY_VARS if os.environ.get(var)), None)
    if not key:
        raise RuntimeError(
            "no Gemini API key found: set GEMINI_API_KEY (or GOOGLE_API_KEY). "
            "Phase 2 nodes are testable without one; only measuring needs it."
        )

    from langchain_google_genai import ChatGoogleGenerativeAI

    return ChatGoogleGenerativeAI(
        model=model or os.environ.get("SHIPCHECK_GEMINI_MODEL") or DEFAULT_GEMINI_MODEL,
        temperature=temperature,
        google_api_key=key,
    )
