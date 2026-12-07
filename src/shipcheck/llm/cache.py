"""
A content-addressed cache for model replies.

Free-tier Gemini is rate-limited to single-digit requests per minute, so
without this an eval rerun over the corpus is unusable. The more important
property is reproducibility: `docs/BENCHMARKS.md` must be re-derivable, and a
cached run reproduces its numbers by construction.

The cache stores a hash of the prompt and never the prompt. Prompts are built
from repository source, and a cache that kept them would be an unencrypted
second copy of someone's code in a state directory, outliving the scan.
"""

from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path
from typing import Any

from langchain_core.callbacks import CallbackManagerForLLMRun
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from langchain_core.runnables import Runnable, RunnableLambda
from pydantic import BaseModel

_SEP = b"\x00"


class ResponseCache:
    """Key-value store of model replies, keyed by a digest of the request."""

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._ready = False

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path)
        if not self._ready:
            # A corrupt file raises DatabaseError here rather than being
            # treated as empty. Silently starting over would turn a bad state
            # directory into a slow run and a surprise bill, with no clue why.
            connection.execute(
                "CREATE TABLE IF NOT EXISTS responses (key TEXT PRIMARY KEY, reply TEXT NOT NULL)"
            )
            connection.commit()
            self._ready = True
        return connection

    @staticmethod
    def key(*, model: str, prompt: str, schema: str = "") -> str:
        """Digest of everything that can change the answer.

        The model name is part of it deliberately. Comparing two models on one
        corpus is a thing a benchmark does, and a cache keyed only on the
        prompt would serve the first model's answers to the second.
        """
        canonical = _SEP.join(
            (model.encode("utf-8"), prompt.encode("utf-8"), schema.encode("utf-8"))
        )
        return hashlib.sha256(canonical).hexdigest()

    def get(self, key: str) -> str | None:
        with self._connect() as connection:
            row = connection.execute("SELECT reply FROM responses WHERE key = ?", (key,)).fetchone()
        return None if row is None else str(row[0])

    def put(self, key: str, reply: str) -> None:
        with self._connect() as connection:
            connection.execute(
                "INSERT OR REPLACE INTO responses (key, reply) VALUES (?, ?)", (key, reply)
            )
            connection.commit()


class CachedChatModel(BaseChatModel):
    """Wraps a chat model, serving repeated prompts from disk.

    A failed call is never stored, so one rate-limit error does not become a
    permanent wrong answer.
    """

    inner: BaseChatModel
    # Named `store`, not `cache`: BaseChatModel already defines a `cache`
    # field for langchain's own global cache, and shadowing it makes
    # langchain's internals try to use ours as that, which fails obscurely.
    store: Any
    enabled: bool = True
    hits: int = 0
    misses: int = 0

    model_config = {"arbitrary_types_allowed": True}

    @property
    def _llm_type(self) -> str:
        return f"cached:{self.inner._llm_type}"

    @property
    def model_name(self) -> str:
        """Best-effort identity of the wrapped model, for the cache key."""
        for attribute in ("model", "model_name"):
            value = getattr(self.inner, attribute, None)
            if isinstance(value, str) and value:
                return value
        return self.inner._llm_type

    def _generate(
        self,
        messages: list[BaseMessage],
        stop: list[str] | None = None,
        run_manager: CallbackManagerForLLMRun | None = None,
        **kwargs: Any,
    ) -> ChatResult:
        prompt = "\n".join(str(message.content) for message in messages)
        schema = str(kwargs.get("shipcheck_schema") or "")

        if not self.enabled:
            return self._call_inner(messages, stop, run_manager, **kwargs)

        key = self.store.key(model=self.model_name, prompt=prompt, schema=schema)
        cached = self.store.get(key)
        if cached is not None:
            self.hits += 1
            return ChatResult(generations=[ChatGeneration(message=AIMessage(content=cached))])

        result = self._call_inner(messages, stop, run_manager, **kwargs)
        self.misses += 1
        self.store.put(key, str(result.generations[0].message.content))
        return result

    def _call_inner(
        self,
        messages: list[BaseMessage],
        stop: list[str] | None,
        run_manager: CallbackManagerForLLMRun | None,
        **kwargs: Any,
    ) -> ChatResult:
        kwargs.pop("shipcheck_schema", None)
        reply = self.inner.invoke(messages, stop=stop, **kwargs)
        message = reply if isinstance(reply, BaseMessage) else AIMessage(content=str(reply))
        return ChatResult(generations=[ChatGeneration(message=message)])

    def with_structured_output(
        self, schema: type[BaseModel], **kwargs: Any
    ) -> Runnable[Any, BaseModel]:
        """Cache structured calls under the schema name as well as the prompt.

        Without the schema in the key, asking for a triage verdict and an
        explanation about the same finding would collide on one cache entry.
        """
        from shipcheck.llm.client import validate_structured

        def parse(messages: Any) -> BaseModel:
            raw = self.invoke(messages, shipcheck_schema=schema.__name__).content
            return validate_structured(str(raw), schema)

        return RunnableLambda(parse)
