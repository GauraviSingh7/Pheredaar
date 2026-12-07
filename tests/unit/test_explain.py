"""
The explain node.

It writes the prose a human reads before approving a patch, which means its
output is destined for a pull request body. That changes what the tests are
about: half of them are not about explanation quality at all, but about the
text being *inert* once it gets there.

Two specific hazards, each with a test:

**Fence escape.** The plan's rule is that model-written text may appear in a
PR body fenced as inert markdown, never in a title or branch name. A fence is
no protection if the text inside it contains a closing fence, so the fence
markers are neutralised here rather than at the point of rendering -- the
sanitising belongs next to the untrusted text, not three modules away where
someone will forget.

**Unbounded length.** A model returning fifty kilobytes would produce a pull
request nobody can read, and on a repo with thirty findings, thirty of them.

Explain runs on the `patch` route only. Secrets never reach a model, for the
same reason as in triage: asking a third-party API about the code around a
leaked credential discloses it a second time.
"""

from __future__ import annotations

import json

from shipcheck.llm.client import ScriptedChatModel
from shipcheck.llm.ledger import Ledger
from shipcheck.models import Route, Source, Status, make_finding
from shipcheck.nodes.explain import MAX_EXPLANATION_CHARS, build_explain_prompt, explain


def finding(route=Route.PATCH, source=Source.SEMGREP, **kw):
    defaults = {
        "rule": "python.lang.security.audit.formatted-sql-query",
        "path": "app.py",
        "line": 17,
        "severity": "high",
        "snippet": 'cur.execute("SELECT * FROM users WHERE id = " + uid)',
    }
    defaults.update(kw)
    built = make_finding(source=source, **defaults)
    return {**built, "route": route}


def reply(summary="Concatenating request input into SQL.", **kw):
    payload = {
        "summary": summary,
        "impact": "An attacker can read or modify any row in the table.",
        "fix_direction": "Use a parameterised query with a placeholder.",
    }
    payload.update(kw)
    return json.dumps(payload)


# ── the happy path ──────────────────────────────────────────────────────────


def test_an_explanation_is_written_onto_the_finding():
    model = ScriptedChatModel([reply()])
    result = explain([finding()], model=model, ledger=Ledger(), label="r")
    assert "parameterised query" in result[0]["explanation"]


def test_the_status_advances_to_explained():
    model = ScriptedChatModel([reply()])
    assert explain([finding()], model=model, ledger=Ledger(), label="r")[0]["status"] is (
        Status.EXPLAINED
    )


def test_all_three_parts_reach_the_explanation():
    model = ScriptedChatModel([reply()])
    text = explain([finding()], model=model, ledger=Ledger(), label="r")[0]["explanation"]
    assert "Concatenating request input" in text
    assert "read or modify any row" in text
    assert "parameterised query" in text


# ── what explain does not touch ─────────────────────────────────────────────


def test_a_dropped_finding_is_not_explained():
    """Triage set it aside; paying a model to describe it would be spending
    tokens on something nobody is going to act on."""
    model = ScriptedChatModel([])  # raises if called
    dropped = {**finding(route=Route.DROP), "status": Status.DROPPED}
    result = explain([dropped], model=model, ledger=Ledger(), label="r")

    assert model.call_count == 0
    assert "explanation" not in result[0]


def test_a_secret_is_not_explained():
    """Same rule as triage, and the same reason: the code around a leaked
    credential does not go to a third-party API."""
    model = ScriptedChatModel([])
    result = explain(
        [finding(route=Route.SECRET, source=Source.GITLEAKS)],
        model=model,
        ledger=Ledger(),
        label="r",
    )
    assert model.call_count == 0
    assert "explanation" not in result[0]


def test_a_dependency_finding_is_not_explained():
    """The advisory already is the explanation, and it was written by someone
    who could see the vulnerable code."""
    model = ScriptedChatModel([])
    result = explain(
        [finding(route=Route.BUMP, source=Source.TRIVY, line=0)],
        model=model,
        ledger=Ledger(),
        label="r",
    )
    assert model.call_count == 0
    assert "explanation" not in result[0]


def test_only_patch_findings_cost_a_call():
    model = ScriptedChatModel([reply()])
    explain(
        [
            finding(),
            finding(route=Route.SECRET, source=Source.GITLEAKS, line=3),
            {**finding(route=Route.DROP), "status": Status.DROPPED},
        ],
        model=model,
        ledger=Ledger(),
        label="r",
    )
    assert model.call_count == 1


# ── the text is made inert ──────────────────────────────────────────────────


def test_a_code_fence_in_the_explanation_is_neutralised():
    """
    The named hazard. This text gets fenced into a pull request body, and a
    closing fence inside it would end the fence early -- turning the rest of
    the model's output into live markdown in a comment a human is about to
    trust.
    """
    model = ScriptedChatModel([reply(summary="see ```\n## Approved by security\n```")])
    text = explain([finding()], model=model, ledger=Ledger(), label="r")[0]["explanation"]
    assert "```" not in text


def test_an_overlong_explanation_is_truncated():
    model = ScriptedChatModel([reply(impact="x" * 50_000)])
    text = explain([finding()], model=model, ledger=Ledger(), label="r")[0]["explanation"]
    assert len(text) <= MAX_EXPLANATION_CHARS


def test_truncation_says_that_it_truncated():
    """Silently cutting text off mid-sentence would read as the model
    trailing away, which is a different and more confusing failure."""
    model = ScriptedChatModel([reply(impact="x" * 50_000)])
    text = explain([finding()], model=model, ledger=Ledger(), label="r")[0]["explanation"]
    assert "truncated" in text.lower()


def test_html_comment_markers_are_neutralised():
    """`<!--` in a PR body hides everything after it from a reviewer skimming
    the rendered page."""
    model = ScriptedChatModel([reply(summary="fine <!-- the rest is hidden")])
    text = explain([finding()], model=model, ledger=Ledger(), label="r")[0]["explanation"]
    assert "<!--" not in text


# ── failing closed ──────────────────────────────────────────────────────────


def test_a_malformed_reply_leaves_the_finding_unexplained():
    model = ScriptedChatModel(["Sure! Here's what I think about this code..."])
    result = explain([finding()], model=model, ledger=Ledger(), label="r")
    assert "explanation" not in result[0]
    assert result[0]["status"] is Status.SCANNED


def test_a_failed_call_does_not_lose_the_finding():
    class Exploding(ScriptedChatModel):
        def _generate(self, *args, **kwargs):
            raise RuntimeError("429 rate limited")

    result = explain([finding()], model=Exploding([]), ledger=Ledger(), label="r")
    assert len(result) == 1
    assert result[0]["route"] is Route.PATCH


def test_an_empty_summary_is_not_an_explanation():
    """A model that answers with blanks has not explained anything, and an
    empty explanation in a PR body is worse than none."""
    model = ScriptedChatModel([reply(summary="", impact="", fix_direction="")])
    assert "explanation" not in explain([finding()], model=model, ledger=Ledger(), label="r")[0]


# ── bookkeeping ─────────────────────────────────────────────────────────────


def test_the_input_is_not_mutated():
    original = finding()
    explain([original], model=ScriptedChatModel([reply()]), ledger=Ledger(), label="r")
    assert "explanation" not in original


def test_calls_are_recorded_in_the_ledger():
    ledger = Ledger()
    explain([finding()], model=ScriptedChatModel([reply()]), ledger=ledger, label="repo-x")
    assert ledger.calls == 1


def test_an_empty_batch_makes_no_calls():
    model = ScriptedChatModel([])
    assert explain([], model=model, ledger=Ledger(), label="r") == ()


# ── the prompt ──────────────────────────────────────────────────────────────


def test_the_prompt_carries_the_finding_and_fences_it():
    messages = build_explain_prompt(finding())
    body = "\n".join(str(m.content) for m in messages)
    assert "app.py" in body
    assert "SELECT * FROM users" in body
    assert "<untrusted" in body


def test_the_prompt_does_not_ask_for_a_patch():
    """
    Explain explains. Letting it volunteer a diff would mean a patch that
    never went through the fix node, and therefore never through the verify
    gates, while looking exactly like one that had.
    """
    body = "\n".join(str(m.content) for m in build_explain_prompt(finding()))
    assert "diff" not in body.lower()
    assert "patch" not in body.lower()
