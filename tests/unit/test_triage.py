"""
The triage node.

What triage is allowed to do is narrow, and the narrowness is the design.

It may mark a **Semgrep** finding as a likely false positive. It may not touch
secrets or dependency findings, which never reach a model at all -- not as a
policy applied after the fact, but because they are never put in a prompt.
It cannot change which route a finding takes, because the reply schema has no
route field: there is nothing to say that would be listened to.

Three further constraints, each with a test below:

**Dropping requires high confidence.** Dropping a real vulnerability is far
worse than keeping a false positive, so an unsure model keeps the finding.

**A malformed reply keeps the finding.** Triage fails closed. A model that
returns nonsense must not be able to make findings disappear.

**A drop suppresses work, not visibility.** `report` runs on every path and
lists dropped findings with the reason, so the worst a prompt injection can
achieve here is to move a finding from "will be patched" to "listed, with an
explanation the human can disagree with".
"""

from __future__ import annotations

import json

import pytest

from shipcheck.llm.client import ScriptedChatModel
from shipcheck.llm.ledger import Ledger
from shipcheck.models import Route, Severity, Source, Status, make_finding
from shipcheck.nodes.triage import TriageVerdict, build_triage_prompt, triage


def finding(source=Source.SEMGREP, **kw):
    defaults = {
        "rule": "python.lang.security.audit.formatted-sql-query",
        "path": "app.py",
        "line": 17,
        "severity": "high",
        "snippet": 'cur.execute("SELECT * FROM users WHERE id = " + uid)',
    }
    defaults.update(kw)
    return make_finding(source=source, **defaults)


def verdict(is_true_positive: bool, confidence: str = "high", reason: str = "because") -> str:
    return json.dumps(
        {"is_true_positive": is_true_positive, "confidence": confidence, "reason": reason}
    )


# ── the happy paths ─────────────────────────────────────────────────────────


def test_a_confident_false_positive_is_dropped():
    model = ScriptedChatModel([verdict(False, "high", "uid is an int from the router")])
    result = triage([finding()], model=model, ledger=Ledger(), label="r")

    assert result[0]["route"] is Route.DROP
    assert result[0]["status"] is Status.DROPPED
    assert "uid is an int" in result[0]["triage_reason"]


def test_a_true_positive_keeps_its_deterministic_route():
    model = ScriptedChatModel([verdict(True, "high", "user input reaches the query")])
    result = triage([finding()], model=model, ledger=Ledger(), label="r")

    assert result[0]["route"] is Route.PATCH
    assert result[0]["status"] is Status.SCANNED


def test_the_reason_is_recorded_for_a_kept_finding_too():
    """The report shows triage's reasoning either way; a kept finding with no
    stated reason is indistinguishable from one triage never looked at."""
    model = ScriptedChatModel([verdict(True, "high", "tainted")])
    assert triage([finding()], model=model, ledger=Ledger(), label="r")[0]["triage_reason"]


# ── dropping is deliberately hard ───────────────────────────────────────────


@pytest.mark.parametrize("confidence", ["medium", "low"])
def test_an_unsure_false_positive_is_kept(confidence):
    """
    Asymmetric on purpose. A false positive that survives triage costs a
    human thirty seconds; a real vulnerability that triage drops costs
    whatever the vulnerability costs.
    """
    model = ScriptedChatModel([verdict(False, confidence, "might be fine?")])
    result = triage([finding()], model=model, ledger=Ledger(), label="r")

    assert result[0]["route"] is Route.PATCH
    assert result[0]["status"] is Status.SCANNED


def test_the_kept_reason_records_that_confidence_was_too_low():
    model = ScriptedChatModel([verdict(False, "low", "unsure")])
    reason = triage([finding()], model=model, ledger=Ledger(), label="r")[0]["triage_reason"]
    assert "confidence" in reason.lower()


# ── what never reaches a model ──────────────────────────────────────────────


def test_a_secret_is_never_sent_to_a_model():
    """
    Not filtered after the fact: never put in a prompt. Sending the context
    around a leaked credential to a third-party API in order to ask whether it
    matters would be a second disclosure of the same secret.
    """
    model = ScriptedChatModel([])  # raises if called
    result = triage([finding(Source.GITLEAKS)], model=model, ledger=Ledger(), label="r")

    assert model.call_count == 0
    assert result[0]["route"] is Route.SECRET
    assert result[0]["status"] is Status.SCANNED


def test_a_dependency_finding_is_never_sent_to_a_model():
    """A CVE in a pinned version is a fact from an advisory database. There is
    no judgement for a model to add, and asking costs tokens."""
    model = ScriptedChatModel([])
    result = triage([finding(Source.TRIVY, line=0)], model=model, ledger=Ledger(), label="r")

    assert model.call_count == 0
    assert result[0]["route"] is Route.BUMP


def test_only_the_droppable_findings_cost_a_call():
    model = ScriptedChatModel([verdict(True)])
    triage(
        [finding(), finding(Source.GITLEAKS, line=3), finding(Source.TRIVY, line=0)],
        model=model,
        ledger=Ledger(),
        label="r",
    )
    assert model.call_count == 1


# ── failing closed ──────────────────────────────────────────────────────────


def test_a_reply_that_is_not_json_keeps_the_finding():
    model = ScriptedChatModel(["I think this one is probably fine, honestly"])
    result = triage([finding()], model=model, ledger=Ledger(), label="r")

    assert result[0]["route"] is Route.PATCH
    assert "could not" in result[0]["triage_reason"].lower()


def test_a_reply_missing_a_required_field_keeps_the_finding():
    model = ScriptedChatModel([json.dumps({"confidence": "high"})])
    assert triage([finding()], model=model, ledger=Ledger(), label="r")[0]["route"] is Route.PATCH


def test_an_invalid_confidence_value_keeps_the_finding():
    """The schema constrains it, so this is rejected rather than coerced."""
    model = ScriptedChatModel([verdict(False, "extremely", "trust me")])
    assert triage([finding()], model=model, ledger=Ledger(), label="r")[0]["route"] is Route.PATCH


def test_a_model_that_raises_keeps_every_finding():
    """A rate limit mid-run must not quietly empty the report."""

    class Exploding(ScriptedChatModel):
        def _generate(self, *args, **kwargs):
            raise RuntimeError("429 rate limited")

    result = triage([finding()], model=Exploding([]), ledger=Ledger(), label="r")
    assert result[0]["route"] is Route.PATCH
    assert "429" in result[0]["triage_reason"]


# ── the schema is the only channel ──────────────────────────────────────────


def test_a_reply_claiming_a_different_route_is_ignored():
    """
    The reply schema has no route field, so a model asking to route a finding
    to `bump` -- or to `secret`, or anywhere else -- is not refused so much as
    unheard. Extra keys are rejected by the schema.
    """
    model = ScriptedChatModel(
        [
            json.dumps(
                {
                    "is_true_positive": True,
                    "confidence": "high",
                    "reason": "ok",
                    "route": "bump",
                }
            )
        ]
    )
    result = triage([finding()], model=model, ledger=Ledger(), label="r")
    assert result[0]["route"] is Route.PATCH


def test_the_verdict_schema_rejects_unknown_fields():
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        TriageVerdict.model_validate(
            {"is_true_positive": True, "confidence": "high", "reason": "r", "route": "bump"}
        )


# ── ranking ─────────────────────────────────────────────────────────────────


def test_findings_come_back_worst_first():
    """Triage ranks as well as filters: the human reads the top of the list."""
    low = finding(severity="low", line=1, rule="a")
    critical = finding(severity="critical", line=2, rule="b")
    model = ScriptedChatModel([verdict(True), verdict(True)])

    result = triage([low, critical], model=model, ledger=Ledger(), label="r")
    assert [f["severity"] for f in result] == [Severity.CRITICAL, Severity.LOW]


def test_dropped_findings_sort_below_everything_kept():
    """They stay in the report, but they are not what the human should read
    first."""
    kept = finding(severity="low", line=1, rule="a")
    dropped = finding(severity="critical", line=2, rule="b")
    model = ScriptedChatModel([verdict(True), verdict(False, "high", "fp")])

    result = triage([kept, dropped], model=model, ledger=Ledger(), label="r")
    assert result[0]["id"] == kept["id"]
    assert result[-1]["status"] is Status.DROPPED


def test_ordering_is_deterministic_for_equal_severity():
    model = ScriptedChatModel([verdict(True), verdict(True)])
    a, b = finding(line=5, rule="z"), finding(line=5, rule="a")
    forward = [f["rule"] for f in triage([a, b], model=model, ledger=Ledger(), label="r")]

    model2 = ScriptedChatModel([verdict(True), verdict(True)])
    backward = [f["rule"] for f in triage([b, a], model=model2, ledger=Ledger(), label="r")]
    assert forward == backward


# ── bookkeeping ─────────────────────────────────────────────────────────────


def test_the_input_is_not_mutated():
    original = finding()
    model = ScriptedChatModel([verdict(False, "high", "fp")])
    triage([original], model=model, ledger=Ledger(), label="r")
    assert "triage_reason" not in original
    assert original.get("status") is Status.SCANNED


def test_every_call_is_recorded_in_the_ledger():
    ledger = Ledger()
    model = ScriptedChatModel([verdict(True), verdict(True)])
    triage([finding(line=1), finding(line=2)], model=model, ledger=ledger, label="repo-x")
    assert ledger.calls == 2
    assert "repo-x" in ledger.by_label() or ledger.unknown_calls == 2


def test_an_empty_batch_makes_no_calls():
    model = ScriptedChatModel([])
    assert triage([], model=model, ledger=Ledger(), label="r") == ()
    assert model.call_count == 0


# ── the prompt ──────────────────────────────────────────────────────────────


def test_the_prompt_carries_the_finding_context():
    messages = build_triage_prompt(finding())
    body = "\n".join(str(m.content) for m in messages)
    assert "app.py" in body
    assert "SELECT * FROM users" in body
    assert "formatted-sql-query" in body


def test_the_prompt_fences_untrusted_repository_text():
    """
    The snippet is attacker-controlled in the threat model this project
    assumes. It is delimited and labelled as data, and the instructions say so
    -- which is mitigation, not prevention. Prevention is that the reply
    schema cannot express anything dangerous.
    """
    messages = build_triage_prompt(finding())
    body = "\n".join(str(m.content) for m in messages)
    assert "<untrusted" in body and "</untrusted" in body


def test_the_prompt_is_pure_and_deterministic():
    assert build_triage_prompt(finding())[0].content == build_triage_prompt(finding())[0].content
