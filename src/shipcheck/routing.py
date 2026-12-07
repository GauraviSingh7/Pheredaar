"""
Which route a finding takes.

Deliberately dependency-free. This module must never be able to call a
language model, because the route decides whether a finding reaches the fix
loop at all, and the spec's first rule is that detection is deterministic.
A test asserts the import graph, not just the behaviour.

Three of the four routes follow from which scanner reported the finding, so
they are not decisions:

    semgrep  -> patch     code, fixable by editing it
    gitleaks -> secret    a key in git history is already compromised
    trivy    -> bump      a version computed from the advisory's fixed range

The fourth, `drop`, is the model's only structural say, and it is bounded two
ways: only Semgrep findings are droppable at all (see `is_droppable`), and a
drop suppresses *work*, never *visibility* -- `report` runs on every path and
lists what was dropped.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence

from shipcheck.models import SOURCE_PRECEDENCE, Finding, Route, Source


class UnroutableFinding(ValueError):
    """A finding whose source is missing or unrecognised.

    Fails closed. A finding that cannot be routed must stop the pipeline
    rather than take a default route: the plausible default (`patch`) is the
    one that hands the finding to a model and then to a pull request.
    """


#: The scanner that produced a finding determines how it is handled.
_ROUTE_BY_SOURCE: dict[Source, Route] = {
    Source.SEMGREP: Route.PATCH,
    Source.GITLEAKS: Route.SECRET,
    Source.TRIVY: Route.BUMP,
}

#: Only code findings are noisy enough to be worth triaging, and only they are
#: safe to drop. A secret is a fact about the repository; a CVE is a fact from
#: an advisory database. Neither is a judgement call a model should be making.
_DROPPABLE_SOURCES: frozenset[Source] = frozenset({Source.SEMGREP})


def _effective_source(finding: Finding) -> Source:
    """The most conservative scanner that reported this finding.

    Dedupe already keeps the safest `source` when it merges duplicates, but
    routing does not depend on that having happened. Checking `sources` too
    means a key reported by both Gitleaks and Semgrep cannot reach the fix
    loop even if the merge order changes later.
    """
    try:
        candidates = [Source(s) for s in finding.get("sources") or ()]
    except ValueError as exc:
        raise UnroutableFinding(f"unrecognised scanner in sources: {exc}") from exc

    raw = finding.get("source")
    if raw is None and not candidates:
        raise UnroutableFinding("finding has no source; refusing to guess a route")
    if raw is not None:
        try:
            candidates.append(Source(raw))
        except ValueError as exc:
            raise UnroutableFinding(f"unrecognised scanner: {raw!r}") from exc

    return max(candidates, key=lambda s: SOURCE_PRECEDENCE[s])


def base_route(finding: Finding) -> Route:
    """The deterministic route for a finding. Never returns `drop`."""
    source = _effective_source(finding)
    try:
        return _ROUTE_BY_SOURCE[source]
    except KeyError as exc:  # pragma: no cover - unreachable while the map is total
        raise UnroutableFinding(f"no route defined for scanner {source!r}") from exc


def is_droppable(finding: Finding) -> bool:
    """Whether triage is permitted to drop this finding at all.

    Returning False here is a hard stop, not a hint: a model that asks to drop
    a secret is refused rather than argued with.
    """
    return _effective_source(finding) in _DROPPABLE_SOURCES


def assign_base_routes(findings: Iterable[Finding]) -> Sequence[Finding]:
    """Set the deterministic route on every finding, returning new dicts.

    Returns copies rather than editing in place: a LangGraph node can be
    replayed after an `interrupt()`, and a node that mutates shared state
    compounds its own effects when it runs twice.
    """
    return tuple({**finding, "route": base_route(finding)} for finding in findings)
