"""
Core types and the finding fingerprint.

A finding's id is its identity: dedupe runs on it before any tokens are spent,
so the canonicalisation here decides whether the same problem reported by two
scanners collapses into one unit of work or gets paid for twice.

Canonical form is ``rule \0 path \0 line \0 snippet``. NUL is the separator
because it cannot occur in any of those four fields, so no combination of
values can be made to run together into a different finding's identity.
"""

from __future__ import annotations

import hashlib
from enum import StrEnum
from typing import NotRequired, TypedDict

#: Length of the hex id. 16 hex chars is 64 bits — ample for per-repo dedupe,
#: and short enough to read in a terminal and in a pull request body.
FINGERPRINT_LENGTH = 16

_SEP = b"\x00"


class Source(StrEnum):
    """Which deterministic scanner produced a finding. Never an LLM."""

    SEMGREP = "semgrep"
    GITLEAKS = "gitleaks"
    TRIVY = "trivy"


class Severity(StrEnum):
    """Normalised severity. Each scanner's own scale maps onto this."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


#: Ordering for "keep the worst severity reported". Dedupe uses it when two
#: scanners disagree about how bad the same finding is; downgrading because the
#: second scanner was less alarmed would be the wrong direction.
SEVERITY_RANK: dict[Severity, int] = {}  # populated below, once Severity exists


class Route(StrEnum):
    """
    How a finding gets handled.

    Three of these are deterministic -- they follow from which scanner
    reported the finding, and no model is consulted (see
    ``shipcheck.routing``). An earlier version of this docstring called the
    route "the LLM's only structural decision", which was wrong: the model is
    never asked to choose between ``patch``, ``secret`` and ``bump``.

    ``drop`` is the model's only structural say, it applies to Semgrep
    findings alone, and it suppresses work rather than visibility -- ``report``
    runs on every path and lists what was dropped. Constrained to these four
    by schema, never parsed from prose.
    """

    #: Semgrep code findings -> the inner explain/fix/verify subgraph.
    PATCH = "patch"
    #: Gitleaks secrets -> revocation checklist. NEVER patched: a key in git
    #: history is already compromised and deleting it from the working tree
    #: does not help.
    SECRET = "secret"
    #: Trivy dependency findings -> deterministic version bump, no LLM.
    BUMP = "bump"
    #: Triage judged it a likely false positive.
    DROP = "drop"


class Status(StrEnum):
    """Where a finding has got to. ``report`` runs on every path, so every one
    of these is a terminal state worth printing."""

    SCANNED = "scanned"
    DROPPED = "dropped"
    EXPLAINED = "explained"
    PATCHED = "patched"
    VERIFIED = "verified"
    UNFIXABLE = "unfixable"
    #: Secrets route: nothing to fix, a checklist to act on.
    NEEDS_REVOCATION = "needs_revocation"


class VerifiedBy(StrEnum):
    """How a fix earned its pass. Surfaced on the pull request, because
    "a generated test proves it" and "the scanner stopped complaining" are very
    different levels of assurance."""

    #: A reproduction test failed pre-fix and passes post-fix.
    TEST = "test"
    #: The rule no longer fires and no new findings appeared.
    RESCAN = "rescan"


class Finding(TypedDict):
    """
    The unit of work. Per-finding state, per-finding retry, per-finding
    verification — never per-repo.

    Fields beyond the original design are marked; they exist because a
    downstream gate or route needs them.
    """

    id: str
    source: Source
    rule: str
    path: str
    line: int
    severity: Severity

    #: Needed by the fingerprint, and by verify gate 2, which compares findings
    #: on (rule, path, normalized_snippet) with line excluded so that a patch
    #: shifting line numbers does not look like it introduced new findings.
    snippet: str

    #: Every scanner that reported this finding, set by dedupe. `source`
    #: stays the most conservative of them.
    sources: NotRequired[tuple[Source, ...]]

    # Set by triage onwards.
    route: NotRequired[Route]

    #: Why triage kept or dropped this finding, in the model's own words.
    #: Beyond the original field list, and load-bearing: a drop suppresses
    #: work but never visibility, so ``report`` has to be able to say why
    #: something was set aside. A dropped finding with no stated reason is
    #: indistinguishable from one nobody looked at.
    triage_reason: NotRequired[str]
    explanation: NotRequired[str]
    patch: NotRequired[str]
    attempts: NotRequired[int]
    verify_log: NotRequired[str]
    verified_by: NotRequired[VerifiedBy]
    status: NotRequired[Status]

    # Dependency findings only, for the deterministic bump route.
    package: NotRequired[str]
    installed_version: NotRequired[str]
    fixed_versions: NotRequired[list[str]]

    #: Advisory id (CVE / GHSA) where the scanner supplies one.
    advisory: NotRequired[str]


def normalize_path(path: str) -> str:
    """
    A repo-relative POSIX path.

    Scanners run in Linux containers and report ``src/app.py``; the host walking
    the same repo on Windows reports ``src\app.py``. If those two disagree,
    every finding is counted twice and dedupe silently does nothing.

    Raises:
        ValueError: if the path climbs above the repo root. That is never a
            legitimate finding location, and quietly normalising it away would
            hide where it pointed.
    """
    segments: list[str] = []
    for segment in path.replace("\\", "/").split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            raise ValueError(f"path escapes the repository root: {path!r}")
        segments.append(segment)
    return "/".join(segments)


def normalize_snippet(snippet: str) -> str:
    """
    Collapse every run of whitespace to a single space and strip the ends.

    Reindenting a line, or reading it from a CRLF working tree, must not change
    what the finding *is*. ``str.split()`` with no argument splits on any
    whitespace run and discards empties, which gives exactly that.
    """
    return " ".join(snippet.split())


def fingerprint(*, rule: str, path: str, line: int, snippet: str) -> str:
    """A stable, process-independent id for a finding.

    Deliberately not Python's builtin ``hash()``, which is salted per process:
    ids are written into eval label files and shown in pull requests.
    """
    canonical = _SEP.join(
        (
            rule.encode("utf-8"),
            normalize_path(path).encode("utf-8"),
            str(int(line)).encode("utf-8"),
            normalize_snippet(snippet).encode("utf-8"),
        )
    )
    return hashlib.sha256(canonical).hexdigest()[:FINGERPRINT_LENGTH]


def make_finding(
    *,
    source: Source,
    rule: str,
    path: str,
    line: int,
    severity: Severity,
    snippet: str,
    **extra: object,
) -> Finding:
    """Build a Finding with its id and normalised path already computed.

    Parsers use this so no scanner adapter can forget to normalise, which is
    how duplicate ids creep in.
    """
    finding: Finding = {
        "id": fingerprint(rule=rule, path=path, line=line, snippet=snippet),
        "source": source,
        "rule": rule,
        "path": normalize_path(path),
        "line": int(line),
        "severity": severity,
        "snippet": snippet,
        "status": Status.SCANNED,
    }
    finding.update(extra)  # type: ignore[typeddict-item]
    return finding


SEVERITY_RANK.update(
    {
        Severity.INFO: 0,
        Severity.LOW: 1,
        Severity.MEDIUM: 2,
        Severity.HIGH: 3,
        Severity.CRITICAL: 4,
    }
)

#: Which scanner's record survives a fingerprint collision. Higher wins.
#:
#: Gitleaks outranks everything because its findings route to `secret`, which is
#: never patched: a key in git history is already compromised and deleting it
#: from the working tree does not help. If Semgrep's record won a collision on a
#: hardcoded key, the finding would route to `patch` and ShipCheck would do the
#: useless thing.
SOURCE_PRECEDENCE: dict[Source, int] = {
    Source.SEMGREP: 0,
    Source.TRIVY: 1,
    Source.GITLEAKS: 2,
}
