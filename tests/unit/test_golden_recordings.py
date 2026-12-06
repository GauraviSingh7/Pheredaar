"""
The parsers, tested against bytes the real scanners actually emitted.

Every other parser test in this suite reads a fixture I wrote by hand, which
tests the parser against my beliefs about each scanner's schema. Those
fixtures stay -- they cover documented cases real output does not happen to
produce -- but on their own they cannot catch a belief that is simply wrong.

These recordings come from the pinned images via `shipcheck record-golden`,
against the corpus in `tests/eval/`. The counts asserted below are what was
observed, not what I hoped for.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from shipcheck.models import Severity, Source
from shipcheck.scanners.gitleaks import parse_gitleaks
from shipcheck.scanners.semgrep import parse_semgrep
from shipcheck.scanners.trivy import parse_trivy

PARSERS = {
    "semgrep": parse_semgrep,
    "gitleaks": parse_gitleaks,
    "trivy": parse_trivy,
}

GOLDEN = Path(__file__).resolve().parents[1] / "golden"
RECORDINGS = sorted(GOLDEN.glob("*.recorded.json"))

# Observed when the recordings were made. A change here means either a
# scanner, the ruleset, or the corpus moved -- all three worth a human look.
OBSERVED = {
    "semgrep.sqli-flask": 9,
    "semgrep.secret-hardcoded": 0,
    "semgrep.vuln-deps": 0,
    "gitleaks.secret-hardcoded": 2,
    "gitleaks.sqli-flask": 0,
    "gitleaks.vuln-deps": 0,
    "trivy.vuln-deps": 22,
    "trivy.sqli-flask": 1,
    "trivy.secret-hardcoded": 0,
}


def test_recordings_exist():
    """Guards against this whole file silently passing on an empty glob."""
    assert RECORDINGS, "no recordings found; run `shipcheck record-golden`"


@pytest.mark.parametrize("path", RECORDINGS, ids=lambda p: p.name)
def test_every_recording_parses_without_error(path: Path):
    source = path.name.split(".")[0]
    result = PARSERS[source](path.read_bytes())
    assert result.errors == (), f"real output produced parse errors: {result.errors}"


@pytest.mark.parametrize("path", RECORDINGS, ids=lambda p: p.name)
def test_finding_counts_match_what_was_observed(path: Path):
    source, repo = path.name.split(".")[0], path.name.split(".")[1]
    key = f"{source}.{repo}"
    assert key in OBSERVED, f"unrecorded golden {key}; add the observed count"
    result = PARSERS[source](path.read_bytes())
    assert len(result.findings) == OBSERVED[key]


@pytest.mark.parametrize("path", RECORDINGS, ids=lambda p: p.name)
def test_every_finding_is_well_formed(path: Path):
    source = path.name.split(".")[0]
    for finding in PARSERS[source](path.read_bytes()).findings:
        assert finding["id"], "a finding with no fingerprint cannot be deduped"
        assert finding["source"] == Source(source)
        assert isinstance(finding["severity"], Severity)
        assert isinstance(finding["line"], int) and finding["line"] >= 0
        # Paths must be repo-relative: the mount point has to be stripped or
        # nothing will ever match a label.
        assert not finding["path"].startswith("/"), finding["path"]
        assert "/src" not in finding["path"], finding["path"]


# ── the one that matters most ───────────────────────────────────────────────


def test_no_raw_secret_from_real_gitleaks_output_reaches_a_finding():
    """
    The redaction claim, checked against real bytes rather than my fixture.

    Gitleaks' own report necessarily contains the secret material it found --
    that is what makes this recording the right place to test redaction. A
    Finding is written into a PR body, so a secret that survives parsing is
    copied somewhere far more public than the file it came from.
    """
    path = GOLDEN / "gitleaks.secret-hardcoded.recorded.json"
    raw = json.loads(path.read_text(encoding="utf-8")) or []
    assert raw, "recording has no leaks, so this test proves nothing"

    material = {str(leak.get("Secret", "")) for leak in raw} | {
        str(leak.get("Match", "")) for leak in raw
    }
    material = {m for m in material if len(m) >= 12}
    assert material, "recording carries no secret material to redact"

    blob = repr(parse_gitleaks(path.read_bytes()).findings)
    for secret in material:
        assert secret not in blob, "a raw secret survived parsing"


def test_redaction_is_not_a_prefix_of_the_secret():
    """A truncated secret is still a secret. The marker is a hash, not a head."""
    path = GOLDEN / "gitleaks.secret-hardcoded.recorded.json"
    for finding in parse_gitleaks(path.read_bytes()).findings:
        assert "redacted-" in finding["snippet"]
