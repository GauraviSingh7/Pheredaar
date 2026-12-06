"""
How each scanner is invoked.

A design problem this file pins down: **Semgrep's default `--config=auto`
fetches rules from its registry over the network**, which directly contradicts
running the scan phase with `--network=none`. Worse, registry rules change
without notice, so a benchmark produced against them is not reproducible even
with the image pinned by digest.

So the ruleset is vendored into the repository and mounted read-only, and the
scan itself runs with no network at all. Fetching those rules is a separate,
explicit, network-on step -- exactly parallel to Trivy's vulnerability database
download, which cannot happen offline either.
"""

from pathlib import Path

import pytest

from shipcheck.config import GITLEAKS_IMAGE, SEMGREP_IMAGE, TRIVY_IMAGE
from shipcheck.scanners.docker_runner import build_argv
from shipcheck.scanners.suite import (
    gitleaks_invocation,
    semgrep_invocation,
    trivy_invocation,
)

REPO = Path("C:/repos/target").resolve() if Path("C:/").exists() else Path("/repos/target")
RULES = Path("C:/rules").resolve() if Path("C:/").exists() else Path("/rules")
DB = Path("C:/trivy-db").resolve() if Path("C:/").exists() else Path("/trivy-db")


# ── semgrep ─────────────────────────────────────────────────────────────────


def test_semgrep_never_fetches_rules_from_the_registry():
    args = build_argv(semgrep_invocation(REPO, rules_dir=RULES))
    assert "--config=auto" not in args
    assert not any("auto" == a for a in args)
    assert "--network=none" in args


def test_semgrep_uses_the_vendored_ruleset():
    args = build_argv(semgrep_invocation(REPO, rules_dir=RULES))
    assert any(a.startswith("--config") for a in args)
    assert any(RULES.as_posix() in a and a.endswith(":ro") for a in args)


def test_semgrep_asks_for_json():
    args = build_argv(semgrep_invocation(REPO, rules_dir=RULES))
    assert "--json" in args


def test_semgrep_metrics_are_off():
    # Sending telemetry about an untrusted private repository is not ours to do,
    # and it would be egress from a phase that is supposed to have none.
    inv = semgrep_invocation(REPO, rules_dir=RULES)
    assert any("METRICS=off" in f"{k}={v}" for k, v in inv.env.items())


def test_semgrep_runs_the_pinned_image():
    assert SEMGREP_IMAGE.reference in build_argv(semgrep_invocation(REPO, rules_dir=RULES))


def test_semgrep_requires_a_rules_directory():
    with pytest.raises(ValueError, match="rules"):
        semgrep_invocation(REPO, rules_dir=None)


# ── gitleaks ────────────────────────────────────────────────────────────────


def test_gitleaks_scans_the_filesystem_not_git_history_for_tier_one():
    # Tier-one corpus repos are deliberately not git repositories, because a
    # nested repo would be committed as an accidental submodule.
    args = build_argv(gitleaks_invocation(REPO, scan_history=False))
    assert "dir" in args or "--no-git" in args


def test_gitleaks_scans_history_when_asked():
    # Real repositories must be scanned through their history: that is the
    # whole basis of the secret route's "already compromised" reasoning.
    args = build_argv(gitleaks_invocation(REPO, scan_history=True))
    assert "git" in args or "--no-git" not in args


def test_gitleaks_reports_json_to_stdout():
    args = build_argv(gitleaks_invocation(REPO, scan_history=False))
    assert "--report-format=json" in args or "json" in args


def test_gitleaks_has_no_network():
    assert "--network=none" in build_argv(gitleaks_invocation(REPO, scan_history=False))


def test_gitleaks_runs_the_pinned_image():
    assert GITLEAKS_IMAGE.reference in build_argv(gitleaks_invocation(REPO, scan_history=False))


# ── trivy ───────────────────────────────────────────────────────────────────


def test_trivy_scans_the_filesystem_for_vulnerabilities():
    args = build_argv(trivy_invocation(REPO, db_dir=DB))
    assert "fs" in args
    assert "--format=json" in args or "json" in args


def test_trivy_never_downloads_its_database_during_a_scan():
    # The database download is network-on and cached separately. A scan that
    # could fetch it would be egress from a phase that must have none, and
    # would also make the scan depend on whatever the feed said that minute.
    args = build_argv(trivy_invocation(REPO, db_dir=DB))
    assert "--skip-db-update" in args
    assert "--network=none" in args


def test_trivy_uses_the_cached_database():
    # .as_posix(), not str(): Docker Desktop treats a backslash host path
    # inconsistently, and a mount it quietly ignores would mean scanning
    # against no database at all.
    args = build_argv(trivy_invocation(REPO, db_dir=DB))
    assert any(DB.as_posix() in a for a in args)


def test_trivy_reports_only_vulnerabilities():
    args = build_argv(trivy_invocation(REPO, db_dir=DB))
    assert "--scanners=vuln" in args


def test_trivy_requires_a_cached_database():
    with pytest.raises(ValueError, match="database"):
        trivy_invocation(REPO, db_dir=None)


def test_trivy_runs_the_pinned_image():
    assert TRIVY_IMAGE.reference in build_argv(trivy_invocation(REPO, db_dir=DB))


# ── all three ───────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "invocation",
    [
        lambda: semgrep_invocation(REPO, rules_dir=RULES),
        lambda: gitleaks_invocation(REPO, scan_history=False),
        lambda: trivy_invocation(REPO, db_dir=DB),
    ],
)
def test_no_scanner_is_given_credentials(invocation):
    args = build_argv(invocation())
    for index, arg in enumerate(args):
        if arg in ("-e", "--env"):
            assert "=" in args[index + 1]
    assert "--env-file" not in args


@pytest.mark.parametrize(
    "invocation",
    [
        lambda: semgrep_invocation(REPO, rules_dir=RULES),
        lambda: gitleaks_invocation(REPO, scan_history=False),
        lambda: trivy_invocation(REPO, db_dir=DB),
    ],
)
def test_every_scanner_mounts_the_source_read_only(invocation):
    args = build_argv(invocation())
    assert any(a.endswith(":/src:ro") for a in args)


@pytest.mark.parametrize(
    "invocation",
    [
        lambda: semgrep_invocation(REPO, rules_dir=RULES),
        lambda: gitleaks_invocation(REPO, scan_history=False),
        lambda: trivy_invocation(REPO, db_dir=DB),
    ],
)
def test_building_an_invocation_executes_nothing(invocation, monkeypatch):
    import subprocess

    def explode(*a, **k):  # pragma: no cover - must never be reached
        raise AssertionError("invocation construction must not execute anything")

    monkeypatch.setattr(subprocess, "run", explode)
    assert build_argv(invocation())


# ── phoning home into a dead network ────────────────────────────────────────


def test_semgrep_does_not_check_for_new_versions():
    """
    Measured, not guessed: leaving this on cost **118 seconds per scan**.

    Semgrep contacts its servers for a version check on startup. Under
    `--network=none` that connection cannot fail fast -- there is no network to
    refuse it -- so it hangs until the client gives up. On a 12-line file the
    scan took 118s with the check enabled and 4.5s with it disabled.

    This is the failure mode worth remembering: the sandbox was working
    exactly as designed, the scan returned correct findings and exit 0, and
    the only symptom was slowness. It burned the 300s wall-clock timeout on a
    real corpus repo and took the eval run down with it.
    """
    args = build_argv(semgrep_invocation(REPO, rules_dir=RULES))
    assert "--disable-version-check" in args


def test_semgrep_disables_the_version_check_by_environment_too():
    """Belt and braces: the flag and the variable are independent switches,
    and a future image could rename either one."""
    args = build_argv(semgrep_invocation(REPO, rules_dir=RULES))
    assert "SEMGREP_ENABLE_VERSION_CHECK=0" in args


@pytest.mark.parametrize(
    "invocation",
    [
        lambda: semgrep_invocation(REPO, rules_dir=RULES),
        lambda: gitleaks_invocation(REPO, scan_history=False),
        lambda: trivy_invocation(REPO, db_dir=DB),
    ],
    ids=["semgrep", "gitleaks", "trivy"],
)
def test_no_scanner_is_allowed_network_access(invocation):
    """The invariant the hang above hid behind: the scan phase has no egress.

    Keeping this as its own test means a future scanner added with network
    access on -- to make a version check "work" rather than disabling it --
    fails here instead of quietly reintroducing egress.
    """
    assert "--network=none" in build_argv(invocation())
