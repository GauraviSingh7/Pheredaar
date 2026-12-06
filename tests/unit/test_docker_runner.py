"""
The sandbox is the only thing standing between ShipCheck and arbitrary code
from an untrusted repository, so these tests assert the *constructed argv* and
never execute anything. That keeps the entire security contract testable with
no Docker engine, on every push, in seconds.

Running a repo's test suite means installing its dependencies, which is
arbitrary code execution from a lockfile we did not write. Hence two phases:
install with the network on, test and scan with --network=none.
"""

from pathlib import Path

import pytest

from shipcheck.config import GITLEAKS_IMAGE, SEMGREP_IMAGE, TRIVY_IMAGE
from shipcheck.scanners.docker_runner import (
    ScanInvocation,
    UnsafeInvocation,
    build_argv,
)

REPO = Path("C:/repos/target") if Path("C:/").exists() else Path("/repos/target")


def inv(**kw):
    kw.setdefault("image", SEMGREP_IMAGE)
    kw.setdefault("command", ("semgrep", "scan", "--json"))
    kw.setdefault("repo_path", REPO)
    return ScanInvocation(**kw)


def argv(**kw):
    return build_argv(inv(**kw))


def flag_value(args, flag):
    """The value of --flag=value or '--flag value', whichever form is used."""
    for index, arg in enumerate(args):
        if arg == flag:
            return args[index + 1]
        if arg.startswith(f"{flag}="):
            return arg.split("=", 1)[1]
    return None


# ── the image ───────────────────────────────────────────────────────────────


def test_the_image_is_referenced_by_digest_never_by_tag():
    # A tag is mutable. If the image moves, every benchmark number silently
    # stops being reproducible.
    assert SEMGREP_IMAGE.reference in argv()
    assert "@sha256:" in SEMGREP_IMAGE.reference
    assert f"{SEMGREP_IMAGE.repository}:{SEMGREP_IMAGE.tag}" not in argv()


def test_the_image_appears_exactly_once():
    assert argv().count(SEMGREP_IMAGE.reference) == 1


def test_the_command_runs_after_the_image():
    args = argv(command=("semgrep", "scan", "--json"))
    assert args[args.index(SEMGREP_IMAGE.reference) + 1 :] == ["semgrep", "scan", "--json"]


def test_it_is_a_docker_run():
    assert argv()[:2] == ["docker", "run"]


# ── isolation ───────────────────────────────────────────────────────────────


def test_the_container_is_removed_afterwards():
    assert "--rm" in argv()


def test_the_scan_phase_has_no_network_at_all():
    assert "--network=none" in argv()


def test_the_install_phase_may_reach_the_network():
    # The only phase that is allowed to, and only so a repo's dependencies can
    # be installed before its tests run.
    args = argv(network=True)
    assert "--network=none" not in args


def test_network_is_off_unless_explicitly_asked_for():
    assert ScanInvocation(image=SEMGREP_IMAGE, command=("x",), repo_path=REPO).network is False


def test_the_source_is_mounted_read_only():
    mount = flag_value(argv(), "-v") or flag_value(argv(), "--volume")
    assert mount is not None
    assert mount.endswith(":/src:ro")


def test_it_runs_as_a_non_root_user():
    user = flag_value(argv(), "--user")
    assert user is not None
    uid = user.split(":")[0]
    assert uid != "0" and int(uid) > 0


def test_every_capability_is_dropped():
    assert "--cap-drop=ALL" in argv()


def test_privilege_escalation_is_denied():
    assert "--security-opt=no-new-privileges" in argv()


def test_the_container_root_filesystem_is_read_only():
    assert "--read-only" in argv()


def test_a_writable_tmpfs_is_provided_but_cannot_execute():
    # Scanners need somewhere to write; it must not be somewhere they can run
    # a dropped binary from.
    tmpfs = flag_value(argv(), "--tmpfs")
    assert tmpfs is not None and tmpfs.startswith("/tmp")
    assert "noexec" in tmpfs
    assert "nosuid" in tmpfs


def test_memory_and_cpu_are_capped():
    assert flag_value(argv(), "--memory") == "2g"
    assert flag_value(argv(), "--cpus") == "2"


def test_swap_is_disabled():
    # Equal memory and memory-swap means no swap, so the memory cap is real
    # rather than something the container can spill past.
    assert flag_value(argv(), "--memory-swap") == flag_value(argv(), "--memory")


def test_process_count_is_limited():
    assert int(flag_value(argv(), "--pids-limit")) > 0


def test_the_working_directory_is_the_mounted_source():
    assert flag_value(argv(), "-w") == "/src"


def test_the_docker_socket_is_never_mounted():
    # Mounting it would hand the container the host engine, which is a trivial
    # escape from every limit above.
    assert not any("docker.sock" in arg for arg in argv())


def test_no_privileged_flag_is_ever_set():
    assert "--privileged" not in argv()


# ── credentials never enter the container ───────────────────────────────────


def test_no_host_environment_is_forwarded():
    args = argv()
    # `-e NAME` (no value) is the form that copies a variable in from the host.
    assert "--env-file" not in args
    for index, arg in enumerate(args):
        if arg in ("-e", "--env"):
            assert "=" in args[index + 1], f"bare {args[index + 1]!r} forwards a host variable"


def test_fixed_environment_is_allowed_in_key_value_form():
    args = argv(env={"HOME": "/tmp"})
    assert flag_value(args, "-e") == "HOME=/tmp"


@pytest.mark.parametrize(
    "name",
    [
        "GITHUB_TOKEN",
        "AWS_SECRET_ACCESS_KEY",
        "GOOGLE_API_KEY",
        "DB_PASSWORD",
        "MY_SECRET",
        "SOME_CREDENTIAL",
    ],
)
def test_credential_shaped_environment_is_refused(name):
    with pytest.raises(UnsafeInvocation, match="credential"):
        argv(env={name: "value"})


def test_a_bare_environment_name_is_refused():
    with pytest.raises(UnsafeInvocation):
        argv(env={"PATH": None})


# ── paths ───────────────────────────────────────────────────────────────────


def test_a_repo_path_containing_a_space_stays_one_argument():
    # argv is passed to subprocess as a list, never through a shell, so a space
    # must not split the mount into two arguments.
    spaced = REPO.parent / "my target repo"
    mount = flag_value(argv(repo_path=spaced), "-v")
    assert mount == f"{spaced.as_posix()}:/src:ro"
    assert sum(1 for a in argv(repo_path=spaced) if "my target repo" in a) == 1


def test_a_relative_repo_path_is_refused():
    # A relative path would mount whatever the process happened to be next to.
    with pytest.raises(UnsafeInvocation, match="absolute"):
        argv(repo_path=Path("some/repo"))


# ── purity ──────────────────────────────────────────────────────────────────


def test_building_argv_executes_nothing(monkeypatch):
    import subprocess

    def explode(*a, **k):  # pragma: no cover - must never be reached
        raise AssertionError("build_argv must not execute anything")

    monkeypatch.setattr(subprocess, "run", explode)
    monkeypatch.setattr(subprocess, "Popen", explode)
    monkeypatch.setattr(subprocess, "check_output", explode)
    assert argv()


def test_argv_is_deterministic():
    assert argv() == argv()


# ── every scanner image is pinned ───────────────────────────────────────────


@pytest.mark.parametrize("image", [SEMGREP_IMAGE, GITLEAKS_IMAGE, TRIVY_IMAGE])
def test_every_scanner_image_is_digest_pinned(image):
    assert image.tag not in ("latest", "", None)
    assert image.digest.startswith("sha256:")
    assert len(image.digest) == len("sha256:") + 64
    assert image.reference == f"{image.repository}@{image.digest}"


# ── extra mounts (vendored rules, cached vulnerability database) ────────────


def test_extra_mounts_are_added_read_only_by_default():
    rules = REPO.parent / "rules"
    args = argv(extra_mounts=((rules, "/rules"),))
    assert f"{rules.as_posix()}:/rules:ro" in args


def test_an_extra_mount_can_be_made_writable_explicitly():
    cache = REPO.parent / "cache"
    args = argv(extra_mounts=((cache, "/cache", "rw"),))
    assert f"{cache.as_posix()}:/cache:rw" in args


def test_a_relative_extra_mount_is_refused():
    with pytest.raises(UnsafeInvocation, match="absolute"):
        argv(extra_mounts=((Path("rules"), "/rules"),))


def test_an_extra_mount_cannot_shadow_the_source():
    # Mounting over /src would replace the repository being examined with
    # something else, so the scan would not be of the repo at all.
    with pytest.raises(UnsafeInvocation, match="/src"):
        argv(extra_mounts=((REPO.parent / "rules", "/src"),))


def test_the_source_mount_is_still_present_alongside_extras():
    args = argv(extra_mounts=((REPO.parent / "rules", "/rules"),))
    assert f"{REPO.as_posix()}:/src:ro" in args


# ── mount paths must be POSIX, even on Windows ─────────────────────────────


def test_mount_paths_use_forward_slashes():
    """
    Found by running it, not by reading it. str(Path) on Windows yields a
    backslash path, and Docker Desktop handles that inconsistently: a read-only
    mount worked, while a WRITABLE one silently wrote nowhere -- the container
    saw its own files and the host directory stayed empty. A mount that is
    silently a no-op is the worst possible failure mode for a sandbox.
    """
    mount = flag_value(argv(), "-v")
    assert chr(92) not in mount, f"backslashes in mount spec: {mount!r}"


def test_extra_mount_paths_also_use_forward_slashes():
    rules = REPO.parent / "rules"
    args = argv(extra_mounts=((rules, "/rules"),))
    assert not any(chr(92) in a for a in args if ":/rules:" in a)


def test_the_mount_spec_still_ends_with_the_container_path_and_mode():
    # Rewriting separators must not disturb the `host:container:mode` shape.
    assert flag_value(argv(), "-v").endswith(":/src:ro")
