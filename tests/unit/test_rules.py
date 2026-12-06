"""
The pinned Semgrep ruleset.

Rules are fetched rather than vendored, for two independent reasons. They carry
a non-OSI licence, so committing them here would redistribute someone else's
licensed work. And Semgrep's own `--config=auto` fetches whatever the registry
serves at that moment, over a network the scan phase does not have, which would
make every benchmark number unreproducible even with the image digest-pinned.

Pinning the commit gives reproducibility without redistribution. These tests
cover reading and validating the lock file and planning the fetch; the fetch
itself is a network step.
"""

import pytest

from shipcheck.rules import RulesLockError, read_lock, sync_argv

LOCK = """\
# a comment
repository = https://github.com/semgrep/semgrep-rules.git
commit = 8eb1ac1eaf0926a8b0434a68552f74edcda40db4
subdirectory = python
"""


def write(tmp_path, text=LOCK):
    path = tmp_path / "rules.lock"
    path.write_text(text, encoding="utf-8")
    return path


def test_the_lock_is_parsed(tmp_path):
    lock = read_lock(write(tmp_path))
    assert lock.repository.endswith("semgrep-rules.git")
    assert lock.commit == "8eb1ac1eaf0926a8b0434a68552f74edcda40db4"
    assert lock.subdirectory == "python"


def test_comments_and_blank_lines_are_ignored(tmp_path):
    lock = read_lock(write(tmp_path, "\n# hi\n\n" + LOCK))
    assert lock.subdirectory == "python"


def test_a_missing_lock_file_is_an_error(tmp_path):
    with pytest.raises(RulesLockError, match="not found"):
        read_lock(tmp_path / "absent.lock")


@pytest.mark.parametrize("field", ["repository", "commit", "subdirectory"])
def test_every_field_is_required(tmp_path, field):
    text = "\n".join(line for line in LOCK.splitlines() if not line.startswith(field))
    with pytest.raises(RulesLockError, match=field):
        read_lock(write(tmp_path, text + "\n"))


def test_a_branch_name_is_refused_in_place_of_a_commit(tmp_path):
    # "main" moves. A benchmark against a moving ruleset is not reproducible,
    # which is the entire reason this file exists.
    text = LOCK.replace("commit = 8eb1ac1eaf0926a8b0434a68552f74edcda40db4", "commit = main")
    with pytest.raises(RulesLockError, match="full 40-character"):
        read_lock(write(tmp_path, text))


def test_a_short_commit_is_refused(tmp_path):
    text = LOCK.replace("8eb1ac1eaf0926a8b0434a68552f74edcda40db4", "8eb1ac1")
    with pytest.raises(RulesLockError, match="full 40-character"):
        read_lock(write(tmp_path, text))


def test_a_non_https_repository_is_refused(tmp_path):
    text = LOCK.replace("https://github.com", "http://github.com")
    with pytest.raises(RulesLockError, match="https"):
        read_lock(write(tmp_path, text))


def test_a_subdirectory_escaping_the_checkout_is_refused(tmp_path):
    text = LOCK.replace("subdirectory = python", "subdirectory = ../../etc")
    with pytest.raises(RulesLockError, match="escapes"):
        read_lock(write(tmp_path, text))


# ── the fetch plan ──────────────────────────────────────────────────────────


def flatten(commands):
    return " ".join(arg for command in commands for arg in command)


def test_the_fetch_checks_out_the_pinned_commit(tmp_path):
    lock = read_lock(write(tmp_path))
    flat = flatten(sync_argv(lock, tmp_path / "checkout"))
    assert lock.commit in flat
    assert "fetch" in flat


def test_the_fetch_asks_for_only_the_pinned_commit(tmp_path):
    lock = read_lock(write(tmp_path))
    flat = flatten(sync_argv(lock, tmp_path / "checkout"))
    assert "--depth 1" in flat
    assert "FETCH_HEAD" in flat


def test_the_fetch_never_mentions_a_branch(tmp_path):
    # No branch name appears anywhere, so there is nothing that can move.
    flat = flatten(sync_argv(read_lock(write(tmp_path)), tmp_path / "checkout"))
    assert "main" not in flat
    assert "master" not in flat


def test_planning_the_fetch_executes_nothing(tmp_path, monkeypatch):
    import subprocess

    def explode(*a, **k):  # pragma: no cover - must never be reached
        raise AssertionError("planning must not execute anything")

    monkeypatch.setattr(subprocess, "run", explode)
    assert sync_argv(read_lock(write(tmp_path)), tmp_path / "checkout")


def test_the_repository_lock_file_is_valid(repo_root):
    # The committed lock must itself parse and be pinned to a full commit.
    lock = read_lock(repo_root / "rules.lock")
    assert len(lock.commit) == 40
    assert lock.subdirectory == "python"


# ── installing the fetched rules ────────────────────────────────────────────


def test_only_rule_files_are_installed(tmp_path):
    from shipcheck.rules import install_rules

    checkout = tmp_path / "checkout"
    (checkout / "python" / "flask").mkdir(parents=True)
    (checkout / "python" / "flask" / "rule.yaml").write_text("rules: []\n", encoding="utf-8")
    (checkout / "python" / "flask" / "other.yml").write_text("rules: []\n", encoding="utf-8")
    # semgrep-rules ships deliberately vulnerable Python next to each rule as a
    # test fixture. Copying those in would bloat the ruleset and put unrelated
    # insecure code on disk for no reason.
    (checkout / "python" / "flask" / "rule.py").write_text("eval(input())\n", encoding="utf-8")
    (checkout / "README.md").write_text("hi\n", encoding="utf-8")

    target = tmp_path / "rules"
    count = install_rules(checkout, "python", target)

    assert count == 2
    assert (target / "flask" / "rule.yaml").is_file()
    assert (target / "flask" / "other.yml").is_file()
    assert not (target / "flask" / "rule.py").exists()
    assert not (target / "README.md").exists()


def test_installing_replaces_a_previous_ruleset(tmp_path):
    from shipcheck.rules import install_rules

    checkout = tmp_path / "checkout"
    (checkout / "python").mkdir(parents=True)
    (checkout / "python" / "new.yaml").write_text("rules: []\n", encoding="utf-8")

    target = tmp_path / "rules"
    target.mkdir()
    (target / "stale.yaml").write_text("rules: []\n", encoding="utf-8")

    install_rules(checkout, "python", target)
    # A stale rule left behind would silently change the numbers.
    assert not (target / "stale.yaml").exists()
    assert (target / "new.yaml").is_file()


def test_installing_from_a_missing_subdirectory_is_an_error(tmp_path):
    from shipcheck.rules import install_rules

    checkout = tmp_path / "checkout"
    checkout.mkdir()
    with pytest.raises(RulesLockError, match="subdirectory"):
        install_rules(checkout, "python", tmp_path / "rules")


def test_installing_nothing_is_an_error(tmp_path):
    from shipcheck.rules import install_rules

    checkout = tmp_path / "checkout"
    (checkout / "python").mkdir(parents=True)
    # An empty ruleset would make every repo look clean.
    with pytest.raises(RulesLockError, match="no rule files"):
        install_rules(checkout, "python", tmp_path / "rules")
