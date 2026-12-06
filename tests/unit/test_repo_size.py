"""
Oversized repositories are refused, not attempted.

Trying and timing out burns a sandbox slot, produces a partial scan, and —
worst of all — a partial scan looks like a clean one. Refusing is honest.
"""

import pytest

from shipcheck.config import RepoLimits
from shipcheck.repo_size import RepoSize, check_repo_size, measure_repo

LIMITS = RepoLimits(max_files=10, max_loc=100, max_file_bytes=1_000)


def size(files=5, loc=50, skipped_large_files=0):
    return RepoSize(files=files, loc=loc, skipped_large_files=skipped_large_files)


# ── the pure judge ──────────────────────────────────────────────────────────


def test_a_small_repo_is_accepted():
    assert check_repo_size(size(), LIMITS) is None


def test_exactly_at_the_file_limit_is_accepted():
    assert check_repo_size(size(files=10), LIMITS) is None


def test_one_file_over_the_limit_is_refused():
    refusal = check_repo_size(size(files=11), LIMITS)
    assert refusal is not None
    assert "11" in refusal.reason and "10" in refusal.reason


def test_exactly_at_the_line_limit_is_accepted():
    assert check_repo_size(size(loc=100), LIMITS) is None


def test_one_line_over_the_limit_is_refused():
    refusal = check_repo_size(size(loc=101), LIMITS)
    assert refusal is not None
    assert "line" in refusal.reason.lower()


def test_the_refusal_says_which_limit_was_hit():
    assert "file" in check_repo_size(size(files=99), LIMITS).reason.lower()
    assert "line" in check_repo_size(size(loc=999), LIMITS).reason.lower()


def test_both_limits_breached_is_still_a_single_refusal():
    refusal = check_repo_size(size(files=99, loc=999), LIMITS)
    assert refusal is not None
    assert isinstance(refusal.reason, str)


def test_judging_is_pure_and_deterministic():
    assert check_repo_size(size(files=11), LIMITS).reason == (
        check_repo_size(size(files=11), LIMITS).reason
    )


# ── measurement ─────────────────────────────────────────────────────────────


def test_measuring_counts_files_and_lines(tmp_path):
    (tmp_path / "a.py").write_text("one\ntwo\nthree\n", encoding="utf-8")
    (tmp_path / "b.py").write_text("one\n", encoding="utf-8")

    measured = measure_repo(tmp_path, LIMITS)
    assert measured.files == 2
    assert measured.loc == 4


def test_measuring_recurses(tmp_path):
    nested = tmp_path / "pkg" / "sub"
    nested.mkdir(parents=True)
    (nested / "c.py").write_text("x\ny\n", encoding="utf-8")

    assert measure_repo(tmp_path, LIMITS).files == 1


def test_a_huge_file_is_counted_but_its_lines_are_not(tmp_path):
    # A 50 MB vendored bundle is not source we can meaningfully scan, and
    # reading it to count newlines is the slow part of measuring.
    (tmp_path / "small.py").write_text("x\n", encoding="utf-8")
    (tmp_path / "vendored.js").write_text("y\n" * 2_000, encoding="utf-8")

    measured = measure_repo(tmp_path, LIMITS)
    assert measured.files == 2
    assert measured.loc == 1
    assert measured.skipped_large_files == 1


def test_the_git_directory_is_not_counted(tmp_path):
    git = tmp_path / ".git"
    git.mkdir()
    (git / "COMMIT_EDITMSG").write_text("x\n", encoding="utf-8")
    (tmp_path / "a.py").write_text("x\n", encoding="utf-8")

    assert measure_repo(tmp_path, LIMITS).files == 1


@pytest.mark.parametrize("ignored", ["node_modules", ".venv", "__pycache__", ".tox"])
def test_dependency_directories_are_not_counted(tmp_path, ignored):
    d = tmp_path / ignored
    d.mkdir()
    (d / "junk.py").write_text("x\n", encoding="utf-8")
    (tmp_path / "a.py").write_text("x\n", encoding="utf-8")

    assert measure_repo(tmp_path, LIMITS).files == 1


def test_undecodable_bytes_do_not_crash_measurement(tmp_path):
    (tmp_path / "blob.bin").write_bytes(b"\xff\xfe\x00\x01binary")
    (tmp_path / "a.py").write_text("x\n", encoding="utf-8")

    measured = measure_repo(tmp_path, LIMITS)
    assert measured.files == 2


def test_an_empty_repo_measures_as_empty(tmp_path):
    measured = measure_repo(tmp_path, LIMITS)
    assert measured == RepoSize(files=0, loc=0, skipped_large_files=0)
