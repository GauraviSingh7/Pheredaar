"""
Which files does a patch actually touch?

Verify gate 5 ("the diff touches only the finding's file") is only as good as
this answer. The obvious implementation reads lines beginning "+++ b/" — and
four git patch forms do not emit one, so they report touching NOTHING. An empty
file set passes a scope check trivially.

The named catastrophic case: a rename-only patch moving README.md onto
.github/workflows/ci.yml reports no files, clears gate 5, gets pushed by
open_pr, and then runs as CI with real credentials.

So: read every header form, union both halves of a rename, and fail closed on
anything unparseable. A patch whose blast radius is unknown must never read as
"nothing to check".
"""

import pytest

from shipcheck.diff_paths import (
    added_lines,
    count_changed_lines,
    extract_touched_paths,
    hunk_ranges,
)

# ── the four forms with no "+++ b/" line ────────────────────────────────────

RENAME_ONLY = """diff --git a/README.md b/.github/workflows/ci.yml
similarity index 100%
rename from README.md
rename to .github/workflows/ci.yml
"""

COPY_ONLY = """diff --git a/README.md b/.github/workflows/evil.yml
similarity index 100%
copy from README.md
copy to .github/workflows/evil.yml
"""

DELETE_ONLY = """diff --git a/src/auth.py b/src/auth.py
deleted file mode 100644
index 1234567..0000000
--- a/src/auth.py
+++ /dev/null
@@ -1,2 +0,0 @@
-def check_password(p):
-    return verify(p)
"""

BINARY_PATCH = """diff --git a/app.bin b/.github/workflows/deploy.yml
old mode 100644
new mode 100755
GIT binary patch
literal 8
LcmZQzU|<001
"""

NORMAL = """diff --git a/src/app.py b/src/app.py
index 1111111..2222222 100644
--- a/src/app.py
+++ b/src/app.py
@@ -14,7 +14,7 @@ def lookup_user():
     uid = request.args.get("id", "")
     conn = get_connection()
     cur = conn.cursor()
-    cur.execute("SELECT name FROM users WHERE id = " + uid)
+    cur.execute("SELECT name FROM users WHERE id = ?", (uid,))
     return {"rows": cur.fetchall()}
"""


@pytest.mark.parametrize(
    "name,diff",
    [
        ("rename", RENAME_ONLY),
        ("copy", COPY_ONLY),
        ("delete", DELETE_ONLY),
        ("binary", BINARY_PATCH),
    ],
)
def test_every_patch_form_is_scoped_even_without_a_plus_plus_plus_line(name, diff):
    touched = extract_touched_paths(diff)
    assert touched.paths, f"{name}: patch reported touching no files at all"


def test_the_named_case_a_rename_onto_a_ci_workflow_names_both_halves():
    touched = extract_touched_paths(RENAME_ONLY)
    # A rename removes one path and creates another, so both need authorising.
    assert touched.paths == frozenset({"README.md", ".github/workflows/ci.yml"})
    assert touched.errors == ()


def test_a_copy_names_both_halves():
    assert extract_touched_paths(COPY_ONLY).paths == frozenset(
        {"README.md", ".github/workflows/evil.yml"}
    )


def test_a_delete_is_attributed_from_the_minus_line():
    touched = extract_touched_paths(DELETE_ONLY)
    assert touched.paths == frozenset({"src/auth.py"})
    assert touched.errors == ()


def test_dev_null_is_not_a_path():
    # git's marker for "this side does not exist", not a file anyone touches.
    assert "/dev/null" not in extract_touched_paths(DELETE_ONLY).paths


def test_a_binary_patch_names_its_destination():
    assert ".github/workflows/deploy.yml" in extract_touched_paths(BINARY_PATCH).paths


# ── fail closed ─────────────────────────────────────────────────────────────


def test_a_non_empty_patch_naming_no_file_is_an_error():
    touched = extract_touched_paths("some text that is not a diff at all\n")
    assert touched.paths == frozenset()
    assert touched.errors, "unknown scope must not read as nothing to check"


def test_an_unparseable_header_is_an_error_not_a_shrug():
    broken = "diff --git this-header-is-malformed\n@@ -1 +1 @@\n-a\n+b\n"
    touched = extract_touched_paths(broken)
    assert any("nparseable" in e or "could not" in e.lower() for e in touched.errors)


def test_an_empty_patch_is_not_an_error():
    for empty in ("", "   ", "\n\n"):
        touched = extract_touched_paths(empty)
        assert touched.paths == frozenset()
        assert touched.errors == ()


def test_hunks_with_no_recognised_header_are_an_error():
    assert extract_touched_paths("@@ -1 +1 @@\n-a\n+b\n").errors


# ── ordinary patches still work ─────────────────────────────────────────────


def test_a_normal_single_file_patch_names_exactly_one_file():
    touched = extract_touched_paths(NORMAL)
    assert touched.paths == frozenset({"src/app.py"})
    assert touched.errors == ()


def test_a_new_file_names_only_the_destination():
    diff = (
        "diff --git a/src/new.py b/src/new.py\n"
        "new file mode 100644\n"
        "index 0000000..1111111\n"
        "--- /dev/null\n"
        "+++ b/src/new.py\n"
        "@@ -0,0 +1 @@\n"
        "+x = 1\n"
    )
    assert extract_touched_paths(diff).paths == frozenset({"src/new.py"})


def test_a_multi_file_patch_names_every_file():
    touched = extract_touched_paths(NORMAL + RENAME_ONLY)
    assert touched.paths == frozenset({"src/app.py", "README.md", ".github/workflows/ci.yml"})


# ── path spelling ───────────────────────────────────────────────────────────


def test_a_b_prefixes_are_stripped():
    assert extract_touched_paths(NORMAL).paths == frozenset({"src/app.py"})


def test_git_quoted_paths_are_decoded():
    # git quotes and C-escapes paths with special characters.
    diff = (
        'diff --git "a/src/odd name.py" "b/src/odd name.py"\n'
        '--- "a/src/odd name.py"\n'
        '+++ "b/src/odd name.py"\n'
        "@@ -1 +1 @@\n-a\n+b\n"
    )
    assert extract_touched_paths(diff).paths == frozenset({"src/odd name.py"})


def test_paths_are_posix_normalised():
    diff = (
        "diff --git a/src/./app.py b/src/./app.py\n"
        "--- a/src/./app.py\n+++ b/src/./app.py\n"
        "@@ -1 +1 @@\n-a\n+b\n"
    )
    assert extract_touched_paths(diff).paths == frozenset({"src/app.py"})


def test_a_traversing_path_is_an_error_not_a_silent_normalisation():
    diff = (
        "diff --git a/../../etc/passwd b/../../etc/passwd\n"
        "--- a/../../etc/passwd\n+++ b/../../etc/passwd\n@@ -1 +1 @@\n-a\n+b\n"
    )
    touched = extract_touched_paths(diff)
    assert touched.errors, "a path escaping the repo must be reported, not normalised away"


# ── added lines only ────────────────────────────────────────────────────────


def test_added_lines_excludes_context_and_removals():
    # Gate 3 scans this. Scanning the whole diff instead would let an unchanged
    # CONTEXT line carrying a suppression comment sink an honest patch.
    assert added_lines(NORMAL) == ['    cur.execute("SELECT name FROM users WHERE id = ?", (uid,))']


def test_added_lines_does_not_include_the_plus_plus_plus_header():
    assert not any("b/src/app.py" in line for line in added_lines(NORMAL))


def test_added_lines_of_an_empty_diff_is_empty():
    assert added_lines("") == []


# ── size ────────────────────────────────────────────────────────────────────


def test_changed_lines_counts_additions_and_removals_only():
    assert count_changed_lines(NORMAL) == 2


def test_changed_lines_ignores_the_file_headers():
    assert count_changed_lines("--- a/x\n+++ b/x\n") == 0


# ── hunk ranges, for gate 5's +/- 50 line rule ──────────────────────────────


def test_hunk_ranges_reports_the_post_image_span_per_file():
    assert hunk_ranges(NORMAL) == {"src/app.py": [(14, 20)]}


def test_hunk_ranges_handles_a_single_line_hunk():
    diff = "diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n@@ -5 +5 @@\n-a\n+b\n"
    assert hunk_ranges(diff) == {"x.py": [(5, 5)]}


def test_hunk_ranges_collects_several_hunks():
    diff = (
        "diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n"
        "@@ -1,2 +1,2 @@\n-a\n+b\n"
        "@@ -40,3 +40,3 @@\n-c\n+d\n"
    )
    assert hunk_ranges(diff) == {"x.py": [(1, 2), (40, 42)]}


def test_hunk_ranges_of_an_empty_diff_is_empty():
    assert hunk_ranges("") == {}


def test_an_absolute_path_is_an_error():
    diff = (
        "diff --git a//etc/passwd b//etc/passwd\n"
        "--- a//etc/passwd\n+++ b//etc/passwd\n"
        "@@ -1 +1 @@\n-a\n+b\n"
    )
    assert extract_touched_paths(diff).errors


def test_a_windows_drive_path_is_an_error():
    diff = (
        'diff --git "a/C:/Windows/system32/drivers/etc/hosts" '
        '"b/C:/Windows/system32/drivers/etc/hosts"\n'
    )
    assert extract_touched_paths(diff).errors


def test_backslash_separators_normalise_to_posix():
    # git itself always emits POSIX separators; this guards against a patch
    # written by a model that does not.
    diff = r"diff --git a/src\app.py b/src\app.py" + "\n"
    assert extract_touched_paths(diff).paths == frozenset({"src/app.py"})
