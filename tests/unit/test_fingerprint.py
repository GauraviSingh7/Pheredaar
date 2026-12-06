"""
A finding's id is its identity. Dedupe runs on it BEFORE any tokens are spent,
so two reports of the same problem must collapse to one id, and two different
problems must never collide.

The canonical form is NUL-separated, because NUL cannot occur in a rule id, a
path, a line number or a source snippet — so no combination of field values can
be made to run together into another finding's identity.
"""

import pytest

from shipcheck.models import fingerprint, normalize_path, normalize_snippet

SNIPPET = "query = 'SELECT * FROM t WHERE id=' + uid"


def fp(rule="py.sqli", path="src/app.py", line=23, snippet=SNIPPET):
    return fingerprint(rule=rule, path=path, line=line, snippet=snippet)


# ── identity ────────────────────────────────────────────────────────────────


def test_identical_findings_share_an_id():
    assert fp() == fp()


def test_the_same_snippet_on_a_different_line_is_a_different_finding():
    assert fp(line=23) != fp(line=24)


def test_a_different_rule_at_the_same_location_is_a_different_finding():
    assert fp(rule="py.sqli") != fp(rule="py.tainted-sql-string")


def test_a_different_path_is_a_different_finding():
    assert fp(path="src/app.py") != fp(path="src/other.py")


# ── the Windows hazard ──────────────────────────────────────────────────────


def test_windows_and_posix_separators_produce_the_same_id():
    # Scanners run in Linux containers and report POSIX paths; the host walking
    # the repo on Windows reports backslashes. If these disagree, every finding
    # is reported twice and dedupe silently does nothing.
    assert fp(path=r"src\app.py") == fp(path="src/app.py")


def test_nested_windows_paths_normalise():
    assert fp(path=r"src\pkg\mod\app.py") == fp(path="src/pkg/mod/app.py")


def test_a_leading_dot_slash_is_stripped():
    assert fp(path="./src/app.py") == fp(path="src/app.py")
    assert fp(path=r".\src\app.py") == fp(path="src/app.py")


def test_a_leading_separator_is_stripped():
    assert fp(path="/src/app.py") == fp(path="src/app.py")


# ── snippet normalisation ───────────────────────────────────────────────────


def test_reindenting_a_snippet_does_not_change_its_identity():
    assert fp(snippet="    " + SNIPPET) == fp(snippet=SNIPPET)


def test_internal_whitespace_runs_collapse():
    assert fp(snippet="a  =   b") == fp(snippet="a = b")


def test_trailing_whitespace_is_ignored():
    assert fp(snippet=SNIPPET + "   \t") == fp(snippet=SNIPPET)


def test_crlf_and_lf_snippets_agree():
    # Golden files are LF; a snippet read off a Windows working tree may not be.
    assert fp(snippet="a = b\r\nc = d") == fp(snippet="a = b\nc = d")


def test_snippet_content_still_matters():
    assert fp(snippet="a = b") != fp(snippet="a = c")


# ── field boundaries cannot be forged ───────────────────────────────────────


def test_fields_cannot_run_together_into_another_identity():
    # Without a separator that cannot appear in the data, these two would hash
    # the same string and become the same finding.
    assert fingerprint(rule="ab", path="c", line=1, snippet="s") != fingerprint(
        rule="a", path="bc", line=1, snippet="s"
    )


# ── stability ───────────────────────────────────────────────────────────────


def test_fingerprint_is_pinned_and_cannot_drift():
    """
    A regression pin, not a tautology. Ids are written into eval label files and
    shown in pull requests, so the algorithm must not change without someone
    deliberately changing this literal. It also fails loudly if anyone ever
    reaches for the builtin hash(), which is salted per process.
    """
    assert fp() == "7b83088c32b1b0bd"


def test_id_is_short_enough_to_read_and_long_enough_to_be_safe():
    assert len(fp()) == 16
    assert all(c in "0123456789abcdef" for c in fp())


# ── the normalisers on their own ────────────────────────────────────────────


@pytest.mark.parametrize(
    "raw,expected",
    [
        (r"src\app.py", "src/app.py"),
        ("./src/app.py", "src/app.py"),
        ("/src/app.py", "src/app.py"),
        ("src//app.py", "src/app.py"),
        ("src/./app.py", "src/app.py"),
        ("src/app.py", "src/app.py"),
    ],
)
def test_normalize_path(raw, expected):
    assert normalize_path(raw) == expected


def test_normalize_path_preserves_case():
    # Linux paths are case-sensitive; lowercasing would merge distinct files.
    assert normalize_path("src/App.py") == "src/App.py"


def test_normalize_path_refuses_to_escape_the_repo():
    # A path climbing out of the repo is never a legitimate finding location,
    # and silently normalising it away would hide where it pointed.
    with pytest.raises(ValueError):
        normalize_path("../../etc/passwd")


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("  a = b  ", "a = b"),
        ("a\t=\tb", "a = b"),
        ("a  =   b", "a = b"),
        ("a = b\r\nc = d", "a = b c = d"),
        ("", ""),
        ("   ", ""),
    ],
)
def test_normalize_snippet(raw, expected):
    assert normalize_snippet(raw) == expected
