"""
The corpus loader is the guard on ground truth.

Every number ShipCheck ever publishes is computed against these labels, so a
label that is silently wrong is worse than no label at all — it produces a
confident, false benchmark. The loader therefore fails loudly on anything it
cannot fully account for, and in particular it refuses to load a label whose
recorded snippet no longer matches the line it points at. Without that check,
editing a corpus file shifts the vulnerable line and the ground truth rots
without anyone noticing.

These tests build their fixtures in tmp_path, so the loader is proven
independently of the real corpus.
"""

import textwrap

import pytest
import yaml

from shipcheck.eval.loader import CorpusError, load_corpus

APP = """\
from flask import Flask, request
import sqlite3

app = Flask(__name__)


@app.route("/user")
def user():
    uid = request.args.get("id")
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE id=" + uid)
    return str(cur.fetchall())
"""

LABEL = """\
repo: sqli-flask
description: Flask app with a raw-cursor SQL injection.
expected_findings:
  - id: sqli-user-lookup
    kind: sql-injection
    path: app.py
    line: 12
    severity: high
    source: semgrep
    snippet: 'cur.execute("SELECT * FROM users WHERE id=" + uid)'
"""


def build(tmp_path, *, label=LABEL, repo="sqli-flask", app=APP, make_repo=True, make_label=True):
    """Lay out a corpus/ + labels/ pair and return the two directories."""
    corpus = tmp_path / "corpus"
    labels = tmp_path / "labels"
    corpus.mkdir(exist_ok=True)
    labels.mkdir(exist_ok=True)
    if make_repo:
        (corpus / repo).mkdir(parents=True, exist_ok=True)
        (corpus / repo / "app.py").write_text(app, encoding="utf-8")
    if make_label:
        (labels / f"{repo}.yaml").write_text(label, encoding="utf-8")
    return corpus, labels


def swap(label, old, new):
    assert old in label, f"fixture drift: {old!r} not in label"
    return label.replace(old, new)


# ── the happy paths ─────────────────────────────────────────────────────────


def test_loads_a_repo_with_one_expected_finding(tmp_path):
    repos = load_corpus(*build(tmp_path))

    assert len(repos) == 1
    repo = repos[0]
    assert repo.name == "sqli-flask"
    assert repo.root.name == "sqli-flask"
    assert len(repo.expected) == 1

    finding = repo.expected[0]
    assert finding.id == "sqli-user-lookup"
    assert finding.kind == "sql-injection"
    assert finding.path == "app.py"
    assert finding.line == 12
    assert finding.severity == "high"
    assert finding.source == "semgrep"


def test_a_clean_repo_with_no_expected_findings_is_valid(tmp_path):
    """
    The single highest-signal item in the corpus. Everything a scanner reports
    here is a false positive by definition, so precision is measured from it.
    """
    corpus, labels = build(
        tmp_path,
        repo="clean-flask",
        label="repo: clean-flask\ndescription: Nothing wrong with it.\nexpected_findings: []\n",
    )
    repos = load_corpus(corpus, labels)

    assert len(repos) == 1
    assert repos[0].expected == ()
    assert repos[0].is_clean is True


def test_a_repo_with_findings_is_not_clean(tmp_path):
    assert load_corpus(*build(tmp_path))[0].is_clean is False


def test_an_empty_corpus_directory_loads_as_nothing(tmp_path):
    (tmp_path / "corpus").mkdir()
    (tmp_path / "labels").mkdir()
    assert load_corpus(tmp_path / "corpus", tmp_path / "labels") == []


def test_repos_are_returned_in_a_deterministic_order(tmp_path):
    for name in ("zeta", "alpha", "middle"):
        build(
            tmp_path,
            repo=name,
            label=f"repo: {name}\ndescription: d\nexpected_findings: []\n",
        )
    assert [r.name for r in load_corpus(tmp_path / "corpus", tmp_path / "labels")] == [
        "alpha",
        "middle",
        "zeta",
    ]


# ── unaccounted-for things are errors, never skips ──────────────────────────


def test_a_corpus_directory_with_no_label_file_is_an_error(tmp_path):
    corpus, labels = build(tmp_path, make_label=False)

    with pytest.raises(CorpusError, match="no label file"):
        load_corpus(corpus, labels)


def test_an_orphan_label_with_no_corpus_directory_is_an_error(tmp_path):
    corpus, labels = build(tmp_path, make_repo=False)

    with pytest.raises(CorpusError, match="no corpus directory"):
        load_corpus(corpus, labels)


def test_a_label_whose_repo_field_disagrees_with_its_filename_is_an_error(tmp_path):
    corpus, labels = build(tmp_path, label=swap(LABEL, "repo: sqli-flask", "repo: something-else"))

    with pytest.raises(CorpusError, match="does not match"):
        load_corpus(corpus, labels)


# ── schema ──────────────────────────────────────────────────────────────────


def test_an_unknown_top_level_key_is_rejected(tmp_path):
    # Catches `expected_finding:` and friends, which would otherwise silently
    # load as a repo with zero expected findings and wreck the recall number.
    corpus, labels = build(tmp_path, label=LABEL + "expected_finding: []\n")

    with pytest.raises(CorpusError, match="unknown key"):
        load_corpus(corpus, labels)


def test_an_unknown_finding_key_is_rejected(tmp_path):
    corpus, labels = build(tmp_path, label=LABEL + "    sevrity: high\n")

    with pytest.raises(CorpusError, match="unknown key"):
        load_corpus(corpus, labels)


FINDING = {
    "id": "sqli-user-lookup",
    "kind": "sql-injection",
    "path": "app.py",
    "line": 12,
    "severity": "high",
    "source": "semgrep",
    "snippet": 'cur.execute("SELECT * FROM users WHERE id=" + uid)',
}


def label_without(field):
    """A valid label with exactly one finding field omitted.

    Built from a dict rather than by deleting a text line: dropping the line
    that carries the `- ` list marker would change the YAML *structure* instead
    of omitting a field, and would test the wrong thing.
    """
    finding = {k: v for k, v in FINDING.items() if k != field}
    return yaml.safe_dump(
        {"repo": "sqli-flask", "description": "d", "expected_findings": [finding]},
        sort_keys=False,
    )


@pytest.mark.parametrize("field", sorted(FINDING))
def test_every_finding_field_is_required(tmp_path, field):
    corpus, labels = build(tmp_path, label=label_without(field))

    with pytest.raises(CorpusError, match="missing"):
        load_corpus(corpus, labels)


def test_the_dict_built_label_is_itself_valid(tmp_path):
    # Guards the helper above: if a complete FINDING did not load, the
    # parametrised test would be passing for the wrong reason.
    corpus, labels = build(
        tmp_path,
        label=yaml.safe_dump(
            {"repo": "sqli-flask", "description": "d", "expected_findings": [FINDING]},
            sort_keys=False,
        ),
    )
    assert len(load_corpus(corpus, labels)[0].expected) == 1


def test_duplicate_finding_ids_within_a_repo_are_rejected(tmp_path):
    doubled = LABEL + textwrap.indent(
        textwrap.dedent("""\
            - id: sqli-user-lookup
              kind: sql-injection
              path: app.py
              line: 12
              severity: high
              source: semgrep
              snippet: 'cur.execute("SELECT * FROM users WHERE id=" + uid)'
            """),
        "  ",
    )
    corpus, labels = build(tmp_path, label=doubled)

    with pytest.raises(CorpusError, match="duplicate"):
        load_corpus(corpus, labels)


def test_an_invalid_severity_is_rejected(tmp_path):
    corpus, labels = build(tmp_path, label=swap(LABEL, "severity: high", "severity: extremely-bad"))

    with pytest.raises(CorpusError, match="severity"):
        load_corpus(corpus, labels)


def test_an_invalid_source_is_rejected(tmp_path):
    corpus, labels = build(tmp_path, label=swap(LABEL, "source: semgrep", "source: eyeballs"))

    with pytest.raises(CorpusError, match="source"):
        load_corpus(corpus, labels)


@pytest.mark.parametrize("bad", ["0", "-1"])
def test_a_line_number_must_be_positive(tmp_path, bad):
    corpus, labels = build(tmp_path, label=swap(LABEL, "line: 12", f"line: {bad}"))

    with pytest.raises(CorpusError, match="line"):
        load_corpus(corpus, labels)


def test_a_non_integer_line_is_rejected(tmp_path):
    corpus, labels = build(tmp_path, label=swap(LABEL, "line: 12", "line: twelve"))

    with pytest.raises(CorpusError, match="line"):
        load_corpus(corpus, labels)


def test_malformed_yaml_is_reported_as_a_corpus_error(tmp_path):
    corpus, labels = build(tmp_path, label="repo: [unclosed\n")

    with pytest.raises(CorpusError, match="could not be parsed"):
        load_corpus(corpus, labels)


# ── the label must still describe the code ──────────────────────────────────


def test_a_label_pointing_at_a_missing_file_is_rejected(tmp_path):
    corpus, labels = build(tmp_path, label=swap(LABEL, "path: app.py", "path: nope.py"))

    with pytest.raises(CorpusError, match="does not exist"):
        load_corpus(corpus, labels)


def test_a_label_pointing_past_the_end_of_the_file_is_rejected(tmp_path):
    corpus, labels = build(tmp_path, label=swap(LABEL, "line: 12", "line: 9999"))

    with pytest.raises(CorpusError, match="only .* lines"):
        load_corpus(corpus, labels)


def test_a_label_whose_snippet_no_longer_matches_the_line_is_rejected(tmp_path):
    """The anti-drift guard. Edit the corpus, shift the line, and the ground
    truth must break loudly rather than quietly become a lie."""
    shifted = APP.replace("app = Flask(__name__)", "app = Flask(__name__)\n# a new line")
    corpus, labels = build(tmp_path, app=shifted)

    with pytest.raises(CorpusError, match="snippet"):
        load_corpus(corpus, labels)


def test_snippet_matching_ignores_indentation(tmp_path):
    # The file's line is indented four spaces; the label records the code, not
    # its leading whitespace.
    assert '    cur.execute("SELECT * FROM users WHERE id=" + uid)' in APP
    repos = load_corpus(*build(tmp_path))
    assert repos[0].expected[0].line == 12


def test_snippet_matching_tolerates_collapsed_whitespace(tmp_path):
    # Both sides go through normalize_snippet, the same normalisation the
    # fingerprint uses. Keeping those two consistent matters more than being
    # pedantic about spacing inside a string literal.
    corpus, labels = build(
        tmp_path,
        label=swap(
            LABEL,
            "snippet: 'cur.execute(\"SELECT * FROM users WHERE id=\" + uid)'",
            "snippet: 'cur.execute(\"SELECT  *  FROM   users WHERE id=\" + uid)'",
        ),
    )
    assert len(load_corpus(corpus, labels)[0].expected) == 1


def test_a_snippet_naming_different_code_is_rejected(tmp_path):
    corpus, labels = build(
        tmp_path,
        label=swap(
            LABEL,
            "snippet: 'cur.execute(\"SELECT * FROM users WHERE id=\" + uid)'",
            "snippet: 'cur.execute(\"DELETE FROM users\")'",
        ),
    )
    with pytest.raises(CorpusError, match="snippet"):
        load_corpus(corpus, labels)


def test_a_label_path_escaping_the_repo_is_rejected(tmp_path):
    corpus, labels = build(tmp_path, label=swap(LABEL, "path: app.py", "path: ../../../etc/passwd"))

    with pytest.raises(CorpusError, match="escapes"):
        load_corpus(corpus, labels)


# ── dependency findings carry a package, code findings must not ─────────────
#
# A Trivy finding cannot be matched on a line number: it reports a vulnerable
# *package*, and requirements.txt line attribution is unreliable. So the
# matching rule keys dependency findings on the package name, which means the
# label has to carry one. Conversely a package on a Semgrep finding is
# meaningless and almost certainly a copy-paste mistake, so it is rejected.

DEP_LABEL = """\
repo: vuln-deps
description: Pinned dependencies with known advisories.
expected_findings:
  - id: jinja2-sandbox-escape
    kind: vulnerable-dependency
    path: requirements.txt
    line: 1
    severity: high
    source: trivy
    package: Jinja2
    snippet: 'Jinja2==2.10'
"""


def build_deps(tmp_path, label=DEP_LABEL):
    corpus = tmp_path / "corpus"
    labels = tmp_path / "labels"
    (corpus / "vuln-deps").mkdir(parents=True)
    labels.mkdir()
    (corpus / "vuln-deps" / "requirements.txt").write_text(
        "Jinja2==2.10\nPyYAML==5.1\n", encoding="utf-8"
    )
    (labels / "vuln-deps.yaml").write_text(label, encoding="utf-8")
    return corpus, labels


def test_a_trivy_finding_carries_its_package(tmp_path):
    repos = load_corpus(*build_deps(tmp_path))
    assert repos[0].expected[0].package == "Jinja2"


def test_a_trivy_finding_without_a_package_is_rejected(tmp_path):
    label = "\n".join(
        line for line in DEP_LABEL.splitlines() if not line.strip().startswith("package:")
    )
    corpus, labels = build_deps(tmp_path, label + "\n")

    with pytest.raises(CorpusError, match="package"):
        load_corpus(corpus, labels)


def test_a_code_finding_has_no_package(tmp_path):
    assert load_corpus(*build(tmp_path))[0].expected[0].package is None


def test_a_package_on_a_non_dependency_finding_is_rejected(tmp_path):
    corpus, labels = build(tmp_path, label=LABEL + "    package: Flask\n")

    with pytest.raises(CorpusError, match="package"):
        load_corpus(corpus, labels)
