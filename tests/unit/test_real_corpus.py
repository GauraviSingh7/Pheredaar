"""
Invariants on the actual tier-1 corpus.

Loading it at all is the real exercise of the anti-drift guard: if anyone edits
a corpus file and shifts a labelled line, this fails here rather than quietly
producing a wrong benchmark later.
"""

import pytest

from shipcheck.eval.loader import load_corpus
from shipcheck.models import Source

#: Rule families the corpus covers. Adding a new corpus repo means adding its
#: kind here deliberately, which keeps the matching rule in metrics.py honest.
KNOWN_KINDS = {
    "sql-injection",
    "command-injection",
    "unsafe-deserialization",
    "ssrf",
    "debug-enabled",
    "hardcoded-secret",
    "vulnerable-dependency",
}


@pytest.fixture(scope="module")
def repos(corpus_dir, labels_dir):
    return load_corpus(corpus_dir, labels_dir)


def test_the_corpus_loads(repos):
    assert len(repos) == 8


def test_exactly_one_repo_is_clean(repos):
    clean = [r.name for r in repos if r.is_clean]
    assert clean == ["clean-flask"]


def test_every_finding_id_is_unique_across_the_whole_corpus(repos):
    ids = [f.id for r in repos for f in r.expected]
    assert len(ids) == len(set(ids)), "duplicate ids make eval results ambiguous"


def test_every_kind_is_known(repos):
    kinds = {f.kind for r in repos for f in r.expected}
    assert kinds <= KNOWN_KINDS, f"unregistered kinds: {sorted(kinds - KNOWN_KINDS)}"


def test_all_three_scanners_are_exercised(repos):
    sources = {f.source for r in repos for f in r.expected}
    assert sources == {Source.SEMGREP, Source.GITLEAKS, Source.TRIVY}


def test_every_repo_pins_dependencies(repos):
    # Trivy needs a manifest to scan; a repo without one silently contributes
    # nothing to the dependency numbers.
    missing = [r.name for r in repos if not (r.root / "requirements.txt").is_file()]
    assert missing == []


def test_no_corpus_repo_is_a_git_repository(repos):
    # A nested git repo would be committed as an accidental submodule, and
    # tier-1 Gitleaks runs in --no-git filesystem mode because of it.
    nested = [r.name for r in repos if (r.root / ".git").exists()]
    assert nested == []


def test_only_dependency_findings_carry_a_package(repos):
    for repo in repos:
        for finding in repo.expected:
            if finding.source is Source.TRIVY:
                assert finding.package, f"{finding.id} has no package"
            else:
                assert finding.package is None, f"{finding.id} should not have a package"


def test_the_corpus_is_big_enough_to_mean_something(repos):
    total = sum(len(r.expected) for r in repos)
    assert total >= 12, f"only {total} labelled findings; precision would be noise"
