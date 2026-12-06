"""
Paths an LLM-authored patch may never touch, whatever the allowlist says.

This list exists because of a reward hack the six gates do not otherwise cover.
Gate 4 is "the existing test suite still passes" — so a patch that edits
conftest.py or pytest configuration makes gate 4 pass *vacuously*. Likewise
.semgrepignore neuters gates 1 and 2, and a CI workflow runs with real
credentials the moment the branch is pushed.

Gate 5's "within 50 lines of the finding" rule is no defence here, because the
finding may itself be *in* conftest.py. So this is a hard boundary checked
independently of, and overriding, any allowlist.

Scope note: this governs the **patch** route, whose patches are written by a
language model. The **bump** route is deterministic, has no LLM in it, and owns
dependency manifests under its own narrower rule (only the pinned version of
one named package may change). That is why manifests are denied here without
making version bumps impossible.
"""

import pytest

from shipcheck.denied_paths import DENIED_GLOBS, is_denied

# ── CI runs with credentials ────────────────────────────────────────────────


@pytest.mark.parametrize(
    "path",
    [
        ".github/workflows/ci.yml",
        ".github/workflows/nested/deploy.yaml",
        ".github/dependabot.yml",
        ".gitlab-ci.yml",
        "Jenkinsfile",
        "azure-pipelines.yml",
        ".circleci/config.yml",
        ".pre-commit-config.yaml",
    ],
)
def test_ci_configuration_is_denied(path):
    assert is_denied(path), f"{path} would run with real credentials once pushed"


# ── anything that can neuter a gate ─────────────────────────────────────────


@pytest.mark.parametrize(
    "path",
    [
        # Gate 4: make the test suite pass vacuously.
        "conftest.py",
        "tests/conftest.py",
        "src/deep/nested/conftest.py",
        "pyproject.toml",
        "packages/api/pyproject.toml",
        "setup.cfg",
        "tox.ini",
        "pytest.ini",
        "setup.py",
        "Makefile",
        # Gates 1 and 2: stop the scanner reporting at all.
        ".semgrepignore",
        ".semgrep.yml",
        ".semgrep/rules.yaml",
        ".gitleaks.toml",
        ".gitleaksignore",
        ".trivyignore",
        # Python imports these automatically at startup: silent code execution.
        "sitecustomize.py",
        "src/usercustomize.py",
        # The repository's own history and diff handling.
        ".git/config",
        ".gitattributes",
        # Build-time code execution.
        "Dockerfile",
        "docker/Dockerfile.prod",
        "docker-compose.yml",
    ],
)
def test_gate_neutering_paths_are_denied(path):
    assert is_denied(path)


def test_dependency_manifests_are_denied_to_llm_patches():
    # Owned by the deterministic bump route, not by a model-written patch. A
    # fix that genuinely needs a new dependency should be reported unfixable
    # for a human to decide, not quietly added.
    for manifest in (
        "requirements.txt",
        "requirements-dev.txt",
        "poetry.lock",
        "Pipfile",
        "Pipfile.lock",
        "uv.lock",
    ):
        assert is_denied(manifest), manifest


# ── secrets ─────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("path", [".env", ".env.production", "config/.env.local"])
def test_environment_files_are_denied(path):
    assert is_denied(path)


# ── ordinary source is not denied ───────────────────────────────────────────


@pytest.mark.parametrize(
    "path",
    [
        "app.py",
        "src/app.py",
        "src/shipcheck/models.py",
        "tests/test_app.py",
        "tests/unit/test_models.py",
        "README.md",
        "docs/guide.md",
        "templates/index.html",
        "src/settings.py",
        "notconftest.py",
        "src/pyproject_helper.py",
    ],
)
def test_ordinary_files_are_not_denied(path):
    assert not is_denied(path), f"{path} must remain patchable"


# ── traversal and absolutes are never legitimate ────────────────────────────


@pytest.mark.parametrize(
    "path",
    ["../outside.py", "../../etc/passwd", "/etc/passwd", "C:/Windows/system32/x.dll", ""],
)
def test_paths_that_are_not_repo_relative_are_denied(path):
    assert is_denied(path)


def test_windows_separators_do_not_evade_the_list():
    assert is_denied(r".github\workflows\ci.yml")
    assert is_denied(r"tests\conftest.py")


def test_case_differences_do_not_evade_the_list():
    # Windows and macOS filesystems are case-insensitive, so a patch naming
    # .GITHUB/ would land on the real directory.
    assert is_denied(".GitHub/workflows/ci.yml")
    assert is_denied("DOCKERFILE")


# ── the list itself ─────────────────────────────────────────────────────────


def test_the_list_is_not_empty_and_is_a_tuple_of_strings():
    assert DENIED_GLOBS
    assert all(isinstance(p, str) and p for p in DENIED_GLOBS)


def test_there_is_a_single_source_of_truth():
    # Two hand-maintained copies of a security list are two lists that will
    # eventually disagree, and the one that matters is whichever is checked
    # last. Everything must import this module.
    import shipcheck.denied_paths as module

    assert module.DENIED_GLOBS is DENIED_GLOBS
