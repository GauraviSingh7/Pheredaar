"""
The single source of truth for paths an LLM-authored patch may never touch.

This is a hard boundary, checked independently of — and overriding — any
allowlist. It exists because of a reward hack the six verify gates do not
otherwise cover:

* Gate 4 is "the existing test suite still passes", so a patch editing
  ``conftest.py`` or pytest configuration makes gate 4 pass **vacuously**.
* ``.semgrepignore`` / ``.gitleaks.toml`` / ``.trivyignore`` neuter gates 1
  and 2 by stopping the scanner reporting at all.
* A CI workflow runs with real credentials the moment a branch is pushed, so a
  patch that writes one is a credential compromise, not a code change.
* ``sitecustomize.py`` and ``usercustomize.py`` are imported automatically by
  CPython at startup — writing either is silent arbitrary code execution.

Gate 5's "within 50 lines of the finding" rule is no defence, because the
finding may itself be *in* one of these files.

**There is deliberately only one copy of this list.** Two hand-maintained
copies of a security list are two lists that will eventually disagree, and the
one that matters is whichever is checked last.

Scope: this governs the **patch** route, whose patches a language model writes.
The **bump** route is deterministic, contains no LLM, and owns dependency
manifests under its own narrower rule — only the pinned version of one named
package may change. That is why manifests appear here without making version
bumps impossible.
"""

from __future__ import annotations

import re
from fnmatch import fnmatchcase

_WINDOWS_DRIVE_RE = re.compile(r"^[a-z]:")

#: Patterns are matched case-insensitively, because Windows and macOS
#: filesystems are case-insensitive and ``.GITHUB/`` lands on the real
#: directory. Three forms are supported: ``prefix/**``, ``**/name`` (matched
#: against the basename) and a plain pattern matched against the whole path.
DENIED_GLOBS: tuple[str, ...] = (
    # --- CI and automation: runs with real credentials once pushed ----------
    ".github/**",
    ".circleci/**",
    ".gitlab/**",
    "**/.gitlab-ci.yml",
    "**/jenkinsfile",
    "**/azure-pipelines.yml",
    "**/azure-pipelines.yaml",
    "**/.pre-commit-config.yaml",
    "**/.travis.yml",
    # --- Test configuration: would make gate 4 pass vacuously ---------------
    "**/conftest.py",
    "**/pyproject.toml",
    "**/setup.cfg",
    "**/setup.py",
    "**/tox.ini",
    "**/pytest.ini",
    "**/makefile",
    "**/noxfile.py",
    # --- Scanner configuration: would neuter gates 1 and 2 ------------------
    ".semgrep/**",
    "**/.semgrepignore",
    "**/.semgrep.yml",
    "**/.semgrep.yaml",
    "**/.gitleaks.toml",
    "**/.gitleaksignore",
    "**/.trivyignore",
    "**/.bandit",
    "**/.flake8",
    # --- Imported automatically by CPython: silent code execution -----------
    "**/sitecustomize.py",
    "**/usercustomize.py",
    # --- Build-time code execution ------------------------------------------
    "**/dockerfile",
    "**/dockerfile.*",
    "**/docker-compose.yml",
    "**/docker-compose.yaml",
    "**/docker-compose.*.yml",
    # --- The repository's own machinery -------------------------------------
    ".git/**",
    "**/.gitattributes",
    "**/.gitmodules",
    # --- Secrets -------------------------------------------------------------
    "**/.env",
    "**/.env.*",
    "**/.npmrc",
    "**/.netrc",
    "**/id_rsa",
    "**/*.pem",
    # --- Dependency manifests: owned by the deterministic bump route --------
    "**/requirements.txt",
    "**/requirements-*.txt",
    "**/requirements*.txt",
    "**/poetry.lock",
    "**/pipfile",
    "**/pipfile.lock",
    "**/uv.lock",
    "**/pdm.lock",
    "**/constraints.txt",
)


def is_denied(path: str) -> bool:
    """True when an LLM-authored patch must not touch ``path``.

    Anything that is not a plain repo-relative path — empty, absolute, or
    climbing out with ``..`` — is denied outright. Those are never legitimate
    finding locations, and a patch producing one is already misbehaving.
    """
    if not path or not path.strip():
        return True

    candidate = path.strip().replace("\\", "/").lower()

    if candidate.startswith("/") or _WINDOWS_DRIVE_RE.match(candidate):
        return True
    if any(segment == ".." for segment in candidate.split("/")):
        return True

    basename = candidate.rsplit("/", 1)[-1]

    for pattern in DENIED_GLOBS:
        if pattern.endswith("/**"):
            prefix = pattern[:-3]
            if candidate == prefix or candidate.startswith(f"{prefix}/"):
                return True
        elif pattern.startswith("**/"):
            if fnmatchcase(basename, pattern[3:]):
                return True
        elif fnmatchcase(candidate, pattern):
            return True

    return False
