"""Shared fixtures. No network, no Docker, no API key is used by anything here."""

from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="session")
def repo_root() -> Path:
    return REPO_ROOT


@pytest.fixture(scope="session")
def corpus_dir() -> Path:
    return REPO_ROOT / "tests" / "eval" / "corpus"


@pytest.fixture(scope="session")
def labels_dir() -> Path:
    return REPO_ROOT / "tests" / "eval" / "labels"


@pytest.fixture(scope="session")
def golden_dir() -> Path:
    return REPO_ROOT / "tests" / "golden"
