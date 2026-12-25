"""Shared pytest fixtures for tests that also support direct script execution."""

from pathlib import Path

import pytest


@pytest.fixture
def root(tmp_path: Path, request: pytest.FixtureRequest) -> Path:
    """Build the repository fixture used by token-budget analysis tests."""
    from test_analysis_token_budget import build_large_repo

    ambiguous = request.node.name in {
        "test_ambiguous_still_uses_groq",
        "test_413_retains_rule_engine",
    }
    return build_large_repo(tmp_path / ("ambiguous" if ambiguous else "plain"), ambiguous=ambiguous)


@pytest.fixture
def tmp(tmp_path: Path) -> Path:
    """Compatibility alias for the transfer test's script-style fixture."""
    return tmp_path
