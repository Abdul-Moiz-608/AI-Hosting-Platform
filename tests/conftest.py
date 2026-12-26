"""Shared pytest fixtures and hermetic test environment.

conftest is imported before any test module (and therefore before any
``app.*`` import), so forcing settings here isolates the whole suite from
the developer's workspace ``.env``. Environment variables take precedence
over the env file in pydantic-settings. In particular a workspace
``VAULT_MASTER_KEY`` that is not a valid Fernet key (placeholder, rotated,
truncated) must never break ``LocalVault`` tests, and tests must never
read or write the developer's real database or use real API keys.
"""

import os
import tempfile
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

_TEST_DB_DIR = Path(tempfile.mkdtemp(prefix="launchforge-tests-"))

# Force (not setdefault): the workspace .env / shell environment must not
# leak into tests. The Fernet key is generated per test run and is only
# ever used to encrypt throwaway values inside the temporary database.
os.environ["VAULT_MASTER_KEY"] = Fernet.generate_key().decode()
os.environ["DATABASE_URL"] = f"sqlite:///{_TEST_DB_DIR / 'test.db'}"
os.environ["ADMIN_TOKEN"] = ""
os.environ["DOCTOR_SHARED_TOKEN"] = "test-doctor-token"
os.environ["PUBLIC_API_BASE_URL"] = ""
os.environ["ALLOW_LOCAL_BOOTSTRAP_BASE_URL"] = "false"
os.environ["TUNNEL_AUTO_START"] = "false"
os.environ["REDIS_URL"] = ""
os.environ["GROQ_API_KEY"] = ""
os.environ["KIMI_API_KEY"] = ""
os.environ["GITHUB_TOKEN"] = ""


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
