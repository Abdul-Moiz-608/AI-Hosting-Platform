"""Focused tests for environment requirement detection and minimum-env behavior.

Tests that:
  1. All variables present but no truly required value missing -> no env page
  2. Missing .env.example but required values discovered elsewhere -> continue if available
  3. Genuinely required API key missing -> ask only for API key
  4. Genuinely required DATABASE_URL missing -> ask only for DATABASE_URL
  5. Optional variables -> never displayed
  6. No required variables -> no environment setup page
  7. Medium confidence variables are NOT required by themselves
  8. Low confidence variables are never required
  9. Variables with defaults are never required

Run with ``python tests/test_env_label.py``.
"""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.env_schema import (
    Confidence, classify, discover_environment_schema, env_name_to_label,
)

PASSED: list[str] = []
FAILED: list[str] = []


def check(name: str, condition: bool, detail: str = "") -> None:
    (PASSED if condition else FAILED).append(f"{name}{': ' + detail if detail else ''}")


# ── Scenario 1: All variables present, nothing truly required missing ──────
def test_all_variables_present_nothing_missing():
    """If .env.example has values for everything, no env page should appear."""
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / ".env.example").write_text(
            "DATABASE_URL=postgres://localhost/db\n"
            "REDIS_URL=redis://localhost:6379\n"
            "PORT=8000\n"
            "APP_NAME=MyApp\n",
            encoding="utf-8",
        )
        schema = discover_environment_schema(root)
        classified = {item.name: item for item in classify(schema.variables)}
        required = [name for name, item in classified.items() if item.required]
        check("DATABASE_URL is not required (has default)", "DATABASE_URL" not in required)
        check("REDIS_URL is not required (has default)", "REDIS_URL" not in required)
        check("PORT is not required (has default)", "PORT" not in required)
        check("APP_NAME is not required (has default)", "APP_NAME" not in required)
        check("no required variables", len(required) == 0)


# ── Scenario 2: Missing .env.example, required values found elsewhere ────
def test_missing_env_example_required_values_found():
    """Required values found in source/config with defaults -> continue silently."""
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / "config.py").write_text(
            "from pydantic_settings import BaseSettings\n\n"
            "class Settings(BaseSettings):\n"
            "    database_url: str = 'sqlite:///./data/app.db'\n"
            "    port: int = 8000\n",
            encoding="utf-8",
        )
        schema = discover_environment_schema(root)
        classified = {item.name: item for item in classify(schema.variables)}
        required = [name for name, item in classified.items() if item.required]
        check("DATABASE_URL not required (has default from pydantic)", "DATABASE_URL" not in required)
        check("PORT not required (has default from pydantic)", "PORT" not in required)
        check("no required variables", len(required) == 0)


# ── Scenario 3: Genuinely required API key missing ─────────────────────
def test_genuinely_required_api_key_missing():
    """A required API key with no default should be the only missing variable."""
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / ".env.example").write_text(
            "GROQ_API_KEY=\n"
            "PORT=3000\n"
            "APP_NAME=MyApp\n",
            encoding="utf-8",
        )
        schema = discover_environment_schema(root)
        classified = {item.name: item for item in classify(schema.variables)}
        required = [name for name, item in classified.items() if item.required]
        check("GROQ_API_KEY is required (no default)", "GROQ_API_KEY" in required)
        check("PORT is not required (has default)", "PORT" not in required)
        check("APP_NAME is not required (has default)", "APP_NAME" not in required)
        check("only GROQ_API_KEY is required", required == ["GROQ_API_KEY"])


# ── Scenario 4: Genuinely required DATABASE_URL missing ────────────────
def test_genuinely_required_database_url_missing():
    """A DATABASE_URL with no default should be the only missing variable."""
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / ".env.example").write_text(
            "DATABASE_URL=\n"
            "REDIS_URL=redis://localhost\n"
            "GITHUB_TOKEN=optional\n",
            encoding="utf-8",
        )
        schema = discover_environment_schema(root)
        classified = {item.name: item for item in classify(schema.variables)}
        required = [name for name, item in classified.items() if item.required]
        check("DATABASE_URL is required (no default)", "DATABASE_URL" in required)
        check("REDIS_URL is not required (has default)", "REDIS_URL" not in required)
        check("GITHUB_TOKEN is not required (has default)", "GITHUB_TOKEN" not in required)
        check("only DATABASE_URL is required", required == ["DATABASE_URL"])


# ── Scenario 5: Optional variables never displayed ─────────────────────
def test_optional_variables_never_displayed():
    """Variables with defaults, optional hints, or commented out should never be required."""
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / ".env.example").write_text(
            "# Optional telemetry\n"
            "# TELEMETRY_ENABLED=true\n"
            "DATABASE_URL=postgres://localhost/db\n"
            "# Optional cache\n"
            "REDIS_URL=redis://localhost:6379\n",
            encoding="utf-8",
        )
        schema = discover_environment_schema(root)
        classified = {item.name: item for item in classify(schema.variables)}
        check("TELEMETRY_ENABLED not required (commented out, has default)", not classified["TELEMETRY_ENABLED"].required)
        check("DATABASE_URL not required (has default)", not classified["DATABASE_URL"].required)
        check("REDIS_URL not required (has default)", not classified["REDIS_URL"].required)
        required = [name for name, item in classified.items() if item.required]
        check("no required variables at all", len(required) == 0)


# ── Scenario 6: No required variables -> no environment setup page ─────
def test_no_required_variables_no_env_page():
    """If nothing is required, the env page should not appear."""
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / ".env.example").write_text(
            "PORT=3000\n"
            "HOST=localhost\n"
            "DEBUG=true\n",
            encoding="utf-8",
        )
        schema = discover_environment_schema(root)
        classified = classify(schema.variables)
        required = [item for item in classified if item.required]
        check("no required variables", len(required) == 0)
        for item in classified:
            check(f"{item.name} is not required", not item.required)
            check(f"{item.name} has fallback", item.has_default)


# ── Medium confidence is NOT required by itself ────────────────────────
def test_medium_confidence_not_required():
    """os.getenv() / process.env alone should NOT create a user-facing requirement."""
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / "app.py").write_text(
            'import os\n'
            'API_KEY = os.getenv("MEDIUM_API_KEY")\n'
            'DB_URL = os.environ["MEDIUM_DB_URL"]\n'
            'FEATURE = os.getenv("MEDIUM_FEATURE", "off")\n',
            encoding="utf-8",
        )
        schema = discover_environment_schema(root)
        classified = {item.name: item for item in classify(schema.variables)}
        check("MEDIUM_API_KEY not required (medium confidence)", not classified["MEDIUM_API_KEY"].required)
        check("MEDIUM_DB_URL not required (medium confidence)", not classified["MEDIUM_DB_URL"].required)
        check("MEDIUM_FEATURE not required (has default)", not classified["MEDIUM_FEATURE"].required)
        required = [name for name, item in classified.items() if item.required]
        check("no required variables from medium sources", len(required) == 0)


# ── Low confidence never required ──────────────────────────────────────
def test_low_confidence_never_required():
    """Weak/heuristic matches should never create a user-facing requirement."""
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / "README.md").write_text(
            "You can optionally set `WEAK_VAR` for custom behavior.\n"
            "Make sure `ANOTHER_VAR` is configured in your deployment.\n",
            encoding="utf-8",
        )
        schema = discover_environment_schema(root)
        classified = {item.name: item for item in classify(schema.variables)}
        check("WEAK_VAR not required (low confidence)", not classified["WEAK_VAR"].required)
        check("WEAK_VAR is review only", classified["WEAK_VAR"].review_only)
        check("ANOTHER_VAR not required (low confidence)", not classified["ANOTHER_VAR"].required)
        required = [name for name, item in classified.items() if item.required]
        check("no required variables from low sources", len(required) == 0)


# ── Variables with defaults never required ─────────────────────────────
def test_variables_with_defaults_never_required():
    """Any variable with a declared or code-level default should never be required."""
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / ".env.example").write_text(
            "DATABASE_URL=sqlite:///./data/app.db\n"
            "REDIS_URL=redis://localhost:6379\n"
            "PORT=8000\n",
            encoding="utf-8",
        )
        schema = discover_environment_schema(root)
        classified = {item.name: item for item in classify(schema.variables)}
        for name, item in classified.items():
            check(f"{name} not required when has_default={item.has_default}",
                  not item.required or not item.has_default)


# ── Framework-required without default IS required ─────────────────────
def test_framework_required_without_default():
    """Pydantic field with no default should be required."""
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / "config.py").write_text(
            "from pydantic_settings import BaseSettings\n\n"
            "class Settings(BaseSettings):\n"
            "    database_url: str\n"
            "    api_key: str\n"
            "    port: int = 8000\n",
            encoding="utf-8",
        )
        schema = discover_environment_schema(root)
        classified = {item.name: item for item in classify(schema.variables)}
        check("DATABASE_URL is required (framework, no default)", classified["DATABASE_URL"].required)
        check("API_KEY is required (framework, no default)", classified["API_KEY"].required)
        check("PORT is not required (has default)", not classified["PORT"].required)
        required = sorted(name for name, item in classified.items() if item.required)
        check("DATABASE_URL and API_KEY are the only required", required == ["API_KEY", "DATABASE_URL"])


# ── Docker Compose ${VAR} without default IS required ──────────────────
def test_docker_compose_required():
    """${VAR} without default in compose file is required."""
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / "compose.yml").write_text(
            "services:\n"
            "  app:\n"
            "    image: ${IMAGE_NAME}\n"
            "    environment:\n"
            "      - DATABASE_URL\n"
            "      - REDIS_URL=redis://localhost\n",
            encoding="utf-8",
        )
        schema = discover_environment_schema(root)
        classified = {item.name: item for item in classify(schema.variables)}
        check("IMAGE_NAME is required (compose ${VAR}, no default)", classified["IMAGE_NAME"].required)
        check("DATABASE_URL is required (compose env, no value)", classified["DATABASE_URL"].required)
        check("REDIS_URL is not required (has default)", not classified["REDIS_URL"].required)


# ── Label generation ───────────────────────────────────────────────────
def test_label_generation():
    """Test that env_name_to_label correctly converts variable names."""
    check("DATABASE_URL -> Database Url", env_name_to_label("DATABASE_URL") == "Database Url")
    check("API_KEY -> Api Key", env_name_to_label("API_KEY") == "Api Key")
    check("GROQ_API_KEY -> Groq Api Key", env_name_to_label("GROQ_API_KEY") == "Groq Api Key")
    check("VAULT_MASTER_KEY -> Vault Master Key", env_name_to_label("VAULT_MASTER_KEY") == "Vault Master Key")
    check("REDIS_URL -> Redis Url", env_name_to_label("REDIS_URL") == "Redis Url")
    check("PORT -> Port", env_name_to_label("PORT") == "Port")
    check("EMPTY STRING", env_name_to_label("") == "")


# ── Multiple missing variables returned together ───────────────────────
def test_multiple_missing_returned_together():
    """Multiple genuinely required missing values should be returned together."""
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / ".env.example").write_text(
            "DATABASE_URL=\nAPI_KEY=\nSECRET_KEY=\n",
            encoding="utf-8",
        )
        schema = discover_environment_schema(root)
        classified = {item.name: item for item in classify(schema.variables)}
        required = sorted(name for name, item in classified.items() if item.required)
        check("3 required variables", len(required) == 3)
        check("DATABASE_URL required", "DATABASE_URL" in required)
        check("API_KEY required", "API_KEY" in required)
        check("SECRET_KEY required", "SECRET_KEY" in required)


# ── README required marker creates HIGH confidence ─────────────────────
def test_readme_required_marker():
    """README explicitly stating 'required' should create a HIGH confidence entry."""
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / "README.md").write_text(
            "`DATABASE_URL` is required to start the application.\n"
            "`PORT` is optional.\n",
            encoding="utf-8",
        )
        schema = discover_environment_schema(root)
        classified = {item.name: item for item in classify(schema.variables)}
        check("DATABASE_URL is HIGH confidence (readme required)", classified["DATABASE_URL"].confidence == Confidence.HIGH)
        check("DATABASE_URL is required", classified["DATABASE_URL"].required)
        check("PORT is LOW confidence (readme mention only)", classified["PORT"].confidence == Confidence.LOW)
        check("PORT is not required (low confidence)", not classified["PORT"].required)


# ── Combined sources strengthen evidence ────────────────────────────────
def test_combined_sources_strengthen_evidence():
    """Multiple sources for the same variable strengthen the evidence."""
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / ".env.example").write_text("DATABASE_URL=\n", encoding="utf-8")
        (root / "config.py").write_text(
            "from pydantic_settings import BaseSettings\n\n"
            "class Settings(BaseSettings):\n"
            "    database_url: str\n",
            encoding="utf-8",
        )
        schema = discover_environment_schema(root)
        classified = {item.name: item for item in classify(schema.variables)}
        check("DATABASE_URL is required (env.example + pydantic)", classified["DATABASE_URL"].required)
        check("DATABASE_URL has multiple sources", len(classified["DATABASE_URL"].sources) > 1)


# ── Commented out in .env.example is optional ──────────────────────────
def test_commented_out_is_optional():
    """Commented-out variables in .env.example should be optional."""
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / ".env.example").write_text(
            "# GITHUB_TOKEN=\n"
            "DATABASE_URL=\n",
            encoding="utf-8",
        )
        schema = discover_environment_schema(root)
        classified = {item.name: item for item in classify(schema.variables)}
        check("GITHUB_TOKEN not required (commented out, has default)", not classified["GITHUB_TOKEN"].required)
        check("DATABASE_URL is required (not commented, no default)", classified["DATABASE_URL"].required)


# ── Main ───────────────────────────────────────────────────────────────

def main() -> int:
    test_all_variables_present_nothing_missing()
    test_missing_env_example_required_values_found()
    test_genuinely_required_api_key_missing()
    test_genuinely_required_database_url_missing()
    test_optional_variables_never_displayed()
    test_no_required_variables_no_env_page()
    test_medium_confidence_not_required()
    test_low_confidence_never_required()
    test_variables_with_defaults_never_required()
    test_framework_required_without_default()
    test_docker_compose_required()
    test_label_generation()
    test_multiple_missing_returned_together()
    test_readme_required_marker()
    test_combined_sources_strengthen_evidence()
    test_commented_out_is_optional()

    print(f"\n{len(PASSED)} passed, {len(FAILED)} failed")
    if FAILED:
        print("\nFAILURES")
        for failure in FAILED:
            print(f"  FAIL: {failure}")
        return 1
    print("All env-requirement tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
