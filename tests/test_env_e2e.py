"""End-to-end tests: repo analysis → classification → validation → frontend rendering.

Run with ``python tests/test_env_e2e.py``.
"""
import sys
from pathlib import Path
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.env_schema import (
    Confidence, classify, discover_environment_schema, env_name_to_label,
    schema_from_detection, variable_from_dict,
)

PASSED: list[str] = []
FAILED: list[str] = []


def check(name: str, condition: bool, detail: str = "") -> None:
    (PASSED if condition else FAILED).append(f"{name}{': ' + detail if detail else ''}")


# ── Simulates repository_analysis._apply_deterministic_findings() ──────
def simulate_analysis(root: Path) -> dict:
    """Simulates the analysis pipeline that stores env_schema in detection."""
    schema = discover_environment_schema(root)
    payload = schema.to_payload()
    discovery = schema.to_dict()
    classified = classify(schema.variables)
    required = [item.name for item in classified if item.required]
    return {
        "env_schema": payload,
        "env_discovery": discovery,
        "env_vars_required": required,
    }


# ── Simulates environment_stage.validate_environment() ─────────────────
def simulate_validate(detection: dict, provided: set[str] = None) -> dict:
    """Simulates environment validation against the approved store."""
    provided = provided or set()
    discovered = schema_from_detection(detection)
    classified = classify(discovered)

    variables = []
    for item in classified:
        if item.review_only:
            continue
        if item.has_default:
            continue
        if item.name in provided:
            continue
        variables.append({
            "name": item.name,
            "required": item.required,
            "confidence": item.confidence.value,
            "is_secret": item.is_secret,
            "label": env_name_to_label(item.name),
            "has_default": item.has_default,
            "review_only": item.review_only,
            "provided": item.name in provided,
        })

    missing = sorted(v["name"] for v in variables if v["required"] and not v["provided"])
    return {
        "variables": variables,
        "missing": missing,
        "passed": len(missing) == 0,
    }


# ── Test 1: Missing GROQ_API_KEY → env page shows GROQ_API_KEY ───────
def test_missing_api_key():
    """Repo with .env.example missing GROQ_API_KEY should block with that key."""
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / ".env.example").write_text(
            "DATABASE_URL=postgres://localhost/db\nGROQ_API_KEY=\nPORT=3000\n",
            encoding="utf-8",
        )
        detection = simulate_analysis(root)
        report = simulate_validate(detection)

        check("analysis discovers GROQ_API_KEY",
              "GROQ_API_KEY" in detection["env_vars_required"])
        check("validation fails", not report["passed"])
        check("missing contains GROQ_API_KEY",
              "GROQ_API_KEY" in report["missing"])
        check("only GROQ_API_KEY is missing",
              report["missing"] == ["GROQ_API_KEY"])
        check("GROQ_API_KEY has label",
              any(v["name"] == "GROQ_API_KEY" and v["label"] == "Groq Api Key"
                  for v in report["variables"]))
        check("PORT not in report (has default)",
              not any(v["name"] == "PORT" for v in report["variables"]))
        check("DATABASE_URL not in report (has default)",
              not any(v["name"] == "DATABASE_URL" for v in report["variables"]))
        print("test_missing_api_key: PASSED")


# ── Test 2: All vars present → no env page ────────────────────────────
def test_all_vars_present():
    """When all required vars have values, deployment continues."""
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / ".env.example").write_text(
            "DATABASE_URL=postgres://localhost/db\nPORT=3000\nAPP_NAME=MyApp\n",
            encoding="utf-8",
        )
        detection = simulate_analysis(root)
        report = simulate_validate(detection)

        check("no required vars", len(detection["env_vars_required"]) == 0)
        check("validation passes", report["passed"])
        check("missing is empty", len(report["missing"]) == 0)
        print("test_all_vars_present: PASSED")


# ── Test 3: Multiple missing keys → all shown ──────────────────────────
def test_multiple_missing_keys():
    """Multiple genuinely required missing keys should all be shown."""
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / ".env.example").write_text(
            "DATABASE_URL=\nGROQ_API_KEY=\nOPENAI_API_KEY=\nREDIS_URL=redis://localhost\n",
            encoding="utf-8",
        )
        detection = simulate_analysis(root)
        report = simulate_validate(detection)

        check("analysis finds 3 required",
              len(detection["env_vars_required"]) == 3)
        check("validation fails", not report["passed"])
        check("missing has 3 vars", len(report["missing"]) == 3)
        check("DATABASE_URL in missing", "DATABASE_URL" in report["missing"])
        check("GROQ_API_KEY in missing", "GROQ_API_KEY" in report["missing"])
        check("OPENAI_API_KEY in missing", "OPENAI_API_KEY" in report["missing"])
        check("REDIS_URL not in missing (has default)",
              "REDIS_URL" not in report["missing"])
        print("test_multiple_missing_keys: PASSED")


# ── Test 4: User provides value → revalidation passes ─────────────────
def test_user_provides_value():
    """After user enters GROQ_API_KEY, revalidation should pass."""
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / ".env.example").write_text(
            "DATABASE_URL=postgres://localhost/db\nGROQ_API_KEY=\nPORT=3000\n",
            encoding="utf-8",
        )
        detection = simulate_analysis(root)

        # First validation: missing
        report1 = simulate_validate(detection)
        check("first validation fails", not report1["passed"])
        check("GROQ_API_KEY missing", "GROQ_API_KEY" in report1["missing"])

        # User provides value
        report2 = simulate_validate(detection, provided={"GROQ_API_KEY"})
        check("second validation passes", report2["passed"])
        check("no missing after providing", len(report2["missing"]) == 0)
        print("test_user_provides_value: PASSED")


# ── Test 5: Pydantic fields without default → required ────────────────
def test_pydantic_required_fields():
    """Pydantic BaseSettings fields without defaults are required."""
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / "config.py").write_text(
            "from pydantic_settings import BaseSettings\n"
            "class Settings(BaseSettings):\n"
            "    database_url: str\n"
            "    api_key: str\n"
            "    port: int = 8000\n",
            encoding="utf-8",
        )
        detection = simulate_analysis(root)
        report = simulate_validate(detection)

        check("DATABASE_URL is required", "DATABASE_URL" in detection["env_vars_required"])
        check("API_KEY is required", "API_KEY" in detection["env_vars_required"])
        check("PORT not required (has default)", "PORT" not in detection["env_vars_required"])
        check("validation fails", not report["passed"])
        check("DATABASE_URL in missing", "DATABASE_URL" in report["missing"])
        check("API_KEY in missing", "API_KEY" in report["missing"])
        print("test_pydantic_required_fields: PASSED")


# ── Test 6: os.getenv alone → NOT required ────────────────────────────
def test_os_getenv_not_required():
    """os.getenv() alone should not create a user-facing requirement."""
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / "app.py").write_text(
            'import os\nAPI_KEY = os.getenv("MY_API_KEY")\n',
            encoding="utf-8",
        )
        detection = simulate_analysis(root)
        report = simulate_validate(detection)

        check("MY_API_KEY not required (medium confidence)",
              "MY_API_KEY" not in detection["env_vars_required"])
        check("validation passes", report["passed"])
        print("test_os_getenv_not_required: PASSED")


# ── Test 7: Docker Compose ${VAR} without default → required ──────────
def test_docker_compose_required():
    """${VAR} in docker-compose without default is required."""
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / "compose.yml").write_text(
            "services:\n  app:\n    image: ${IMAGE_NAME}\n    environment:\n      - DATABASE_URL\n",
            encoding="utf-8",
        )
        detection = simulate_analysis(root)
        report = simulate_validate(detection)

        check("IMAGE_NAME required", "IMAGE_NAME" in detection["env_vars_required"])
        check("DATABASE_URL required", "DATABASE_URL" in detection["env_vars_required"])
        check("validation fails", not report["passed"])
        print("test_docker_compose_required: PASSED")


# ── Test 8: Commented out vars → optional ──────────────────────────────
def test_commented_out_optional():
    """Commented-out .env.example entries should be optional."""
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / ".env.example").write_text(
            "# GITHUB_TOKEN=\nDATABASE_URL=\n",
            encoding="utf-8",
        )
        detection = simulate_analysis(root)
        report = simulate_validate(detection)

        check("GITHUB_TOKEN not required (commented out)",
              "GITHUB_TOKEN" not in detection["env_vars_required"])
        check("DATABASE_URL is required", "DATABASE_URL" in detection["env_vars_required"])
        check("only DATABASE_URL missing", report["missing"] == ["DATABASE_URL"])
        print("test_commented_out_optional: PASSED")


# ── Test 9: Detection payload round-trip ───────────────────────────────
def test_detection_roundtrip():
    """Schema stored in detection can be rehydrated with identical results."""
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / ".env.example").write_text(
            "GROQ_API_KEY=\nDATABASE_URL=\nPORT=3000\n",
            encoding="utf-8",
        )
        # Step 1: Discovery
        schema = discover_environment_schema(root)
        classified1 = classify(schema.variables)
        required1 = sorted(v.name for v in classified1 if v.required)

        # Step 2: Store in detection
        payload = schema.to_payload()
        detection = {"env_schema": payload, "env_discovery": schema.to_dict()}

        # Step 3: Rehydrate
        rehydrated = schema_from_detection(detection)
        classified2 = classify(rehydrated)
        required2 = sorted(v.name for v in classified2 if v.required)

        check("rehydrated count matches", len(rehydrated) == len(schema.variables))
        check("required vars match after roundtrip", required1 == required2)
        print("test_detection_roundtrip: PASSED")


# ── Test 10: Variable dict round-trip ──────────────────────────────────
def test_variable_dict_roundtrip():
    """EnvVariable can be serialized to dict and reconstructed identically."""
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / ".env.example").write_text("API_KEY=\n", encoding="utf-8")
        schema = discover_environment_schema(root)
        original = schema.variables[0]

        # Serialize
        payload = original.to_dict()
        # Reconstruct
        reconstructed = variable_from_dict(payload)

        check("name survives roundtrip", reconstructed.name == original.name)
        check("has_default survives", reconstructed.has_default == original.has_default)
        check("framework_required survives", reconstructed.framework_required == original.framework_required)
        check("optional_hint survives", reconstructed.optional_hint == original.optional_hint)
        check("required_hint survives", reconstructed.required_hint == original.required_hint)
        print("test_variable_dict_roundtrip: PASSED")


# ── Test 11: Low confidence from README → review only ─────────────────
def test_readme_mention_review_only():
    """README mentions without strong evidence should be review-only."""
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / "README.md").write_text(
            "Set the DATABASE_URL variable.\nAlso configure PORT.\n",
            encoding="utf-8",
        )
        detection = simulate_analysis(root)
        report = simulate_validate(detection)

        check("DATABASE_URL not required (low confidence)",
              "DATABASE_URL" not in detection["env_vars_required"])
        check("PORT not required (low confidence)",
              "PORT" not in detection["env_vars_required"])
        check("validation passes (no required vars)", report["passed"])
        print("test_readme_mention_review_only: PASSED")


# ── Test 12: README required marker → HIGH confidence ──────────────────
def test_readme_required_marker():
    """README explicitly saying 'required' creates a HIGH confidence entry."""
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / "README.md").write_text(
            "`API_KEY` is required.\n`PORT` is optional.\n",
            encoding="utf-8",
        )
        detection = simulate_analysis(root)

        check("API_KEY is required (readme required marker)",
              "API_KEY" in detection["env_vars_required"])
        check("PORT not required (readme optional mention)",
              "PORT" not in detection["env_vars_required"])
        print("test_readme_required_marker: PASSED")


# ── Test 13: Variables already provided → not missing ─────────────────
def test_already_provided_not_missing():
    """Variables with values in the store should not be reported as missing."""
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / ".env.example").write_text(
            "DATABASE_URL=\nGROQ_API_KEY=\n",
            encoding="utf-8",
        )
        detection = simulate_analysis(root)
        report = simulate_validate(detection, provided={"DATABASE_URL"})

        check("DATABASE_URL not missing (already provided)",
              "DATABASE_URL" not in report["missing"])
        check("GROQ_API_KEY still missing", "GROQ_API_KEY" in report["missing"])
        print("test_already_provided_not_missing: PASSED")


# ── Test 14: Environment label generation for all formats ──────────────
def test_label_formats():
    """env_name_to_label handles all common variable name patterns."""
    cases = [
        ("DATABASE_URL", "Database Url"),
        ("API_KEY", "Api Key"),
        ("GROQ_API_KEY", "Groq Api Key"),
        ("VAULT_MASTER_KEY", "Vault Master Key"),
        ("REDIS_URL", "Redis Url"),
        ("PORT", "Port"),
        ("APP_NAME", "App Name"),
        ("DB_HOST", "Db Host"),
        ("", ""),
    ]
    for name, expected in cases:
        actual = env_name_to_label(name)
        check(f"label({name}) = {expected}", actual == expected, f"got {actual!r}")
    print("test_label_formats: PASSED")


# ── Test 15: Frontend renderEnvironment decision ───────────────────────
def test_frontend_render_decision():
    """Simulates the frontend's renderEnvironment() decision logic."""
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / ".env.example").write_text(
            "GROQ_API_KEY=\nDATABASE_URL=\nPORT=3000\n",
            encoding="utf-8",
        )
        detection = simulate_analysis(root)

        # Case 1: No values provided → env page should show
        report1 = simulate_validate(detection)
        missing_vars1 = [v for v in report1["variables"]
                         if v["name"] in report1["missing"]]
        check("env page should show when vars missing",
              len(missing_vars1) > 0)

        # Case 2: All values provided → env page should hide
        report2 = simulate_validate(detection, provided={"GROQ_API_KEY", "DATABASE_URL"})
        missing_vars2 = [v for v in report2["variables"]
                         if v["name"] in report2["missing"]]
        check("env page should hide when nothing missing",
              len(missing_vars2) == 0)

        # Case 3: Partially provided → only missing shown
        report3 = simulate_validate(detection, provided={"DATABASE_URL"})
        missing_vars3 = [v for v in report3["variables"]
                         if v["name"] in report3["missing"]]
        check("only GROQ_API_KEY shown when DATABASE_URL provided",
              len(missing_vars3) == 1 and missing_vars3[0]["name"] == "GROQ_API_KEY")
        print("test_frontend_render_decision: PASSED")


# ── Test 16: classify never throws on unknown kwargs ───────────────────
def test_classify_no_kwargs():
    """classify() should accept only variables, no extra kwargs."""
    import inspect
    sig = inspect.signature(classify)
    params = list(sig.parameters.keys())
    check("classify accepts only 'variables'", params == ["variables"],
          f"got params={params}")
    print("test_classify_no_kwargs: PASSED")


# ── Test 17: repository_analysis calls classify correctly ──────────────
def test_repository_analysis_classify_call():
    """Verify repository_analysis.py calls classify without removed kwargs."""
    import ast
    ra_path = Path(__file__).resolve().parent.parent / "app" / "repository_analysis.py"
    source = ra_path.read_text(encoding="utf-8")
    # Find all classify_environment calls
    tree = ast.parse(source)
    classify_calls = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if hasattr(node.func, 'id') and node.func.id == 'classify_environment':
                kwargs = [kw.arg for kw in node.keywords]
                classify_calls.append((node.lineno, kwargs))
    check("found classify_environment call", len(classify_calls) > 0)
    for lineno, kwargs in classify_calls:
        check(f"line {lineno} has no removed kwargs",
              "require_medium_confirmation" not in kwargs,
              f"kwargs={kwargs}")
    print("test_repository_analysis_classify_call: PASSED")


# ── Main ───────────────────────────────────────────────────────────────
def main() -> int:
    test_missing_api_key()
    test_all_vars_present()
    test_multiple_missing_keys()
    test_user_provides_value()
    test_pydantic_required_fields()
    test_os_getenv_not_required()
    test_docker_compose_required()
    test_commented_out_optional()
    test_detection_roundtrip()
    test_variable_dict_roundtrip()
    test_readme_mention_review_only()
    test_readme_required_marker()
    test_already_provided_not_missing()
    test_label_formats()
    test_frontend_render_decision()
    test_classify_no_kwargs()
    test_repository_analysis_classify_call()

    print(f"\n{'='*60}")
    print(f"{len(PASSED)} passed, {len(FAILED)} failed")
    if FAILED:
        print("\nFAILURES")
        for f in FAILED:
            print(f"  FAIL: {f}")
        return 1
    print("All E2E tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
