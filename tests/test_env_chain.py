"""Verify the full env detection chain works after the classify() fix."""
import sys
from pathlib import Path
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.env_schema import discover_environment_schema, classify, schema_from_detection, env_name_to_label


def test_full_chain():
    """Trace the complete chain: discover -> classify -> store payload -> rehydrate -> validate."""
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        # Simulate a repo with .env.example
        (root / '.env.example').write_text(
            'DATABASE_URL=\nGROQ_API_KEY=\nPORT=3000\nAPP_NAME=MyApp\n',
            encoding='utf-8',
        )
        # Simulate config with default
        (root / 'config.py').write_text(
            'import os\nDB = os.getenv("DATABASE_URL", "sqlite:///default.db")\n',
            encoding='utf-8',
        )

        # Step 1: Discovery (happens at analysis time in repository_analysis.py)
        schema = discover_environment_schema(root)
        assert len(schema.variables) >= 2, f"Expected >=2 vars, got {len(schema.variables)}: {[v.name for v in schema.variables]}"
        print(f"[1] Discovered: {[v.name for v in schema.variables]}")

        # Step 2: Classification (now called without kwargs)
        classified = classify(schema.variables)
        required = [item.name for item in classified if item.required]
        print(f"[2] Classified required: {required}")

        # Step 3: Store payload in detection block
        payload = schema.to_payload()
        assert payload, "Payload should not be empty"
        print(f"[3] Payload: {[p['name'] for p in payload]}")

        # Step 4: Schema to dict (for env_discovery in detection)
        discovery_dict = schema.to_dict()
        assert discovery_dict.get("reliable"), "Should be reliable (has .env.example)"
        print(f"[4] Discovery reliable: {discovery_dict['reliable']}")

        # Step 5: Rehydrate from detection block (happens at validate_environment time)
        detection = {"env_schema": payload, "env_discovery": discovery_dict}
        rehydrated = schema_from_detection(detection)
        assert len(rehydrated) == len(schema.variables), f"Rehydrated {len(rehydrated)} != original {len(schema.variables)}"
        print(f"[5] Rehydrated: {[v.name for v in rehydrated]}")

        # Step 6: Classify rehydrated (same result)
        reclassified = classify(rehydrated)
        re_required = [item.name for item in reclassified if item.required]
        assert re_required == required, f"Reclassified {re_required} != original {required}"
        print(f"[6] Reclassified required: {re_required}")

        # Step 7: Validate environment (simulates environment_stage.py)
        provided = set()  # No values provided yet
        variables = []
        for item in reclassified:
            if item.review_only:
                continue
            if item.has_default:
                continue
            if item.name in provided:
                continue
            variables.append(item)
        missing = [item.name for item in variables if item.required and item.name not in provided]
        print(f"[7] Variables in report: {[v.name for v in variables]}")
        print(f"[7] Missing: {missing}")

        # Verify key assertions
        assert "GROQ_API_KEY" in missing, f"GROQ_API_KEY should be missing (required, no default): {missing}"
        assert "DATABASE_URL" not in [v.name for v in variables] or not any(
            v.name == "DATABASE_URL" and v.has_default for v in reclassified
        ), "DATABASE_URL has a default, should be filtered"
        assert "PORT" not in missing, "PORT has default, should not be required"
        assert "APP_NAME" not in missing, "APP_NAME has default, should not be required"
        print("\n=== ALL CHAIN TESTS PASSED ===")


def test_api_key_only_missing():
    """Only the truly required API key should show up."""
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / '.env.example').write_text(
            'GROQ_API_KEY=\nDATABASE_URL=postgres://localhost/db\nPORT=3000\n',
            encoding='utf-8',
        )
        schema = discover_environment_schema(root)
        classified = classify(schema.variables)
        required = [item.name for item in classified if item.required]
        print(f"\n[API key only] Required: {required}")
        assert required == ["GROQ_API_KEY"], f"Expected only GROQ_API_KEY required, got {required}"

        # Simulate full pipeline
        payload = schema.to_payload()
        detection = {"env_schema": payload, "env_discovery": schema.to_dict()}
        rehydrated = schema_from_detection(detection)
        reclassified = classify(rehydrated)
        missing = [item.name for item in reclassified if item.required]
        assert missing == ["GROQ_API_KEY"], f"Missing should be GROQ_API_KEY, got {missing}"
        print(f"[API key only] Missing: {missing}")
        print("=== API KEY ONLY TEST PASSED ===")


def test_all_provided_no_missing():
    """When all variables have values, nothing should be missing."""
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / '.env.example').write_text(
            'DATABASE_URL=postgres://localhost/db\nPORT=3000\nAPP_NAME=MyApp\n',
            encoding='utf-8',
        )
        schema = discover_environment_schema(root)
        classified = classify(schema.variables)
        required = [item.name for item in classified if item.required]
        print(f"\n[All provided] Required: {required}")
        assert len(required) == 0, f"Expected no required vars, got {required}"
        print("=== ALL PROVIDED TEST PASSED ===")


def test_multiple_api_keys():
    """Multiple genuinely required keys should all be required."""
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / '.env.example').write_text(
            'GROQ_API_KEY=\nOPENAI_API_KEY=\nDATABASE_URL=\nREDIS_URL=redis://localhost\n',
            encoding='utf-8',
        )
        schema = discover_environment_schema(root)
        classified = classify(schema.variables)
        required = sorted(item.name for item in classified if item.required)
        print(f"\n[Multiple keys] Required: {required}")
        assert "GROQ_API_KEY" in required
        assert "OPENAI_API_KEY" in required
        assert "DATABASE_URL" in required
        assert "REDIS_URL" not in required  # has default
        print("=== MULTIPLE KEYS TEST PASSED ===")


if __name__ == "__main__":
    test_full_chain()
    test_api_key_only_missing()
    test_all_provided_no_missing()
    test_multiple_api_keys()
    print("\n=== ALL TESTS PASSED ===")
