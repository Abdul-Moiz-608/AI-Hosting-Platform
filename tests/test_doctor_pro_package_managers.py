"""Doctor pro: package-manager intelligence + escalation discipline."""
from pathlib import Path

from app.capability_scanner import _PACKAGE_MANAGER_PROBE
from app.command_policy import REMEDIATIONS, classify_failure, validate_request
from app.doctor_loop import Evidence, rank_hypotheses
from app.package_managers import (
    detect_package_manager, ensure_manager_command, normalize_manager,
)
from app.repository_analysis import analyze_rules
from app.step_runner import _MAX_DOCTOR_ROUNDS_PER_RUN, _MAX_DOCTOR_ROUNDS_PER_STEP, _node_install


def test_detect_lockfiles_root_and_subdir():
    assert detect_package_manager(["pnpm-lock.yaml", "package.json"])["manager"] == "pnpm"
    assert detect_package_manager(["frontend/yarn.lock", "frontend/package.json"])["manager"] == "yarn"
    assert detect_package_manager(["frontend/bun.lockb"])["manager"] == "bun"
    assert detect_package_manager(["backend/poetry.lock"])["manager"] == "poetry"
    assert detect_package_manager(["backend/uv.lock"])["manager"] == "uv"
    assert detect_package_manager(["backend/Pipfile"])["manager"] == "pipenv"
    assert detect_package_manager(["composer.lock"])["manager"] == "composer"
    assert detect_package_manager(["Gemfile.lock"])["manager"] == "bundler"
    assert detect_package_manager(["Cargo.lock"])["manager"] == "cargo"
    assert detect_package_manager(["go.mod"])["manager"] == "go"
    assert detect_package_manager(["pom.xml"])["manager"] == "maven"
    assert detect_package_manager(["build.gradle.kts"])["manager"] == "gradle"
    d = detect_package_manager(["frontend/pnpm-lock.yaml"])
    assert d["directory"] == "frontend" and d["fallback_chain"] == ["pnpm", "corepack", "npm"]


def test_detect_package_manager_pin_and_pyproject():
    d = detect_package_manager(["package.json"], {"package.json": '{"packageManager":"pnpm@9.1.0"}'})
    assert d["manager"] == "pnpm"
    d = detect_package_manager(["pyproject.toml"], {"pyproject.toml": "[tool.poetry]\nname='x'"})
    assert d["manager"] == "poetry"
    d = detect_package_manager(["pyproject.toml"], {"pyproject.toml": "[project]\nname='x'"})
    assert d["manager"] == "pip"


def test_no_lockfile_defaults_never_unknown_for_known_runtime():
    assert detect_package_manager(["package.json"])["manager"] == "npm"
    assert detect_package_manager([], {}, "Python")["manager"] == "pip"
    assert detect_package_manager([], {}, "Node.js")["manager"] == "npm"
    assert detect_package_manager([], {}, "PHP")["manager"] == "composer"
    assert normalize_manager("unknown", "Python") == "pip"
    assert normalize_manager("", "Node.js") == "npm"


def test_ensure_commands_strategy_chain_and_verify():
    for manager in ("pnpm", "yarn", "bun", "poetry", "pipenv", "uv", "corepack"):
        cmd = ensure_manager_command(manager)
        assert "--version" in cmd and "verified" in cmd
    assert "corepack prepare pnpm" in ensure_manager_command("pnpm")
    assert "npm install -g yarn" in ensure_manager_command("yarn")
    assert "pip install --quiet poetry" in ensure_manager_command("poetry")


def test_classify_missing_manager_uses_plan_and_ensure():
    plan = {"detection": {"runtime": "Node.js", "package_manager": "pnpm"},
            "resources": {"release_directory": "/opt/launchforge/app/releases/abc"}}
    diag = classify_failure("INSTALL_DEPENDENCIES",
                            "MISSING_PACKAGE_MANAGER: package manager not detected", plan)
    assert diag.remediation_id == "ENSURE_PACKAGE_MANAGER"
    assert diag.params == {"manager": "pnpm"}
    spec, params = validate_request(diag.request())
    assert spec.id == "ENSURE_PACKAGE_MANAGER" and params["manager"] == "pnpm"
    diag2 = classify_failure("INSTALL_DEPENDENCIES", "pnpm: command not found", plan)
    assert diag2.params == {"manager": "pnpm"}


def test_fallback_hypotheses_multiple_strategies():
    plan = {"detection": {"runtime": "Node.js", "package_manager": "pnpm"},
            "resources": {"release_directory": "/opt/launchforge/app/releases/abc"}}
    hyps = rank_hypotheses(Evidence("INSTALL_DEPENDENCIES", "pnpm: command not found"), plan)
    ids = [(h.diagnosis.remediation_id, h.diagnosis.params) for h in hyps]
    assert ids[0] == ("ENSURE_PACKAGE_MANAGER", {"manager": "pnpm"})
    assert ("ENSURE_PACKAGE_MANAGER", {"manager": "npm"}) in ids
    assert any(rid == "REPAIR_DEPENDENCY_INSTALL" for rid, _ in ids)
    assert len(hyps) >= 3


def test_node_install_fallback_chain_no_dead_end():
    cmd = _node_install(True)
    assert "corepack prepare pnpm" in cmd and "corepack prepare yarn" in cmd
    assert "bun.lockb" in cmd
    assert "falling back to npm" in cmd and "--package-lock=false" in cmd
    assert "unavailable' >&2; exit 1" not in cmd


def test_capability_probe_covers_managers():
    for manager in ("pnpm", "yarn", "bun", "poetry", "pipenv", "uv", "composer"):
        assert manager in _PACKAGE_MANAGER_PROBE


def test_escalation_budget_expanded():
    assert _MAX_DOCTOR_ROUNDS_PER_STEP >= 5
    assert _MAX_DOCTOR_ROUNDS_PER_RUN >= 12
    assert "ENSURE_PACKAGE_MANAGER" in REMEDIATIONS


def test_analysis_subdir_and_no_lockfile(tmp_path: Path):
    (tmp_path / "frontend").mkdir()
    (tmp_path / "frontend" / "package.json").write_text('{"dependencies":{"react":"1"}}')
    (tmp_path / "frontend" / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\n")
    (tmp_path / "frontend" / "index.html").write_text("<html></html>")
    detection, _ = analyze_rules(tmp_path)
    assert detection.package_manager == "pnpm"

    root2 = tmp_path / "py"
    root2.mkdir()
    (root2 / "pyproject.toml").write_text('[project]\nname="x"\ndependencies=["fastapi"]\n')
    (root2 / "main.py").write_text("from fastapi import FastAPI\napp=FastAPI()\n")
    detection2, _ = analyze_rules(root2)
    assert detection2.package_manager == "pip"
