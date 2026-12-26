"""INSTALL_SERVICE_UNIT WorkingDirectory/current-pointer regression tests.

Real failure (user's Linode, 2026-12-26): provision, runtime and
dependencies finished, then "Install service unit failed (exit code 1):
LAUNCHFORGE_WORKDIR_MISSING: WorkingDirectory
'/opt/launchforge/abdul-moiz-608-testing-repo/current' does not exist."

Root cause: the unit referenced the `current` symlink, but ACTIVATE_RELEASE
creates/repoints it only after INSTALL_SERVICE_UNIT, START_SERVICE and
VERIFY_HEALTH. First deployments have no `current` yet; redeploys would run
the previous release. The unit now pins the concrete release directory,
the install step normalizes pre-fix plans and repairs a missing/dangling
pointer, and plan-consistency validation catches this class at plan time.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("VAULT_MASTER_KEY", "test")

from app.deployment_planner import build_deployment_plan
from app.plan_consistency import validate_plan_consistency
from app.step_runner import StepContext, _install_service_unit

DETECTION = {
    "runtime": "python", "framework": "fastapi", "language": "Python",
    "package_manager": "pip", "build_cmd": None,
    "start_cmd": "uvicorn app.main:app --host 0.0.0.0", "port": 8000,
}


def _native_plan():
    plan = build_deployment_plan(
        repository_url="https://github.com/Abdul-Moiz-608/testing-repo",
        detection=dict(DETECTION), commit_sha="b" * 40, inventory=[],
        requested_strategy="native",
    )
    return plan.model_dump(mode="json")


def _local_plan(tmp_path: Path):
    """Plan dict whose resource paths live under tmp_path, old-style unit."""
    deployment = tmp_path / "app"
    release = deployment / "releases" / "r1"
    (release / "deploy").mkdir(parents=True)
    (deployment / "shared").mkdir(parents=True)
    (release / "deploy" / "start.sh").write_text("#!/bin/sh\nexec python3 app.py\n")
    current = deployment / "current"
    # Pre-fix unit: WorkingDirectory/ExecStart under the current pointer.
    (release / "deploy" / "app.service").write_text(
        "[Unit]\nDescription=test\n\n[Service]\nType=simple\n"
        "User=launchforge-app\nGroup=launchforge-app\n"
        f"WorkingDirectory={current}\n"
        f"EnvironmentFile=-{deployment}/shared/.env\n"
        f"ExecStart=/bin/sh {current}/deploy/start.sh\n"
        "Restart=on-failure\n\n[Install]\nWantedBy=multi-user.target\n"
    )
    plan = {
        "strategy": {"strategy": "NATIVE"},
        "detection": dict(DETECTION),
        "resources": {
            "app_slug": "app", "service_name": "launchforge-app",
            "service_user": "launchforge-app",
            "container_name": "launchforge-app-app",
            "image_name": "launchforge-app:r1",
            "app_port": 8000, "host_port": 18080,
            "deployment_path": str(deployment),
            "release_directory": str(release),
            "current_symlink": str(current),
            "env_file_path": str(deployment / "shared" / ".env"),
            "networks": [], "volumes": [],
            "reverse_proxy_host": "app.apps.local", "health_check_path": "/",
        },
        "artifacts": [{"kind": "SYSTEMD_SERVICE", "path": "deploy/app.service"}],
        "steps": [],
    }
    return plan, deployment, release, current


def _run_install(tmp_path: Path, plan) -> subprocess.CompletedProcess:
    """Execute the generated command with systemctl/install stubbed."""
    stub = tmp_path / "stubbin"
    stub.mkdir(exist_ok=True)
    units = tmp_path / "units"
    units.mkdir(exist_ok=True)
    (stub / "systemctl").write_text("#!/bin/sh\nexit 0\n")
    (stub / "systemd-analyze").write_text("#!/bin/sh\nexit 0\n")
    # install stub: honor -d (mkdir) and redirect /etc/systemd/system to tmp.
    (stub / "install").write_text(
        "#!/bin/sh\n"
        "if [ \"$1\" = \"-d\" ]; then shift 2; mkdir -p \"$@\"; exit 0; fi\n"
        "shift 2\n"  # drop -m MODE
        f"src=\"$1\"; dest=\"{units}/$(basename \"$2\")\"\n"
        "cp \"$src\" \"$dest\"\n"
    )
    for name in ("systemctl", "systemd-analyze", "install"):
        (stub / name).chmod(0o755)
    command = _install_service_unit(StepContext(plan, {}))
    env = {**os.environ, "PATH": f"{stub}:{os.environ['PATH']}"}
    return subprocess.run(
        ["bash", "-c", command], capture_output=True, text=True, env=env, timeout=60,
    )


def test_generated_unit_pins_concrete_release_not_current():
    plan = _native_plan()
    unit = next(a for a in plan["artifacts"] if a["kind"] == "SYSTEMD_SERVICE")
    release = plan["resources"]["release_directory"]
    current = plan["resources"]["current_symlink"]
    assert f"WorkingDirectory={release}" in unit["content"]
    assert current not in unit["content"]
    assert validate_plan_consistency(plan) == []
    assert plan["valid"] is True


def test_plan_consistency_rejects_current_pointer_workdir():
    plan = _native_plan()
    release = plan["resources"]["release_directory"]
    current = plan["resources"]["current_symlink"]
    for artifact in plan["artifacts"]:
        if artifact["kind"] == "SYSTEMD_SERVICE":
            artifact["content"] = artifact["content"].replace(release, current)
    errors = validate_plan_consistency(plan)
    assert any("current" in error for error in errors)


def test_plan_order_invariants_native():
    plan = _native_plan()
    ids = [step["id"] for step in plan["steps"]]
    assert ids.index("INSTALL_DEPENDENCIES") < ids.index("INSTALL_SERVICE_UNIT")
    assert ids.index("INSTALL_SERVICE_UNIT") < ids.index("START_SERVICE")
    assert ids.index("GENERATE_RUNTIME_ENV") < ids.index("START_SERVICE")
    assert ids.index("START_SERVICE") < ids.index("VERIFY_HEALTH")
    assert ids.index("VERIFY_HEALTH") < ids.index("ACTIVATE_RELEASE")


def test_missing_current_pointer_repaired_and_unit_normalized(tmp_path):
    plan, deployment, release, current = _local_plan(tmp_path)
    assert not current.exists()
    result = _run_install(tmp_path, plan)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "AI Doctor: current release pointer missing — repaired" in result.stdout
    assert current.resolve() == release.resolve()
    installed = (tmp_path / "units" / "launchforge-app.service").read_text()
    assert f"WorkingDirectory={release}" in installed
    assert f"ExecStart=/bin/sh {release}/deploy/start.sh" in installed
    assert str(current) not in installed


def test_dangling_current_pointer_repaired(tmp_path):
    plan, deployment, release, current = _local_plan(tmp_path)
    current.symlink_to(deployment / "releases" / "deleted")
    result = _run_install(tmp_path, plan)
    assert result.returncode == 0, result.stdout + result.stderr
    assert current.resolve() == release.resolve()


def test_current_pointing_at_old_release_left_until_activation(tmp_path):
    plan, deployment, release, current = _local_plan(tmp_path)
    old = deployment / "releases" / "r0"
    (old / "deploy").mkdir(parents=True)
    (old / "deploy" / "start.sh").write_text("#!/bin/sh\ntrue\n")
    current.symlink_to(old)
    result = _run_install(tmp_path, plan)
    assert result.returncode == 0, result.stdout + result.stderr
    # Promotion semantics preserved: pointer still at old release, but the
    # installed unit runs the NEW concrete release.
    assert current.resolve() == old.resolve()
    installed = (tmp_path / "units" / "launchforge-app.service").read_text()
    assert f"WorkingDirectory={release}" in installed


def test_missing_release_directory_specific_error(tmp_path):
    plan, deployment, release, current = _local_plan(tmp_path)
    subprocess.run(["rm", "-rf", str(release)], check=True)
    result = _run_install(tmp_path, plan)
    assert result.returncode == 1
    assert "LAUNCHFORGE_RELEASE_MISSING" in result.stderr
