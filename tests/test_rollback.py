"""Rollback to previous known-good release (marker recorded at activation)."""
import os
import stat
import subprocess

import pytest

from app.command_policy import render_command, validate_request
from app.step_runner import StepContext, _activate_release

PLAN = {
    "strategy": {"strategy": "NATIVE"},
    "detection": {"runtime": "python", "framework": "FastAPI"},
    "resources": {
        "host_port": 30500, "app_port": 8000,
        "deployment_path": "/opt/launchforge/site",
        "release_directory": "/opt/launchforge/site/releases/v2",
        "current_symlink": "/opt/launchforge/site/current",
        "env_file_path": "/opt/launchforge/site/shared/.env",
        "service_name": "launchforge-site", "app_slug": "site",
        "service_user": "launchforge-site", "health_check_path": "/",
    },
    "steps": [], "artifacts": [],
}


def test_activate_records_previous_release():
    command = _activate_release(StepContext(PLAN))
    assert "shared/previous-release" in command
    assert "previous known-good release recorded for rollback" in command


def _rollback_command(deployment_path, release, port=30500):
    spec, params = validate_request({
        "remediationId": "ROLLBACK_TO_PREVIOUS_RELEASE", "confidence": 1.0,
        "params": {"path": deployment_path, "release": release,
                   "current": f"{deployment_path}/current",
                   "service": "launchforge-site", "slug": "site",
                   "user": "launchforge-site", "port": port}})
    return render_command(spec, params, PLAN)


@pytest.mark.skipif(os.name != "posix", reason="rollback command is bash")
def test_rollback_refuses_without_marker(tmp_path):
    deployment = tmp_path / "site"
    (deployment / "releases" / "v2").mkdir(parents=True)
    (deployment / "shared").mkdir()
    command = _rollback_command(str(deployment),
                                str(deployment / "releases" / "v2"))
    result = subprocess.run(["bash", "-c", command], capture_output=True,
                            text=True, timeout=30)
    assert result.returncode == 1
    assert "no previous known-good release" in result.stderr


@pytest.mark.skipif(os.name != "posix", reason="rollback command is bash")
def test_rollback_restores_previous_release_and_swaps_markers(tmp_path):
    deployment = tmp_path / "site"
    v1 = deployment / "releases" / "v1"
    v2 = deployment / "releases" / "v2"
    (v1 / "deploy").mkdir(parents=True)
    v2.mkdir(parents=True)
    (deployment / "shared").mkdir()
    (deployment / "shared" / "previous-release").write_text(f"{v1}\n")
    (v1 / "deploy" / "site.service").write_text(
        "[Service]\nUser=old\nWorkingDirectory=/old\n"
        "ExecStart=/usr/bin/env uvicorn app.main:app --port $PORT\n")
    (deployment / "current").symlink_to(v2)

    # Fake systemctl/curl/install targets: install writes to
    # /etc/systemd/system in the real command, so stub `install` too and
    # record what it was asked to install.
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for name, body in {
        "systemctl": "#!/bin/sh\nexit 0\n",
        "curl": "#!/bin/sh\nexit 0\n",
        "journalctl": "#!/bin/sh\nexit 0\n",
        "install": "#!/bin/sh\ncp \"$3\" \"$INSTALL_CAPTURE\"\n",
    }.items():
        script = bindir / name
        script.write_text(body)
        script.chmod(script.stat().st_mode | stat.S_IEXEC)
    capture = tmp_path / "installed.service"
    env = {**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}",
           "INSTALL_CAPTURE": str(capture)}

    command = _rollback_command(str(deployment), str(v2))
    result = subprocess.run(["bash", "-c", command], capture_output=True,
                            text=True, timeout=60, env=env)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "rolled back to previous known-good release" in result.stdout
    assert os.readlink(deployment / "current") == str(v1)
    assert (deployment / "shared" / "previous-release").read_text().strip() == str(v2)
    assert (deployment / "shared" / "last-release").read_text().strip() == str(v1)
    unit = capture.read_text()
    assert f"WorkingDirectory={v1}" in unit
    assert "${PORT}" in unit and ":$PORT" not in unit
