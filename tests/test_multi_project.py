"""Multiple isolated projects on one server/IP."""
import subprocess

import pytest

from app.deployment_models import DeploymentStrategy
from app.deployment_resources import assign_resources
from app.projects import project_command


def test_two_projects_unique_port_dir_service():
    a = assign_resources("https://github.com/x/alpha", {"runtime": "static"},
                         DeploymentStrategy.NATIVE)
    b = assign_resources("https://github.com/x/beta", {"runtime": "static"},
                         DeploymentStrategy.NATIVE, taken_ports=[a.host_port])
    assert a.host_port != b.host_port
    assert a.deployment_path != b.deployment_path
    assert a.service_name != b.service_name
    assert a.env_file_path != b.env_file_path
    assert a.reverse_proxy_host != b.reverse_proxy_host


def test_project_commands_scoped_to_one_project():
    res = {"service_name": "launchforge-beta", "app_slug": "beta",
           "deployment_path": "/opt/launchforge/beta"}
    for action in ("start", "stop", "restart", "logs", "delete"):
        cmd = project_command(action, res)
        assert subprocess.run(["bash", "-n"], input=cmd, text=True).returncode == 0
        assert "alpha" not in cmd
    delete = project_command("delete", res)
    assert "rm -rf /opt/launchforge/beta" in delete
    assert "caddy validate" in delete  # validate before reload


def test_project_command_rejects_injection():
    with pytest.raises(ValueError):
        project_command("restart", {"service_name": "x; rm -rf /", "app_slug": "b",
                                    "deployment_path": "/opt/launchforge/b"})
    with pytest.raises(ValueError):
        project_command("delete", {"service_name": "launchforge-b", "app_slug": "b",
                                   "deployment_path": "/etc"})
