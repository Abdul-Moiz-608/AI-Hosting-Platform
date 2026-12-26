"""Deployment-tree traversal permissions (systemd 200/CHDIR regression).

Root-created directories under a restrictive umask (027) land as
750 root:root; the per-app service user cannot chdir into its release.
Provisioning and the Doctor's working-directory repair must chmod 755
every deployment-tree ancestor, not just the deployment path/release.
Found by real local E2E deployment of a static site.
"""
from app.command_policy import render_command, validate_request
from app.step_runner import StepContext, _provision_resources

PLAN = {
    "strategy": {"strategy": "NATIVE"},
    "detection": {"runtime": "static", "framework": "Static HTML"},
    "resources": {
        "host_port": 30173, "app_port": 8080,
        "deployment_path": "/opt/launchforge/site",
        "release_directory": "/opt/launchforge/site/releases/abc123",
        "current_symlink": "/opt/launchforge/site/current",
        "env_file_path": "/opt/launchforge/site/shared/.env",
        "service_name": "launchforge-site", "app_slug": "site",
        "service_user": "launchforge-site",
        "health_check_path": "/",
    },
    "steps": [], "artifacts": [],
}

ANCESTORS = ("/opt/launchforge", "/opt/launchforge/site",
             "/opt/launchforge/site/releases",
             "/opt/launchforge/site/releases/abc123")


def test_provision_makes_deployment_tree_traversable():
    command = _provision_resources(StepContext(PLAN))
    assert "chmod 755" in command
    for ancestor in ANCESTORS:
        assert ancestor in command, ancestor


def test_working_directory_repair_makes_ancestors_traversable():
    spec, params = validate_request({
        "remediationId": "REPAIR_WORKING_DIRECTORY",
        "params": {"release": "/opt/launchforge/site/releases/abc123",
                   "current": "/opt/launchforge/site/current",
                   "path": "/opt/launchforge/site",
                   "user": "launchforge-site"},
        "confidence": 0.95,
    })
    command = render_command(spec, params, PLAN)
    assert "chmod 755" in command
    for ancestor in ANCESTORS:
        assert ancestor in command, ancestor


def test_dependency_install_normalizes_venv_ownership():
    """Deps install as root after provisioning; umask 027 would leave
    .venv 750 root:root and the service user gets 203/EXEC."""
    from app.step_runner import _install_dependencies
    plan = {**PLAN, "detection": {"runtime": "python", "framework": "FastAPI",
                                  "package_manager": "pip"}}
    command = _install_dependencies(StepContext(plan))
    assert "chown -R" in command and ".venv" in command
    assert "dependency tree ownership normalized" in command


def test_repair_launcher_fixes_venv_traversal():
    from app.command_policy import render_command, validate_request
    spec, params = validate_request({
        "remediationId": "REPAIR_LAUNCHER", "confidence": 1.0,
        "params": {"release": "/opt/launchforge/site/releases/v1"}})
    command = render_command(spec, params, PLAN)
    assert "chmod a+rx" in command and ".venv/bin" in command
