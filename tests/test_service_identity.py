"""Regression coverage for native systemd service identity provisioning."""

from app.step_runner import StepContext, _builder_for


def test_native_provision_creates_unit_user_before_install() -> None:
    plan = {
        "strategy": {"strategy": "NATIVE"},
        "resources": {
            "service_name": "launchforge-demo",
            "deployment_path": "/opt/launchforge/demo",
            "release_directory": "/opt/launchforge/demo/releases/abc123",
            "env_file_path": "/opt/launchforge/demo/shared/.env",
            "host_port": 30001,
        },
    }

    command = _builder_for("PROVISION_RESOURCES", "NATIVE")(StepContext(plan))

    assert "getent group launchforge-demo" in command
    assert "useradd --system" in command
    assert "--gid launchforge-demo" in command
    assert "chown -R launchforge-demo:launchforge-demo" in command
    assert "chown launchforge-demo:launchforge-demo /opt/launchforge/demo/shared/.env" in command
