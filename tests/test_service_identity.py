"""Regression coverage for native systemd service identity provisioning."""

from app.step_runner import StepContext, _builder_for


def test_native_provision_creates_unit_user_before_install() -> None:
    plan = {
        "strategy": {"strategy": "NATIVE"},
        "resources": {
            "service_name": "sevus-demo",
            "deployment_path": "/opt/sevus/demo",
            "release_directory": "/opt/sevus/demo/releases/abc123",
            "env_file_path": "/opt/sevus/demo/shared/.env",
            "host_port": 30001,
        },
    }

    command = _builder_for("PROVISION_RESOURCES", "NATIVE")(StepContext(plan))

    assert "getent group sevus-demo" in command
    assert "useradd --system" in command
    assert "--gid sevus-demo" in command
    assert "chown -R sevus-demo:sevus-demo" in command
    assert "chown sevus-demo:sevus-demo /opt/sevus/demo/shared/.env" in command
