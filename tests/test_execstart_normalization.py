"""ExecStart normalization regressions found by real local E2E.

1. systemd substitutes $PORT only as a whole word; embedded forms
   (`caddy file-server --listen :$PORT`, `php -S 0.0.0.0:$PORT`) reach
   the app literally and are rejected. Templates and the installed-unit
   normalization must use ${PORT}.
2. `/usr/bin/env uvicorn` cannot find the release venv under systemd's
   PATH; the installed unit must pin the resolved absolute executable.
3. A detected uvicorn/flask/gunicorn command without a port binds the
   framework default while health checks probe the assigned host port;
   normalization appends the assigned port.
"""
from app.deployment_artifacts import TemplateContext
from app.deployment_models import DeploymentStrategy, ResourceAssignment
from app.repository_analysis import analyze_rules
from app.step_runner import StepContext, _install_service_unit

PLAN = {
    "strategy": {"strategy": "NATIVE"},
    "detection": {"runtime": "python", "framework": "FastAPI",
                  "start_cmd": "uvicorn app.main:app --host 0.0.0.0"},
    "resources": {
        "host_port": 30500, "app_port": 8000,
        "deployment_path": "/opt/launchforge/site",
        "release_directory": "/opt/launchforge/site/releases/abc123",
        "current_symlink": "/opt/launchforge/site/current",
        "env_file_path": "/opt/launchforge/site/shared/.env",
        "service_name": "launchforge-site", "app_slug": "site",
        "service_user": "launchforge-site", "health_check_path": "/",
    },
    "steps": [], "artifacts": [],
}


def test_install_unit_normalizes_execstart():
    command = _install_service_unit(StepContext(PLAN))
    # $PORT -> ${PORT} rewrite on the installed copy
    assert "${PORT}" in command
    # resolved executable pinned over /usr/bin/env <bin>
    assert "ExecStart=$exec_resolved" in command
    # port injection for uvicorn/flask and gunicorn
    assert "--host 0.0.0.0 --port 30500" in command
    assert "--bind 0.0.0.0:30500" in command
    # python -> python3 fallback resolution
    assert '"$exec_bin" = python' in command


def _resources():
    return ResourceAssignment(
        app_slug="site", service_name="launchforge-site",
        service_user="launchforge-site", container_name="launchforge-site-app",
        image_name="launchforge-site:abc", app_port=8080, host_port=30500,
        deployment_path="/opt/launchforge/site",
        release_directory="/opt/launchforge/site/releases/abc123",
        current_symlink="/opt/launchforge/site/current",
        env_file_path="/opt/launchforge/site/shared/.env",
        reverse_proxy_host="site.apps.local", health_check_path="/",
    )


def test_static_and_php_templates_use_braced_port():
    for runtime in ("static", "php", "python"):
        ctx = TemplateContext({"runtime": runtime, "framework": "x"},
                              _resources(), DeploymentStrategy.NATIVE)
        assert "${PORT}" in ctx.start_cmd, (runtime, ctx.start_cmd)
        assert ":$PORT" not in ctx.start_cmd


def test_fastapi_detection_start_command_includes_port(tmp_path):
    (tmp_path / "requirements.txt").write_text("fastapi\nuvicorn\n")
    (tmp_path / "main.py").write_text("from fastapi import FastAPI\napp = FastAPI()\n")
    detection, _ = analyze_rules(tmp_path)
    assert detection.framework == "FastAPI"
    assert "--port ${PORT}" in (detection.start_cmd or "")
