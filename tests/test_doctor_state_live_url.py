"""Doctor escalation/state/live-URL correctness regressions (2026-12-27)."""
from __future__ import annotations
import subprocess, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app.command_policy import classify_failure, validate_request, render_command, REMEDIATIONS
from app.deployment_resources import build_live_urls
from app.repository_analysis import detect_routes, detect_static_output_dir
from app.deployment_artifacts import TemplateContext
from app.deployment_models import DeploymentStrategy, ResourceAssignment

PLAN = {"strategy": {"strategy": "NATIVE"}, "detection": {"runtime": "Node.js"},
        "resources": {"host_port": 30908, "app_port": 3000,
        "deployment_path": "/opt/launchforge/demo",
        "release_directory": "/opt/launchforge/demo/releases/abc",
        "current_symlink": "/opt/launchforge/demo/current",
        "env_file_path": "/opt/launchforge/demo/shared/.env",
        "service_name": "launchforge-demo", "app_slug": "demo",
        "service_user": "launchforge-demo", "health_check_path": "/"}}

def test_missing_package_manager_auto_fix_human():
    d = classify_failure("BUILD_APPLICATION",
        '[{"type":"MISSING_PACKAGE_MANAGER","severity":"MEDIUM","component":"package-manager","evidence":["unknown"],"ownerHint":"INFRA"}]', PLAN)
    assert d and d.remediation_id == "ENSURE_PACKAGE_MANAGER" and d.owner != "USER"
    assert "AI Doctor" in d.next_action and "{" not in d.root_cause

def test_no_route_classifies_static_root_repair():
    d = classify_failure("VERIFY_HEALTH", "LAUNCHFORGE_HEALTH_NO_ROUTE=1 every probed route returned 404", PLAN)
    assert d and d.remediation_id == "REPAIR_STATIC_ROOT"
    spec, params = validate_request(d.request())
    cmd = render_command(spec, params, PLAN)
    assert "launchforge-static.Caddyfile" in cmd and "rewrite @spa" in cmd
    assert subprocess.run(["bash","-n"], input=cmd, text=True).returncode == 0

def test_live_url_uses_verified_path():
    live = build_live_urls("139.162.156.106", {"host_port": 30908, "verified_path": "/items", "health_check_path": "/api/health"})
    assert live["live_url"] == "http://139.162.156.106:30908/items"
    assert live["verified"] is True

def test_detect_routes_and_static_output(tmp_path):
    (tmp_path/"package.json").write_text('{"dependencies":{"react":"1","vite":"1"}}')
    (tmp_path/"src").mkdir(); (tmp_path/"src"/"App.jsx").write_text('<Route path="/dashboard" />')
    (tmp_path/"main.py").write_text('@app.get("/items")\ndef x(): pass')
    routes = detect_routes(tmp_path)
    assert "/items" in routes and "/dashboard" in routes
    assert detect_static_output_dir(tmp_path, "React") == "dist"

def test_spa_start_serves_build_output():
    resources = ResourceAssignment(app_slug="demo", service_name="launchforge-demo",
        container_name="demo-app", image_name="demo:1", app_port=3000, host_port=30908,
        deployment_path="/opt/launchforge/demo", release_directory="/opt/launchforge/demo/releases/abc",
        current_symlink="/opt/launchforge/demo/current", env_file_path="/opt/launchforge/demo/shared/.env",
        reverse_proxy_host="demo.apps.local", static_output_dir="dist")
    ctx = TemplateContext({"runtime":"Node.js","framework":"React","package_manager":"npm","static_output_dir":"dist"},
                          resources, DeploymentStrategy.NATIVE)
    assert ctx.start_cmd == "caddy file-server --listen :${PORT} --root dist"
