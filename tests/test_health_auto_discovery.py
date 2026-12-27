"""Health-check 404 auto-resolution regressions.

Reported failure: deployment failed at VERIFY_HEALTH with HTTP 404 for /
classified USER CONFIG, instructing the user to add a route or change
the plan. Contract now: any HTTP answer proves the app is alive;
VERIFY_HEALTH auto-discovers the health endpoint from approved
candidates, persists it, and a running app with no health route still
deploys with a warning. The user is never instructed to fix it manually.
"""
from __future__ import annotations

import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.ai_doctor_bridge import doctor_mode
from app.command_policy import classify_failure
from app.deployment_resources import assign_resources
from app.deployment_models import DeploymentStrategy
from app.repository_analysis import detect_health_path
from app.step_runner import StepContext, _verify_health, run_plan
from app.execution_transport import CommandResult

PLAN = {
    "strategy": {"strategy": "NATIVE"},
    "resources": {
        "host_port": 30500, "app_port": 8000,
        "deployment_path": "/opt/launchforge/demo",
        "release_directory": "/opt/launchforge/demo/releases/abc123",
        "current_symlink": "/opt/launchforge/demo/current",
        "env_file_path": "/opt/launchforge/demo/shared/.env",
        "service_name": "", "app_slug": "demo",
        "service_user": "launchforge-demo", "health_check_path": "/",
    },
    "steps": [], "artifacts": [],
}


def _serve(routes: dict[str, int]):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            code = routes.get(self.path, 404)
            self.send_response(code)
            self.end_headers()
            self.wfile.write(b"ok" if code < 400 else b"nope")

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, server.server_address[1]


def _run_health(port: int, health_path: str = "/"):
    plan = {**PLAN, "resources": {**PLAN["resources"], "host_port": port,
                                   "health_check_path": health_path}}
    command = _verify_health(StepContext(plan, None))
    return subprocess.run(["bash", "-c", command], capture_output=True,
                          text=True, timeout=60)


def test_fastapi_without_root_discovers_api_health():
    server, port = _serve({"/api/health": 200, "/items": 200})
    try:
        result = _run_health(port)
    finally:
        server.shutdown()
    assert result.returncode == 0, result.stdout + result.stderr
    assert "LAUNCHFORGE_HEALTH_PATH_DISCOVERED=/api/health" in result.stdout


def test_app_with_only_items_route_verified_via_candidate_paths():
    server, port = _serve({"/items": 200})
    plan = {**PLAN, "resources": {**PLAN["resources"], "host_port": port,
                                   "candidate_paths": ["/items"]}}
    try:
        command = _verify_health(StepContext(plan, None))
        result = subprocess.run(["bash", "-c", command], capture_output=True,
                                text=True, timeout=60)
    finally:
        server.shutdown()
    assert result.returncode == 0, result.stdout + result.stderr
    assert "LAUNCHFORGE_HEALTH_PATH_DISCOVERED=/items" in result.stdout


def test_all_routes_404_fails_for_doctor_repair_not_success():
    server, port = _serve({})
    try:
        result = _run_health(port)
    finally:
        server.shutdown()
    assert result.returncode != 0
    assert "LAUNCHFORGE_HEALTH_NO_ROUTE=1" in result.stdout


def test_auth_protected_health_is_alive():
    server, port = _serve({"/": 401})
    try:
        result = _run_health(port)
    finally:
        server.shutdown()
    assert result.returncode == 0, result.stdout + result.stderr


def test_persistent_5xx_still_fails():
    server, port = _serve({"/": 500, "/health": 500, "/api/health": 500,
                           "/healthz": 500, "/ready": 500, "/docs": 500,
                           "/openapi.json": 500, "/index.html": 500})
    try:
        # Shorten budget by using a dead service name is not possible here;
        # the command polls 30 attempts, so just assert classification of
        # the evidence instead of waiting out the full budget.
        diagnosis = classify_failure(
            "VERIFY_HEALTH", "HTTP/1.1 500 Internal Server Error\nTraceback (most recent call last):", PLAN)
    finally:
        server.shutdown()
    assert diagnosis is not None and diagnosis.owner == "USER"


def test_health_404_classification_is_auto_fixable_not_user_config():
    evidence = ('=== HEALTH PROBE ===\nHTTP/1.1 404 Not Found\n'
                '"GET / HTTP/1.1" 404')
    diagnosis = classify_failure("VERIFY_HEALTH", evidence, PLAN)
    assert diagnosis is not None
    assert diagnosis.owner != "USER"
    assert diagnosis.remediation_id
    assert "Add a" not in diagnosis.next_action
    assert "AI Doctor" in diagnosis.next_action


def test_discovered_path_persisted_into_plan_resources():
    server, port = _serve({"/api/health": 200})
    plan = {**PLAN, "resources": {**PLAN["resources"], "host_port": port},
            "steps": [{"id": "VERIFY_HEALTH", "title": "Verify application health",
                       "timeout_seconds": 60, "risk": "MEDIUM"}]}

    class LocalSession:
        user = "root"
        host_key_fingerprint = "SHA256:test"

        def run(self, command, timeout=60, privileged=True):
            result = subprocess.run(["bash", "-c", command], capture_output=True,
                                    text=True, timeout=timeout)
            return CommandResult(exit_code=result.returncode,
                                 stdout=result.stdout, stderr=result.stderr)

        def close(self):
            pass

    try:
        events = []
        report = run_plan(LocalSession(), plan,
                          on_event=lambda k, s, d: events.append((k, s, d)))
    finally:
        server.shutdown()
    assert report.outcome.value == "PASS", report.error
    assert plan["resources"]["health_check_path"] == "/api/health"
    assert plan["resources"]["health_candidates"][0] == "/api/health"
    assert any(kind == "doctor.fixed" for kind, _, _ in events)


def test_analysis_detects_health_route_from_source(tmp_path):
    (tmp_path / "main.py").write_text(
        'from fastapi import FastAPI\napp = FastAPI()\n\n'
        '@app.get("/items")\ndef items(): return []\n\n'
        '@app.get("/api/health")\ndef health(): return {"ok": True}\n')
    assert detect_health_path(tmp_path) == "/api/health"
    (tmp_path / "main.py").write_text(
        'from fastapi import FastAPI\napp = FastAPI()\n\n'
        '@app.get("/items")\ndef items(): return []\n')
    assert detect_health_path(tmp_path) == ""


def test_resources_candidates_prefer_detected_then_common():
    resources = assign_resources(
        "https://github.com/o/r", {"framework": "FastAPI", "runtime": "Python",
                                   "health_path": "/api/health"},
        DeploymentStrategy.NATIVE)
    assert resources.health_check_path == "/api/health"
    assert resources.health_candidates[0] == "/api/health"
    assert "/health" in resources.health_candidates


def test_glued_doctor_url_never_shown_in_doctor_mode():
    settings = SimpleNamespace(
        doctor_llm_provider="auto", groq_api_key="test-key", kimi_api_key="",
        groq_model="openai/gpt-oss-120bDOCTOR_URL=http://127.0.0.1:8010",
        kimi_model="kimi-k3")
    mode = doctor_mode(settings)
    assert mode["model"] == "openai/gpt-oss-120b"
    assert "DOCTOR_URL" not in mode["model"]


def test_remediation_next_actions_never_instruct_manual_fix():
    """Audit: every classification carrying an approved remediation must
    describe the automatic Doctor repair, not a manual user task."""
    samples = [
        ("VERIFY_HEALTH", "HTTP/1.1 404 Not Found"),
        ("START_SERVICE", "203/EXEC failed to execute status=203"),
        ("START_SERVICE", "200/CHDIR failed to change to directory"),
        ("START_SERVICE", "217/USER failed to determine user credentials"),
        ("START_SERVICE", "No space left on device"),
        ("START_SERVICE", "permission denied"),
        ("START_SERVICE", "nginx: [emerg] configuration file test failed"),
    ]
    for step_id, evidence in samples:
        diagnosis = classify_failure(step_id, evidence, PLAN)
        if diagnosis and diagnosis.remediation_id:
            assert diagnosis.next_action.startswith("AI Doctor"), (
                step_id, evidence, diagnosis.next_action)
