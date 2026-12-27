"""Install-dependencies evidence + Doctor provider pool regressions.

Reported: INSTALL_DEPENDENCIES "stopped without recording an exit code,
resume budget exhausted", classification UNKNOWN, manual retry instruction,
step log named but never read; glued DOCTOR_URL in doctor status; user
wants both APIs used with load distributed.
"""
from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.ai_doctor_bridge import doctor_mode, doctor_mode_detail
from app.command_policy import classify_failure, render_command, validate_request
from app.doctor_tools import build_step_diagnostics, collect_step_diagnostics
from app.execution_models import CheckOutcome
from app.execution_transport import CommandResult
from app.step_runner import run_plan

PLAN = {
    "strategy": {"strategy": "NATIVE"},
    "detection": {"runtime": "node.js", "framework": "react"},
    "resources": {
        "host_port": 30908, "app_port": 3000,
        "deployment_path": "/opt/launchforge/test-react",
        "release_directory": "/opt/launchforge/test-react/releases/abc123",
        "current_symlink": "/opt/launchforge/test-react/current",
        "env_file_path": "/opt/launchforge/test-react/shared/.env",
        "service_name": "launchforge-test-react", "app_slug": "test-react",
        "service_user": "launchforge-test-react", "health_check_path": "/",
    },
    "steps": [{"id": "INSTALL_DEPENDENCIES", "title": "Install dependencies",
               "timeout_seconds": 900, "risk": "LOW", "rollback": "discard"}],
    "artifacts": [],
}
LOG = "/opt/launchforge/test-react/releases/abc123/.launchforge-install_dependencies.log"
VANISHED = ("The step stopped on the host without recording an exit code, "
            f"and the resume budget is exhausted. Its log is at {LOG}.")


@pytest.mark.parametrize("log,mode", [
    ("npm ERR! code ERESOLVE\nnpm ERR! ERESOLVE unable to resolve dependency tree", "legacy-peer-deps"),
    ("npm ERR! code EINTEGRITY\nnpm ERR! integrity checksum failed", "clean-cache"),
    ("npm ERR! network ETIMEDOUT registry.npmjs.org", "registry-retry"),
    ("npm ci can only install packages when package.json and package-lock.json are in sync", "lockfile-fallback"),
    ("", "low-memory"),  # vanished with no other signature
])
def test_install_log_classifies_to_approved_repair(log, mode):
    diag = classify_failure("INSTALL_DEPENDENCIES", f"{VANISHED}\n{log}", PLAN)
    assert diag is not None and diag.remediation_id == "REPAIR_DEPENDENCY_INSTALL"
    assert diag.params["mode"] == mode and diag.owner != "USER"
    spec, params = validate_request(diag.request())
    cmd = render_command(spec, params, PLAN)
    assert ".launchforge-install-mode" in cmd and mode in cmd


def test_native_build_and_oom_and_disk():
    d = classify_failure("INSTALL_DEPENDENCIES", "gyp ERR! stack Error: `make` failed\nmake: command not found", PLAN)
    assert d.remediation_id == "INSTALL_SYSTEM_TOOL" and d.params["tool"] == "make"
    d = classify_failure("INSTALL_DEPENDENCIES", f"{VANISHED}\nOut of memory: Killed process 42 (node)", PLAN)
    assert d.remediation_id == "ADD_SWAP"
    d = classify_failure("INSTALL_DEPENDENCIES", "npm ERR! ENOSPC no space left on device", PLAN)
    assert d.remediation_id == "CLEAN_DISK"


class FakeSession:
    user = "root"
    host_key_fingerprint = "SHA256:test"

    def __init__(self, log_text):
        self.log_text = log_text
        self.install_attempts = 0
        self.fixes = []
        self.log_reads = 0

    def run_detached(self, command, **kwargs):
        self.install_attempts += 1
        if self.fixes:
            return CommandResult(exit_code=0, stdout="added 100 packages", detached=True)
        return CommandResult(exit_code=1, stdout="", stderr=VANISHED,
                             detached=True, log_path=LOG, resumed=3)

    def run(self, command, timeout=60, privileged=True):
        if "tail -n 200" in command and "launchforge-install" in command:
            self.log_reads += 1
            return CommandResult(exit_code=0, stdout=self.log_text)
        if ".launchforge-install-mode" in command or "swapon" in command:
            self.fixes.append(command)
            return CommandResult(exit_code=0, stdout="repair armed")
        return CommandResult(exit_code=0, stdout="")


@pytest.mark.parametrize("log_text", [
    "npm ERR! code ERESOLVE unable to resolve dependency tree",
    "npm ERR! code EINTEGRITY integrity checksum failed",
    "npm ERR! network ETIMEDOUT registry.npmjs.org fetch failed",
    "Out of memory: Killed process 42 (node)",
])
def test_vanished_install_reads_log_fixes_and_continues(log_text):
    session = FakeSession(log_text)
    events = []
    report = run_plan(session, PLAN, on_event=lambda k, s, d: events.append(k))
    assert report.outcome is CheckOutcome.PASS, report.error
    assert session.log_reads >= 1, "Doctor must read the step log before classifying"
    assert session.fixes, "approved fix must run in-run"
    assert session.install_attempts == 2
    assert "doctor.fixing" in events and "doctor.fixed" in events


def test_unknown_never_instructs_manual_retry():
    diag = build_step_diagnostics(PLAN, "INSTALL_DEPENDENCIES", "opaque failure", {})
    assert "Retry deployment" not in diag["next_action"]
    assert "share this report" not in diag["next_action"]


def test_collect_step_diagnostics_reads_log_and_kernel():
    session = FakeSession("npm ERR! ERESOLVE")
    sections = collect_step_diagnostics(session, PLAN, "INSTALL_DEPENDENCIES", log_path=LOG)
    assert "ERESOLVE" in sections["step_log"]
    assert "kernel_oom" in sections and "resources" in sections


def test_provider_pool_status_and_glued_model():
    settings = SimpleNamespace(
        doctor_llm_provider="auto", groq_api_key="k1", groq_api_key_fallback="k2",
        groq_model="openai/gpt-oss-120bDOCTOR_URL=http://127.0.0.1:8010",
        llm_base_url_2="https://api.example.com/v1", llm_api_key_2="k3",
        llm_model_2="strong-model", llm_provider_name_2="provider-2",
        kimi_api_key="", kimi_model="kimi-k3")
    mode = doctor_mode(settings)
    assert [p["name"] for p in mode["providers"]] == ["groq", "groq-fallback", "provider-2"]
    assert mode["model"] == "openai/gpt-oss-120b"
    assert "DOCTOR_URL" not in str(mode)
    assert all("k1" not in str(p) and "k3" not in str(p) for p in mode["providers"])


def test_doctor_detail_no_glued_url(monkeypatch):
    import app.ai_doctor_bridge as bridge
    monkeypatch.setattr(bridge, "doctor_mode", lambda settings=None: {
        "mode": "llm", "provider": "groq", "model": "openai/gpt-oss-120b",
        "llm_configured": True,
        "providers": [{"name": "groq", "model": "openai/gpt-oss-120b"},
                      {"name": "provider-2", "model": "strong-model"}]})
    detail = bridge.doctor_mode_detail()
    assert "DOCTOR_URL" not in detail and "distributed" in detail
