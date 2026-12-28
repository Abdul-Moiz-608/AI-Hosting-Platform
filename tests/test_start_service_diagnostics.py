"""Start-service diagnostics + log-driven root-cause fixing.

Regression coverage for the reported failure where START_SERVICE exited 1
and the UI only showed "=== ExecStart === / The systemd service failed to
start" with no journal/root cause, and for the Doctor escalating solely
because no Kimi key was configured.
"""
from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.ai_doctor_bridge import doctor_mode
from app.command_policy import classify_failure, validate_request
from app.doctor_tools import (
    build_step_diagnostics, collect_service_diagnostics, service_diagnostic_tools,
)
from app.execution_models import CheckOutcome, StepOutcome
from app.execution_transport import CommandResult
from app.step_runner import run_plan

PLAN = {
    "strategy": {"strategy": "NATIVE"},
    "detection": {"runtime": "python", "start_cmd": "uvicorn app:app"},
    "resources": {
        "host_port": 30500, "app_port": 8000,
        "deployment_path": "/opt/launchforge/demo",
        "release_directory": "/opt/launchforge/demo/releases/abc123",
        "current_symlink": "/opt/launchforge/demo/current",
        "env_file_path": "/opt/launchforge/demo/shared/.env",
        "service_name": "launchforge-demo", "app_slug": "demo",
        "health_check_path": "/",
    },
    "steps": [], "artifacts": [],
}

UNIT = ("[Unit]\nDescription=demo\n[Service]\nUser=launchforge-demo\n"
        "WorkingDirectory=/opt/launchforge/demo/releases/abc123\n"
        "ExecStart=/opt/launchforge/demo/releases/abc123/.venv/bin/uvicorn app:app --port 30500\n")


class FakeSession:
    """Scripted SSH: start/health fail until the approved fix has run."""

    user = "root"
    host_key_fingerprint = "SHA256:test"

    def __init__(self, journal: str, *, fix_succeeds: bool = True,
                 start_succeeds_after_fix: bool = True, port_status: str = ""):
        self.journal = journal
        self.fix_succeeds = fix_succeeds
        self.start_succeeds_after_fix = start_succeeds_after_fix
        self.port_status = port_status or "nothing is listening on port(s) 30500|8000"
        self.commands: list[str] = []
        self.fix_commands: list[str] = []
        self.start_attempts = 0
        self.fixed = False

    def run(self, command, timeout=60, privileged=True):
        self.commands.append(command)
        # The step commands themselves embed diagnostics; match them first.
        if "systemctl enable" in command or "auto-discovering" in command:
            self.start_attempts += 1
            if self.fixed and self.start_succeeds_after_fix:
                return CommandResult(exit_code=0, stdout="launchforge-demo is active")
            return CommandResult(
                exit_code=1,
                stdout=f"=== JOURNAL (last 100 lines) ===\n{self.journal}",
                stderr="LAUNCHFORGE_SERVICE_START_FAILED: launchforge-demo did not become active")
        # Approved read-only diagnostics probes.
        if "journalctl -u" in command:
            return CommandResult(exit_code=0, stdout=self.journal)
        if "systemctl status" in command:
            return CommandResult(exit_code=0, stdout="Active: failed (Result: exit-code)")
        if "systemctl show" in command and "EnvironmentFiles" in command:
            return CommandResult(exit_code=0, stdout=(
                "LoadState=loaded\nActiveState=failed\nSubState=failed\n"
                "Result=exit-code\nExecMainCode=1\nExecMainStatus=203\n"
                "WorkingDirectory=/opt/launchforge/demo/releases/abc123\n"
                "User=launchforge-demo"))
        if "cat /etc/systemd/system" in command:
            return CommandResult(exit_code=0, stdout=UNIT)
        if "ss -ltnp" in command:
            return CommandResult(exit_code=0, stdout=self.port_status)
        if "ls -la" in command or "ls -ld" in command:
            return CommandResult(exit_code=0, stdout="drwxr-xr-x 5 launchforge-demo app.py")
        if "for f in" in command and "/*.log" in command:
            return CommandResult(exit_code=0, stdout="")
        if "dmesg" in command or command.startswith("free -m") or "tail -n 200" in command:
            return CommandResult(exit_code=0, stdout="")
        if command.startswith("find ") or "grep -rlE" in command:  # release tree / entrypoint probes
            return CommandResult(exit_code=0, stdout="main.py\nrequirements.txt")
            return CommandResult(exit_code=0, stdout="")
        # Anything else is an approved remediation command.
        self.fix_commands.append(command)
        if self.fix_succeeds:
            self.fixed = True
            return CommandResult(exit_code=0, stdout="[launchforge] AI Doctor: fix applied")
        return CommandResult(exit_code=1, stderr="fix could not be applied")

    def run_detached(self, command, timeout, **kwargs):
        return self.run(command, timeout)

    def close(self):
        pass


def run_start(session, step_id="START_SERVICE"):
    plan = {**PLAN, "steps": [
        {"id": step_id, "title": "Start service", "timeout_seconds": 60, "risk": "HIGH"}]}
    events = []
    report = run_plan(session, plan, on_event=lambda k, s, d: events.append((k, d)))
    return report, events


def journal(body: str) -> str:
    return (f"host systemd[1]: Starting launchforge-demo.service...\n{body}\n"
            "host systemd[1]: launchforge-demo.service: Main process exited, "
            "code=exited, status=1/FAILURE\n"
            "host systemd[1]: launchforge-demo.service: Failed with result 'exit-code'.")


# ── Signature -> classification -> approved fix -> retry ────────────────────

SIGNATURE_CASES = [
    ("203-exec-caddy",
     journal("host systemd[1]: launchforge-demo.service: Failed to execute caddy: "
             "No such file or directory\n"
             "host systemd[1]: launchforge-demo.service: Main process exited, status=203/EXEC"),
     "INSTALL_SYSTEM_TOOL", "caddy"),
    ("203-exec-permission",
     journal("host systemd[1]: Failed to execute deploy/start.sh: Permission denied\n"
             "host systemd[1]: Main process exited, status=203/EXEC"),
     "REPAIR_LAUNCHER", "deploy/start.sh"),
    ("200-chdir",
     journal("host systemd[1]: Failed to change to directory "
             "/opt/launchforge/demo/releases/abc123: No such file or directory\n"
             "host systemd[1]: Main process exited, status=200/CHDIR"),
     "REPAIR_WORKING_DIRECTORY", "LAUNCHFORGE_RELEASE_MISSING"),
    ("217-user",
     journal("host systemd[1]: Failed to determine user credentials: No such process\n"
             "host systemd[1]: Main process exited, status=217/USER"),
     "REPAIR_SERVICE_IDENTITY", "groupadd"),
    ("226-namespace",
     journal("host systemd[1]: Failed to set up mount namespacing: Permission denied\n"
             "host systemd[1]: Main process exited, status=226/NAMESPACE"),
     "REPAIR_SERVICE_IDENTITY", "groupadd"),
    ("unit-not-found",
     "Failed to restart launchforge-demo.service: Unit launchforge-demo.service not found.",
     "REINSTALL_SERVICE_UNIT", "daemon-reload"),
    ("module-not-found",
     journal("host app[9]: Traceback (most recent call last):\n"
             "host app[9]: ModuleNotFoundError: No module named 'flask'"),
     "INSTALL_PYTHON_PACKAGE", "pip install"),
    ("node-module",
     journal("host app[9]: Error: Cannot find module 'express'"),
     "REINSTALL_NODE_DEPENDENCIES", "npm ci"),
    ("caddy-config",
     journal("host caddy[9]: Error: adapting config using caddyfile: "
             "/opt/launchforge/demo/releases/abc123/deploy/Caddyfile:3: unrecognized directive"),
     "REPAIR_CADDY_CONFIG", "caddy validate"),
    ("oom",
     journal("host kernel: Memory cgroup out of memory: Killed process 123 (python)"),
     "ADD_SWAP", "swapon"),
    ("disk-full",
     journal("host app[9]: OSError: [Errno 28] No space left on device"),
     "CLEAN_DISK", "journalctl --vacuum-size"),
    ("dns",
     journal("host app[9]: socket.gaierror: Temporary failure in name resolution"),
     "REPAIR_DNS", "resolv.conf"),
    ("envfile",
     journal("host systemd[1]: Failed to load environment files: No such file or directory"),
     "REPAIR_ENV_FILE", "chmod 600"),
    ("exec-format-crlf",
     journal("host systemd[1]: Failed to execute deploy/start.sh: Exec format error"),
     "REPAIR_LAUNCHER", "deploy/start.sh"),
    ("permission",
     journal("host app[9]: PermissionError: [Errno 13] Permission denied: "
             "'/opt/launchforge/demo/data/app.db'"),
     "REPAIR_PERMISSIONS", "chown"),
    ("start-limit",
     journal("host systemd[1]: launchforge-demo.service: Start request repeated too quickly."),
     "RESET_FAILED_SERVICE", "reset-failed"),
]


@pytest.mark.parametrize("name,journal_text,remediation,fix_marker",
                         SIGNATURE_CASES, ids=[c[0] for c in SIGNATURE_CASES])
def test_signature_classified_fixed_and_retried(name, journal_text, remediation, fix_marker):
    session = FakeSession(journal_text)
    report, events = run_start(session)
    assert report.outcome is CheckOutcome.PASS, report.error
    assert session.start_attempts == 2, "step must retry after the approved fix"
    assert any(fix_marker in cmd for cmd in session.fix_commands), session.fix_commands
    remediation_events = [d for k, d in events if k == "step.remediation"]
    assert remediation_events and remediation_events[0]["remediation_id"] == remediation
    diagnostics_events = [d for k, d in events if k == "step.diagnostics"]
    assert diagnostics_events, "diagnostics must be surfaced as an event"
    diagnostics = diagnostics_events[0]["diagnostics"]
    assert diagnostics["root_cause"] and "=== " not in diagnostics["root_cause"]
    assert diagnostics["journal_excerpt"]
    assert diagnostics["exec_main_status"] == "203"
    assert diagnostics["result"] == "exit-code"
    assert diagnostics["exec_start"].endswith("--port 30500")


def test_health_failure_collects_diagnostics_and_fixes():
    session = FakeSession(journal(
        "host app[9]: ModuleNotFoundError: No module named 'flask'"))
    report, events = run_start(session, step_id="VERIFY_HEALTH")
    assert report.outcome is CheckOutcome.PASS, report.error
    assert any(d.get("remediation_id") == "INSTALL_PYTHON_PACKAGE"
               for k, d in events if k == "step.remediation")


# ── Final failure: root cause surfaced, never a header/bare exit code ───────

def test_app_crash_lines_surfaced_without_mutation():
    session = FakeSession(journal(
        "host app[9]: Traceback (most recent call last):\n"
        "host app[9]:   File \"app.py\", line 12, in <module>\n"
        "host app[9]: SyntaxError: invalid syntax"))
    report, _ = run_start(session)
    assert report.outcome is CheckOutcome.FAIL
    assert session.fix_commands == [], "user code must never be auto-mutated"
    step = report.steps[0]
    assert step.diagnostics is not None
    assert step.diagnostics.classification == "USER_CODE"
    assert step.diagnostics.owner == "USER"
    assert any("SyntaxError" in line for line in step.diagnostics.root_cause_lines)
    assert "app.py" in " ".join(step.diagnostics.root_cause_lines)
    assert "Fix the syntax error at app.py:12" in step.diagnostics.next_action
    assert "=== ExecStart ===" not in step.note
    assert report.diagnostics == step.diagnostics
    assert "SyntaxError" in report.error or "own code crashed" in report.error


def test_missing_env_var_names_exact_variable():
    session = FakeSession(journal(
        "host app[9]: RuntimeError: Missing required environment variable DATABASE_URL"))
    report, _ = run_start(session)
    step = report.steps[0]
    assert session.fix_commands == []
    assert step.diagnostics.classification == "ENVIRONMENT"
    assert "DATABASE_URL" in step.diagnostics.root_cause
    assert "Set DATABASE_URL in LaunchForge" in step.diagnostics.next_action


def test_port_conflict_never_kills_unknown_process():
    session = FakeSession(
        journal("host app[9]: OSError: [Errno 98] Address already in use"),
        port_status="LISTEN 0 4096 0.0.0.0:30500 0.0.0.0:* users:((\"other-app\",pid=42,fd=3))")
    report, _ = run_start(session)
    step = report.steps[0]
    assert session.fix_commands == [], "unknown processes are never killed"
    assert step.diagnostics.classification == "PORT_CONFLICT"
    assert "other-app" in step.diagnostics.root_cause
    assert "never kills unknown processes" in step.diagnostics.next_action


def test_fix_exhausted_reports_tried_fixes_and_exact_next_action():
    session = FakeSession(
        journal("host app[9]: ModuleNotFoundError: No module named 'flask'"),
        start_succeeds_after_fix=False)
    report, _ = run_start(session)
    step = report.steps[0]
    assert report.outcome is CheckOutcome.FAIL
    assert session.start_attempts == 2, "bounded: one fix, one retry, no loop"
    assert len(session.fix_commands) == 1
    assert step.diagnostics.tried_fixes[0]["remediation_id"] == "INSTALL_PYTHON_PACKAGE"
    assert step.diagnostics.tried_fixes[0]["result"] == "APPLIED"  # not FIXED: step never verified
    assert "add flask to requirements.txt" in step.diagnostics.next_action
    assert "flask" in step.note and "exit code 1" in step.note


def test_diagnostics_redact_secrets():
    secret_journal = journal(
        "host app[9]: connecting DATABASE_URL=postgres://demo:s3cr3tpass@db:5432/app "
        "API_KEY=abcd1234efgh5678\n"
        "host app[9]: RuntimeError: database connection failed")
    diagnostics = build_step_diagnostics(PLAN, "START_SERVICE", "exit 1",
                                         {"journal": secret_journal})
    rendered = str(diagnostics)
    assert "s3cr3tpass" not in rendered
    assert "abcd1234efgh5678" not in rendered


# ── Diagnostics probe library ────────────────────────────────────────────────

def test_service_diagnostic_probes_are_approved_and_bounded():
    tools = {tool.id: tool for tool in service_diagnostic_tools(PLAN)}
    assert "journalctl -u launchforge-demo -n 100 --no-pager" in tools["journal"].command
    assert "systemctl status launchforge-demo --no-pager" in tools["service_status"].command
    assert "ExecMainStatus" in tools["service_properties"].command
    assert "Result" in tools["service_properties"].command
    assert "cat /etc/systemd/system/launchforge-demo.service" in tools["unit_file"].command
    assert "ss -ltnp" in tools["port_status"].command and "30500" in tools["port_status"].command
    assert "ls -la /opt/launchforge/demo/releases/abc123" in tools["directory_listing"].command
    assert "tail -n 50" in tools["app_logs"].command
    assert all(0 < tool.timeout_seconds <= 30 for tool in tools.values())

    session = FakeSession(journal("host app[9]: boom"))
    sections = collect_service_diagnostics(session, PLAN)
    assert sections["journal"] and sections["unit_file"].startswith("[Unit]")


def test_unsafe_plan_values_never_reach_diagnostic_shell():
    plan = {**PLAN, "resources": {**PLAN["resources"],
                                  "service_name": "demo; rm -rf /",
                                  "release_directory": "/opt/x; rm -rf /"}}
    tools = service_diagnostic_tools(plan)
    assert all("rm -rf" not in tool.command for tool in tools)
    assert not any(tool.id == "journal" for tool in tools)


# ── Classification table (remaining signatures) ─────────────────────────────

@pytest.mark.parametrize("text,remediation,owner", [
    ("SSL handshake failed: certificate has expired", None, "USER"),
    ("obtaining certificate from ACME: rate limit exceeded for certificate", "WAIT_AND_RETRY", "INFRA"),
    ("Exec format error", None, "USER"),
    ("could not connect to server: Connection refused", None, "USER"),
    ("KeyError: 'SECRET_KEY'", None, "USER"),
    ("uvicorn: command not found", "REINSTALL_VENV_TOOL", "INFRA"),
    ("nginx: command not found", "INSTALL_SYSTEM_TOOL", "INFRA"),
    ("my-custom-binary: command not found", None, "USER"),
])
def test_classification_table(text, remediation, owner):
    diagnosis = classify_failure("START_SERVICE", text, PLAN)
    assert diagnosis is not None, text
    assert diagnosis.remediation_id == remediation
    assert diagnosis.owner == owner
    assert diagnosis.root_cause and diagnosis.action
    if remediation:
        validate_request(diagnosis.request())  # passes the strict gate


def test_health_port_mismatch_is_exact():
    diagnosis = classify_failure(
        "VERIFY_HEALTH",
        "no healthy response\nUvicorn running on http://0.0.0.0:8000", PLAN)
    assert diagnosis is not None
    assert diagnosis.signature == "health-port-mismatch"
    assert "8000" in diagnosis.root_cause and "30500" in diagnosis.next_action


# ── Doctor mode: deterministic without Kimi, Groq supported ─────────────────

def _settings(**overrides):
    base = dict(doctor_llm_provider="auto", groq_api_key="", kimi_api_key="",
                groq_model="openai/gpt-oss-120b", kimi_model="kimi-k3")
    return SimpleNamespace(**{**base, **overrides})


def test_doctor_mode_deterministic_without_any_key():
    mode = doctor_mode(_settings())
    assert mode == {"mode": "deterministic", "provider": "none",
                    "model": "", "llm_configured": False, "providers": []}


def test_doctor_mode_prefers_groq_then_kimi():
    assert doctor_mode(_settings(groq_api_key="x"))["provider"] == "groq"
    assert doctor_mode(_settings(kimi_api_key="x"))["provider"] == "kimi"
    assert doctor_mode(_settings(groq_api_key="x", kimi_api_key="y"))["provider"] == "groq"
    assert doctor_mode(_settings(groq_api_key="x", kimi_api_key="y",
                                 doctor_llm_provider="kimi"))["provider"] == "kimi"


def test_doctor_mode_explicit_deterministic_and_missing_provider_key():
    assert doctor_mode(_settings(groq_api_key="x",
                                 doctor_llm_provider="deterministic"))["mode"] == "deterministic"
    # Asking for Groq without a key degrades to deterministic, never errors.
    assert doctor_mode(_settings(doctor_llm_provider="groq"))["mode"] == "deterministic"
