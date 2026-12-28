"""AI Doctor in-run repair regressions.

Reported failure: START_SERVICE finished, VERIFY_HEALTH failed after 62s
with an unexpanded ``$PORT`` placeholder in the service start command, and
the Doctor only started *after* the deployment had already failed. The
classification existed (``execstart-unexpanded-port``) but carried no
remediation - its next action was literally "update LaunchForge and
retry" - and a resume that skipped INSTALL_SERVICE_UNIT never
renormalized the already-installed unit.

Contract now: any step/health failure classified fixable pauses the step,
diagnoses from approved read-only evidence, applies an approved
remediation, retries the same step and continues the same run (bounded:
3 rounds/step, 8/run). Only serious causes - user-code traceback,
dependency conflict, unknown process on the port, credentials - stop it.
"""
from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.command_policy import (
    PolicyViolation, classify_failure, placeholder_normalization_shell,
    render_command, validate_request,
)
from app.config import Settings
from app.execution_models import CheckOutcome
from app.execution_transport import CommandResult, CommandTimeout
from app.plan_consistency import validate_plan_consistency
from app.step_runner import (
    StepContext, _install_service_unit, _start_service, _verify_health,
    run_plan,
)

PLAN = {
    "strategy": {"strategy": "NATIVE"},
    "detection": {"runtime": "static", "framework": "static",
                  "start_cmd": "caddy file-server --listen :$PORT"},
    "resources": {
        "host_port": 30500, "app_port": 8000,
        "deployment_path": "/opt/launchforge/demo",
        "release_directory": "/opt/launchforge/demo/releases/abc123",
        "current_symlink": "/opt/launchforge/demo/current",
        "env_file_path": "/opt/launchforge/demo/shared/.env",
        "service_name": "launchforge-demo", "app_slug": "demo",
        "service_user": "launchforge-demo", "health_check_path": "/",
    },
    "steps": [], "artifacts": [],
}

PLACEHOLDER_JOURNAL = (
    "host caddy[9]: Error: invalid listener address :$PORT\n"
    "host systemd[1]: launchforge-demo.service: Main process exited, "
    "code=exited, status=1/FAILURE\n"
    "host systemd[1]: launchforge-demo.service: Failed with result 'exit-code'."
)
TRACEBACK_JOURNAL = (
    "host app[9]: Traceback (most recent call last):\n"
    "host app[9]:   File \"app.py\", line 12, in <module>\n"
    "host app[9]: ValueError: boom\n"
    "host systemd[1]: launchforge-demo.service: Failed with result 'exit-code'."
)


def unit_text(fixed: bool) -> str:
    port = "${PORT}" if fixed else "$PORT"
    env = "Environment=PORT=30500\n" if fixed else ""
    return ("[Unit]\nDescription=demo\n[Service]\nUser=launchforge-demo\n"
            "WorkingDirectory=/opt/launchforge/demo/releases/abc123\n"
            f"{env}ExecStart=/usr/bin/caddy file-server --listen :{port}\n")


class FakeSession:
    """Scripted SSH: health fails with the queued journals until the
    approved fix(es) have run, then passes."""

    user = "root"
    host_key_fingerprint = "SHA256:test"

    def __init__(self, journals, *, fixes_needed=1, fix_failures=0,
                 health_timeout_first=False):
        self.journals = list(journals)
        self.fixes_needed = fixes_needed
        self.fix_failures = fix_failures
        self.health_timeout_first = health_timeout_first
        self.commands: list[str] = []
        self.fix_commands: list[str] = []
        self.health_attempts = 0
        self.fixes_applied = 0

    @property
    def journal(self) -> str:
        index = min(self.fixes_applied, len(self.journals) - 1)
        return self.journals[index]

    def run(self, command, timeout=60, privileged=True):
        self.commands.append(command)
        if "systemctl enable" in command:  # START_SERVICE step
            return CommandResult(exit_code=0, stdout="launchforge-demo is active")
        if "auto-discovering" in command:  # VERIFY_HEALTH step
            self.health_attempts += 1
            if self.health_timeout_first and self.health_attempts == 1:
                raise CommandTimeout("health step timed out")
            if self.fixes_applied >= self.fixes_needed:
                return CommandResult(exit_code=0, stdout="healthy after 1 attempt(s)")
            return CommandResult(
                exit_code=1,
                stdout=("LAUNCHFORGE_SERVICE_INACTIVE: launchforge-demo is failed\n"
                        f"=== JOURNAL (last 100 lines) ===\n{self.journal}"))
        # Approved read-only diagnostics probes.
        if "journalctl -u" in command:
            return CommandResult(exit_code=0, stdout=self.journal)
        if "systemctl status" in command:
            return CommandResult(exit_code=0, stdout="Active: failed (Result: exit-code)")
        if "systemctl show" in command:
            return CommandResult(exit_code=0, stdout=(
                "LoadState=loaded\nActiveState=failed\nSubState=failed\n"
                "Result=exit-code\nExecMainCode=1\nExecMainStatus=1\n"
                "WorkingDirectory=/opt/launchforge/demo/releases/abc123\n"
                "User=launchforge-demo"))
        if "cat /etc/systemd/system" in command:
            return CommandResult(
                exit_code=0, stdout=unit_text(self.fixes_applied >= 1))
        if "ss -ltnp" in command:
            return CommandResult(
                exit_code=0, stdout="nothing is listening on port(s) 30500|8000")
        if "ls -la" in command or "ls -ld" in command:
            return CommandResult(exit_code=0, stdout="drwxr-xr-x 5 launchforge-demo")
        if "for f in" in command and "/*.log" in command:
            return CommandResult(exit_code=0, stdout="")
        if "release recorded" in command:  # MARK_SUCCESS step
            return CommandResult(exit_code=0, stdout="release recorded")
        if "dmesg" in command or command.startswith("free -m") or "tail -n 200" in command:
            return CommandResult(exit_code=0, stdout="")
        if command.startswith("find ") or "grep -rlE" in command:  # release tree / entrypoint probes
            return CommandResult(exit_code=0, stdout="main.py\nrequirements.txt")
            return CommandResult(exit_code=0, stdout="")
        # Anything else is an approved remediation command.
        self.fix_commands.append(command)
        if self.fix_failures:
            self.fix_failures -= 1
            self.fixes_applied += 1  # evidence moves on to the next cause
            return CommandResult(exit_code=1, stderr="fix could not be applied")
        self.fixes_applied += 1
        return CommandResult(exit_code=0, stdout="[launchforge] AI Doctor: fix applied")

    def run_detached(self, command, timeout, **kwargs):
        return self.run(command, timeout)

    def close(self):
        pass


def run_steps(session, step_ids=("START_SERVICE", "VERIFY_HEALTH", "MARK_SUCCESS")):
    plan = {**PLAN, "steps": [
        {"id": step_id, "title": step_id.title().replace("_", " "),
         "timeout_seconds": 60, "risk": "HIGH"} for step_id in step_ids]}
    events = []
    report = run_plan(session, plan,
                      on_event=lambda k, s, d: events.append((k, s, d)))
    return report, events


# ── Classification -> approved remediation ──────────────────────────────────

@pytest.mark.parametrize("evidence", [
    "Error: invalid listener address :$PORT",
    "ExecStart=/usr/bin/caddy file-server --listen :$PORT",
    "ExecStart=/usr/bin/php -S 0.0.0.0:$PORT -t public",
    "ExecStart=/usr/bin/env uvicorn app:app --host 0.0.0.0 --port=$PORT",
    "ExecStart=/usr/bin/env uvicorn app:app --host=$HOST --port ${PORT}",
    "Invalid value for '--port': '$PORT' is not a valid integer",
    "java.lang.NumberFormatException: For input string: \"$PORT\"",
])
def test_unexpanded_placeholder_classifies_to_remediation(evidence):
    diagnosis = classify_failure("VERIFY_HEALTH", evidence, PLAN)
    assert diagnosis is not None
    assert diagnosis.remediation_id == "NORMALIZE_UNIT_PLACEHOLDERS"
    assert diagnosis.owner == "LAUNCHFORGE"
    assert diagnosis.params == {
        "service": "launchforge-demo",
        "release": "/opt/launchforge/demo/releases/abc123",
        "slug": "demo", "port": 30500,
    }
    assert "update" not in diagnosis.next_action.lower() or \
        "same run" in diagnosis.next_action


def test_whole_word_placeholder_is_valid_systemd_not_a_defect():
    diagnosis = classify_failure(
        "VERIFY_HEALTH",
        "ExecStart=/usr/bin/env uvicorn app:app --port $PORT", PLAN)
    assert diagnosis is None or \
        diagnosis.remediation_id != "NORMALIZE_UNIT_PLACEHOLDERS"


def test_remediation_command_shape_and_strict_policy():
    spec, params = validate_request({
        "remediationId": "NORMALIZE_UNIT_PLACEHOLDERS", "owner": "LAUNCHFORGE",
        "confidence": 0.95,
        "params": {"service": "launchforge-demo",
                   "release": "/opt/launchforge/demo/releases/abc123",
                   "slug": "demo", "port": 30500},
    })
    command = render_command(spec, params, PLAN)
    # Installed unit + generated launcher + unit artifact all normalized.
    assert "/etc/systemd/system/launchforge-demo.service" in command
    assert "/opt/launchforge/demo/releases/abc123/deploy/start.sh" in command
    assert "/opt/launchforge/demo/releases/abc123/deploy/demo.service" in command
    assert "${PORT}" in command and "${HOST}" in command
    assert "Environment=PORT=30500" in command
    assert "Environment=HOST=0.0.0.0" in command
    assert "systemctl daemon-reload" in command
    assert "systemctl restart launchforge-demo" in command
    # Strict policy: no shell text, no metacharacters, no user-owned fix.
    for payload in (
        {"remediationId": "NORMALIZE_UNIT_PLACEHOLDERS", "command": "rm -rf /",
         "params": params},
        {"remediationId": "NORMALIZE_UNIT_PLACEHOLDERS", "owner": "USER",
         "params": params},
        {"remediationId": "NORMALIZE_UNIT_PLACEHOLDERS",
         "params": {**params, "service": "demo; rm -rf /"}},
        {"remediationId": "NORMALIZE_UNIT_PLACEHOLDERS",
         "params": {**params, "port": "30500;id"}},
        {"remediationId": "NORMALIZE_UNIT_PLACEHOLDERS",
         "params": {**params, "release": "/opt/../etc"}},
    ):
        with pytest.raises(PolicyViolation):
            validate_request(payload)


def test_placeholder_normalization_shell_rewrites_every_form(tmp_path):
    unit = tmp_path / "demo.service"
    unit.write_text(
        "[Service]\nEnvironment=PORT=9999\n"
        "ExecStart=/usr/bin/env uvicorn app:app --host $HOST:$PORT "
        "--port=$PORT --listen :$PORT --bind 0.0.0.0:$PORT --ok ${PORT}\n")
    launcher = tmp_path / "start.sh"
    launcher.write_text("#!/bin/sh\nexec app --port $PORT --host $HOST\n")
    command = placeholder_normalization_shell(
        f"'{unit}'", 30500, f"'{launcher}'")
    for _ in range(2):  # idempotent: no duplicate Environment lines
        subprocess.run(["bash", "-c", command], check=True)
    text = unit.read_text()
    assert "$PORT" not in text.replace("${PORT}", "")
    assert "$HOST" not in text.replace("${HOST}", "")
    assert text.count("Environment=PORT=30500") == 1
    assert "Environment=PORT=9999" not in text
    assert text.count("Environment=HOST=0.0.0.0") == 1
    assert "--ok ${PORT}" in text
    assert launcher.read_text() == \
        "#!/bin/sh\nexec app --port ${PORT} --host ${HOST}\n"


# ── In-run repair: health fails -> repair -> re-verify -> completes ────────

def test_health_placeholder_failure_repaired_in_same_run():
    session = FakeSession([PLACEHOLDER_JOURNAL])
    report, events = run_steps(session)
    assert report.outcome is CheckOutcome.PASS, report.error
    assert session.health_attempts == 2
    assert len(session.fix_commands) == 1
    assert "Environment=PORT=30500" in session.fix_commands[0]
    kinds = [k for k, _, _ in events]
    assert kinds.index("doctor.fixing") < kinds.index("doctor.verifying") \
        < kinds.index("doctor.fixed")
    fixing = next(d for k, _, d in events if k == "doctor.fixing")
    assert fixing["remediation_id"] == "NORMALIZE_UNIT_PLACEHOLDERS"
    # Deployment continued past health in the same run.
    assert [s.step_id for s in report.steps] == [
        "START_SERVICE", "VERIFY_HEALTH", "MARK_SUCCESS"]
    assert all(s.outcome.value == "SUCCEEDED" for s in report.steps)


def test_health_timeout_also_routes_through_doctor_repair():
    session = FakeSession([PLACEHOLDER_JOURNAL], health_timeout_first=True)
    report, events = run_steps(session, ("VERIFY_HEALTH",))
    assert report.outcome is CheckOutcome.PASS, report.error
    assert any(k == "doctor.fixed" for k, _, _ in events)


def test_failed_fix_reclassifies_instead_of_ending_deployment():
    module_journal = (
        "host app[9]: Traceback (most recent call last):\n"
        "host app[9]: ModuleNotFoundError: No module named 'flask'")
    session = FakeSession([PLACEHOLDER_JOURNAL, module_journal],
                          fixes_needed=2, fix_failures=1)
    report, events = run_steps(session, ("VERIFY_HEALTH",))
    assert report.outcome is CheckOutcome.PASS, report.error
    assert len(session.fix_commands) == 2
    assert any(k == "doctor.fixed" for k, _, _ in events)


def test_user_code_traceback_stops_without_mutation():
    session = FakeSession([TRACEBACK_JOURNAL], fixes_needed=99)
    # Unit is already normalized, so no placeholder evidence distracts.
    session.fixes_applied = 1
    report, events = run_steps(session, ("VERIFY_HEALTH",))
    assert report.outcome is CheckOutcome.FAIL
    assert session.fix_commands == []
    assert not any(k == "doctor.fixing" for k, _, _ in events)
    assert report.steps[0].diagnostics.classification == "USER_CODE"


def test_repair_rounds_bounded_per_step():
    journals = [
        PLACEHOLDER_JOURNAL,
        "host app[9]: ModuleNotFoundError: No module named 'flask'",
        "host app[9]: socket.gaierror: Temporary failure in name resolution",
        "host caddy[9]: Error: adapting config using caddyfile: "
        "/opt/launchforge/demo/releases/abc123/deploy/Caddyfile:3: bad directive",
    ]
    session = FakeSession(journals, fixes_needed=99)
    report, events = run_steps(session, ("VERIFY_HEALTH",))
    assert report.outcome is CheckOutcome.FAIL
    # Bounded and no-progress aware: never loops forever, and no single
    # remediation is applied more than twice without the step passing.
    assert 0 < len(session.fix_commands) <= 8
    assert sum(1 for k, _, _ in events if k == "doctor.fixing") <= 8
    from collections import Counter
    tried = report.steps[0].diagnostics.tried_fixes
    assert all(n <= 2 for n in Counter(f["remediation_id"] for f in tried).values())
    assert report.steps[0].diagnostics is not None  # panel, not bare failure


# ── Normalization on every install / start, regardless of plan age ────────

def test_install_and_start_normalize_unit_and_launcher():
    ctx = StepContext(PLAN)
    install = _install_service_unit(ctx)
    assert "${PORT}" in install and "${HOST}" in install
    assert "Environment=PORT=30500" in install
    start = _start_service(ctx)
    # Already-installed unit normalized before restart, so a resume that
    # skipped INSTALL_SERVICE_UNIT cannot restart a stale :$PORT unit.
    assert start.index("/etc/systemd/system/launchforge-demo.service") \
        < start.index("systemctl enable")
    assert "Environment=PORT=30500" in start
    assert "deploy/start.sh" in start


def test_plan_consistency_catches_embedded_placeholder():
    def plan(unit: str):
        return {**PLAN,
                "steps": [{"id": "INSTALL_SERVICE_UNIT", "dependencies": []},
                          {"id": "START_SERVICE", "dependencies": []},
                          {"id": "VERIFY_HEALTH", "dependencies": []}],
                "artifacts": [{"kind": "SYSTEMD_SERVICE", "content": unit}]}
    bad = plan("[Service]\nWorkingDirectory=/opt/launchforge/demo/releases/abc123\n"
               "ExecStart=/usr/bin/caddy file-server --listen :$PORT\n")
    errors = validate_plan_consistency(bad)
    assert any("unexpanded $PORT" in e for e in errors), errors
    mismatched = plan(
        "[Service]\nWorkingDirectory=/opt/launchforge/demo/releases/abc123\n"
        "Environment=PORT=9999\n"
        "ExecStart=/usr/bin/caddy file-server --listen :${PORT}\n")
    assert any("Environment=PORT=9999" in e
               for e in validate_plan_consistency(mismatched))
    good = plan("[Service]\nWorkingDirectory=/opt/launchforge/demo/releases/abc123\n"
                "Environment=PORT=30500\n"
                "ExecStart=/usr/bin/caddy file-server --listen :${PORT}\n")
    assert validate_plan_consistency(good) == []


# ── Health check early exit on a dead service ───────────────────────────────

def _run_health_with_stubs(tmp_path, *, state, sub="failed", restarts="0",
                           curl_succeeds_on=None):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    count = tmp_path / "curl-count"
    count.write_text("0")
    (bin_dir / "curl").write_text(
        "#!/bin/sh\n"
        f"n=$(cat {count}); n=$((n+1)); echo $n > {count}\n"
        + (f"[ $n -ge {curl_succeeds_on} ] && echo 200 && exit 0\n"
           if curl_succeeds_on else "")
        + "echo 000; exit 7\n")
    (bin_dir / "systemctl").write_text(
        "#!/bin/sh\n"
        "case \"$*\" in\n"
        f"  *is-active*) echo {state}; [ {state} = active ] ;;\n"
        f"  *SubState*) echo {sub} ;;\n"
        f"  *NRestarts*) echo {restarts} ;;\n"
        "  *) echo 'Active: failed' ;;\n"
        "esac\n")
    for name in ("journalctl", "ss", "sleep"):
        (bin_dir / name).write_text("#!/bin/sh\nexit 0\n")
    for stub in bin_dir.iterdir():
        stub.chmod(0o755)
    env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}"}
    started = time.monotonic()
    result = subprocess.run(
        ["bash", "-c", _verify_health(StepContext(PLAN))],
        capture_output=True, text=True, env=env, timeout=30)
    return result, int(count.read_text()), time.monotonic() - started


def test_health_early_exits_when_service_failed(tmp_path):
    result, curl_calls, elapsed = _run_health_with_stubs(tmp_path, state="failed")
    assert result.returncode == 1
    assert "LAUNCHFORGE_SERVICE_INACTIVE" in result.stdout
    assert curl_calls == 2  # 1 poll + final probe, not 30 attempts / ~62s
    assert elapsed < 10


def test_health_early_exits_on_crash_loop(tmp_path):
    result, curl_calls, _ = _run_health_with_stubs(
        tmp_path, state="activating", sub="auto-restart", restarts="3")
    assert result.returncode == 1
    assert "LAUNCHFORGE_SERVICE_CRASH_LOOP" in result.stdout
    assert curl_calls == 2  # 1 poll + final probe


def test_health_still_waits_for_slow_but_alive_service(tmp_path):
    result, curl_calls, _ = _run_health_with_stubs(
        tmp_path, state="active", sub="running", curl_succeeds_on=3)
    assert result.returncode == 0
    assert "healthy after 3 attempt(s)" in result.stdout
    assert curl_calls == 3


# ── Glued .env value in Doctor status ───────────────────────────────────────

def test_glued_doctor_url_stripped_from_model_name():
    settings = Settings(
        groq_model="openai/gpt-oss-120bDOCTOR_URL=http://127.0.0.1:8010")
    assert settings.groq_model == "openai/gpt-oss-120b"
