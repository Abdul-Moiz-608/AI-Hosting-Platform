"""PROVISION_RESOURCES exit-code-6 regression tests.

Real failure (user's Linode, 2026-12-26): capability 15/15, transfer and
preflight passed, then execution failed at "Provision assigned resources"
with the generic "The step exited with code 6." The repository
abdul-moiz-608-testing-repo yields service name
launchforge-abdul-moiz-608-testing-repo (39 chars); Linux system usernames
are capped at 32, so groupadd/useradd failed (useradd exit 6 = group does
not exist). These tests pin the <=32-char identity everywhere, the
idempotent/self-healing provision script, and failure reporting that
surfaces the real reason.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("VAULT_MASTER_KEY", "test")

from app.deployment_resources import assign_resources, system_identity
from app.execution_models import StepOutcome
from app.execution_transport import CommandResult
from app.step_runner import (
    StepContext, _actionable_reason, _builder_for, _failure_note, run_plan,
)

LONG_SERVICE = "launchforge-abdul-moiz-608-testing-repo"
RESOURCES = {
    "app_slug": "abdul-moiz-608-testing-repo",
    "service_name": LONG_SERVICE,
    "container_name": LONG_SERVICE + "-app",
    "image_name": LONG_SERVICE + ":bd0e5f55527f",
    "app_port": 8000,
    "host_port": 18080,
    "deployment_path": "/opt/launchforge/abdul-moiz-608-testing-repo",
    "release_directory": "/opt/launchforge/abdul-moiz-608-testing-repo/releases/bd0e5f55527f",
    "current_symlink": "/opt/launchforge/abdul-moiz-608-testing-repo/current",
    "env_file_path": "/opt/launchforge/abdul-moiz-608-testing-repo/shared/.env",
    "networks": [], "volumes": [],
    "reverse_proxy_host": "abdul-moiz-608-testing-repo.apps.local",
    "health_check_path": "/",
}
PLAN = {
    "strategy": {"strategy": "NATIVE"},
    "detection": {"runtime": "python", "framework": "fastapi"},
    "resources": RESOURCES,
    "artifacts": [],
    "steps": [{
        "id": "PROVISION_RESOURCES", "title": "Provision assigned resources",
        "timeout_seconds": 120, "risk": "LOW",
    }],
}


def test_system_identity_fits_linux_username_limit():
    identity = system_identity(LONG_SERVICE)
    assert len(identity) <= 32
    assert identity == system_identity(LONG_SERVICE)  # deterministic
    assert system_identity("launchforge-demo") == "launchforge-demo"
    # Distinct long names do not collide after truncation.
    other = system_identity("launchforge-abdul-moiz-608-testing-repo-2")
    assert other != identity and len(other) <= 32


def test_assign_resources_records_short_service_user():
    from app.deployment_models import DeploymentStrategy

    assignment = assign_resources(
        "https://github.com/Abdul-Moiz-608/testing-repo",
        {"runtime": "python", "framework": "fastapi"},
        DeploymentStrategy.NATIVE,
        commit_sha="bd0e5f55527f" + "0" * 28,
    )
    assert len(assignment.service_name) > 32
    assert assignment.service_user == system_identity(assignment.service_name)
    assert len(assignment.service_user) <= 32


def test_provision_command_uses_short_identity_and_is_idempotent():
    ctx = StepContext(PLAN)
    command = _builder_for("PROVISION_RESOURCES", "NATIVE")(ctx)
    identity = system_identity(LONG_SERVICE)
    assert f"groupadd --system {identity}" in command
    assert f"useradd --system" in command and f"--gid {identity}" in command
    # The 39-char name must never reach groupadd/useradd/chown.
    assert f"groupadd --system {LONG_SERVICE}" not in command
    assert f"chown -R {LONG_SERVICE}" not in command
    # Idempotent guards + specific failure messages, no bare exit codes.
    assert f"getent group {identity}" in command
    assert f"id -u {identity}" in command
    assert "could not create the system group" in command
    assert "could not create the system user" in command
    # Own-service port reuse; unknown binder blocks with a reason.
    assert "systemctl is-active --quiet" in command
    assert "already bound by another process" in command
    # ufw absent/inactive never fails the step.
    assert "ufw allow 18080/tcp >/dev/null 2>&1 || true" in command
    # Valid shell.
    assert subprocess.run(["bash", "-n"], input=command, text=True).returncode == 0


def test_old_plan_without_service_user_derives_identity():
    ctx = StepContext(PLAN)  # RESOURCES has no service_user (pre-fix plan)
    assert ctx.service_user == system_identity(LONG_SERVICE)


def test_unit_install_rewrites_user_group_to_identity():
    ctx = StepContext(PLAN)
    command = _builder_for("INSTALL_SERVICE_UNIT", "NATIVE")(ctx)
    identity = system_identity(LONG_SERVICE)
    assert f"s/^User=.*/User={identity}/" in command
    assert f"s/^Group=.*/Group={identity}/" in command
    assert subprocess.run(["bash", "-n"], input=command, text=True).returncode == 0


def test_service_start_restarts_existing_service():
    ctx = StepContext(PLAN)
    command = _builder_for("START_SERVICE", "NATIVE")(ctx)
    assert "systemctl restart" in command
    assert "enable --now" not in command


class FailingSession:
    def __init__(self, code, stderr):
        self.code, self.stderr = code, stderr
        self.commands = []
        self.user = "root"
        self.host_key_fingerprint = "ssh-ed25519 SHA256:fake"
        self.needs_sudo = False

    def run(self, command, timeout=60, privileged=True):
        self.commands.append(command)
        return CommandResult(exit_code=self.code, stdout="", stderr=self.stderr)


def test_step_failure_surfaces_real_reason_not_bare_exit_code():
    session = FailingSession(6, "useradd: group 'launchforge-x' does not exist\n")
    report = run_plan(session, PLAN, {})
    step = report.steps[-1]
    assert step.outcome is StepOutcome.FAILED
    assert "does not exist" in step.note
    assert step.note != "The step exited with code 6."
    assert "system user/group" in step.actionable_failure_reason


def test_failure_note_and_reason_include_last_output_line():
    result = CommandResult(
        exit_code=1, stdout="working...\n",
        stderr="port 18080 is already bound by another process on the server\n",
    )
    assert "already bound by another process" in _failure_note("Provision", result)
    assert "bound by another process" in _actionable_reason("PROVISION_RESOURCES", result)
