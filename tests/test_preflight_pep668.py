"""Preflight PEP 668 regression tests.

Real failure (user's Linode, Ubuntu 24.04): capability scan passed, project
transferred, then preflight blocked with "The transferred project has
errors ... externally-managed-environment" because dependency resolution
ran pip against the PEP 668 system Python. These tests pin the fix:
resolution runs inside an isolated venv, environment failures classify as
infrastructure (Doctor repair + bounded retry), and only genuine resolver
conflicts are project errors.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.capability_remediation import repair_validation_environment
from app.execution_models import CheckOutcome
from app.execution_transport import CommandResult
from app.project_validation import classify_failure, validate_project

PLAN = {
    "strategy": {"strategy": "NATIVE"},
    "detection": {"runtime": "python", "package_manager": "pip", "port": 8000,
                  "start_cmd": "uvicorn app.main:app", "env_vars_required": []},
    "resources": {"release_directory": "/opt/launchforge/demo/releases/abc123",
                  "env_file_path": "/opt/launchforge/demo/shared/.env",
                  "deployment_path": "/opt/launchforge/demo"},
    "steps": [], "artifacts": [],
}


class FakeSession:
    """Scripted SSH session: responses matched by command substring, in order."""

    def __init__(self, script=None, default=(0, "")):
        self.commands: list[str] = []
        self._script = list(script or [])  # [(marker, [(code, out), ...]), ...]
        self._default = default

    def run(self, command, timeout=60, privileged=True):
        self.commands.append(command)
        for marker, answers in self._script:
            if marker in command and answers:
                code, out = answers.pop(0) if len(answers) > 1 else answers[0]
                return CommandResult(exit_code=code, stdout=out)
        return CommandResult(exit_code=self._default[0], stdout=self._default[1])


def _deps_check(report):
    return next(c for c in report.checks if c.key == "python_deps")


def test_resolution_runs_in_isolated_venv_never_system_pip():
    session = FakeSession()
    report = validate_project(session, PLAN)
    assert report.passed
    deps_cmd = next(c for c in session.commands if "pip install --dry-run" in c)
    assert "python3 -m venv" in deps_cmd
    assert 'venv/bin/python" -m pip install --dry-run' in deps_cmd
    assert "python3 -m pip install" not in deps_cmd
    assert "--break-system-packages" not in deps_cmd
    assert "mktemp -d" in deps_cmd and "trap" in deps_cmd  # throwaway, cleaned up


def test_externally_managed_is_infrastructure_not_project_error():
    session = FakeSession(script=[
        ("pip install --dry-run", [(1, "error: externally-managed-environment\n"
                                       "This environment is externally managed")]),
    ])
    report = validate_project(session, PLAN)
    check = _deps_check(report)
    assert check.outcome is CheckOutcome.FAIL
    assert check.category == "infrastructure"
    assert report.infrastructure_failures and not report.project_failures
    assert "server environment" in check.detail


def test_venv_creation_failure_is_infrastructure():
    session = FakeSession(script=[
        ("pip install --dry-run", [(97, "ensurepip is not available\n"
                                        "launchforge: venv creation failed")]),
    ])
    report = validate_project(session, PLAN)
    check = _deps_check(report)
    assert check.category == "infrastructure"
    assert report.infrastructure_failures


def test_genuine_resolver_conflict_is_project_error():
    session = FakeSession(script=[
        ("pip install --dry-run", [(1, "ERROR: ResolutionImpossible: for help visit "
                                       "https://pip.pypa.io\nconflicting dependencies")]),
    ])
    report = validate_project(session, PLAN)
    check = _deps_check(report)
    assert check.outcome is CheckOutcome.FAIL
    assert check.category == "project"
    assert report.project_failures and not report.infrastructure_failures


def test_network_failure_is_infrastructure_even_with_no_matching_distribution():
    out = ("WARNING: Retrying after connection broken by 'NewConnectionError': "
           "Failed to establish a new connection\n"
           "ERROR: Could not find a version that satisfies the requirement flask\n"
           "ERROR: No matching distribution found for flask")
    assert classify_failure(out) == "infrastructure"
    assert classify_failure("ERROR: No matching distribution found for flask==99") == "project"


def test_repair_installs_venv_tooling_for_python_deps():
    session = FakeSession()
    events = []
    attempted = repair_validation_environment(
        session, PLAN, ["python_deps"],
        on_event=lambda kind, msg, level, data: events.append((kind, msg)),
    )
    assert attempted is True
    joined = " ".join(session.commands)
    assert "python3-venv" in joined and "python3-pip" in joined
    assert events and events[0][0] == "validation.remediation.start"
    assert "not your project" in events[0][1]


def test_repair_unknown_check_is_noop():
    session = FakeSession()
    assert repair_validation_environment(session, PLAN, ["migrations"]) is False
    assert session.commands == []


def test_infra_failure_then_repair_then_preflight_passes():
    """The pipeline loop shape: validate -> infra -> repair -> validate -> pass."""
    session = FakeSession(script=[
        ("pip install --dry-run", [
            (97, "launchforge: venv creation failed"),
            (0, ""),
        ]),
    ])
    first = validate_project(session, PLAN)
    assert first.infrastructure_failures and not first.project_failures
    assert repair_validation_environment(
        session, PLAN, [c.key for c in first.infrastructure_failures])
    second = validate_project(session, PLAN)
    assert second.passed
    assert _deps_check(second).outcome is CheckOutcome.PASS
