"""AI Doctor auto-remediation of capability blockers (mocked SSH/apt).

The reported failure: fresh Ubuntu Linode, python3 present, pip missing ->
deployment blocked at the capability scan.  These tests prove the Doctor now
installs pip/venv automatically, re-scans, and lets the deployment continue
in the same run - and that non-fixable failures still block immediately.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.capability_remediation import scan_and_remediate
from app.capability_scanner import build_checks, scan
from app.execution_models import CheckOutcome
from app.execution_transport import CommandResult

PLAN = {
    "strategy": {"strategy": "NATIVE"},
    "detection": {"runtime": "python", "package_manager": "pip", "port": 8000,
                  "start_cmd": "uvicorn app.main:app"},
    "resources": {"host_port": 30500, "deployment_path": "/opt/launchforge/demo",
                  "release_directory": "/opt/launchforge/demo/releases/abc"},
    "steps": [], "artifacts": [],
}

GOOD = {
    "arch": "x86_64", "ram_mb": "1963", "disk_free_mb": "40000", "cpu_cores": "2",
    "disk_target": "/opt", "release_writable": "yes",
    "python3": "3.12.3", "pip3": "pip 24.0", "venv": "present", "ca_certs": "present",
    "node": "20.11.0", "npm": "10.2.4", "git": "2.43", "systemd": "present",
    "curl": "present", "tar": "present", "pkg": "apt", "listening": "22", "gpu": "",
}
# The exact fresh-Linode state the user hit: no pip, no venv.
FRESH = {**GOOD, "pip3": "", "venv": ""}


class FakeSession:
    """Answers the capability probe from mutable facts; installs flip them."""

    def __init__(self, facts, install_code=0, install_stderr=""):
        self.facts = dict(facts)
        self.install_code = install_code
        self.install_stderr = install_stderr
        self.commands: list[str] = []
        self.installs = 0

    def run(self, command, timeout=60, privileged=True):
        self.commands.append(command)
        if "AI Doctor: installing" in command:
            self.installs += 1
            if self.install_code == 0:
                if "python3-pip" in command:
                    self.facts["pip3"] = "pip 24.0"
                if "python3-venv" in command:
                    self.facts["venv"] = "present"
                if "ca-certificates" in command:
                    self.facts["ca_certs"] = "present"
                if " tar" in command or "install tar" in command:
                    self.facts["tar"] = "present"
                if "curl" in command:
                    self.facts["curl"] = "present"
            return CommandResult(exit_code=self.install_code,
                                 stdout="", stderr=self.install_stderr)
        return CommandResult(
            exit_code=0,
            stdout="\n".join(f"{k}={v}" for k, v in self.facts.items()),
        )


def test_pip_missing_is_marked_auto_fixable():
    checks = build_checks(PLAN, FRESH)
    pip = next(c for c in checks if c.key == "pkgmgr_pip3")
    venv = next(c for c in checks if c.key == "python_venv")
    assert pip.outcome is CheckOutcome.FAIL and pip.auto_fixable
    assert venv.outcome is CheckOutcome.FAIL and venv.auto_fixable


def test_pip_missing_auto_installs_and_deployment_continues():
    session = FakeSession(FRESH)
    events = []
    report = scan_and_remediate(
        session, PLAN, "server-1",
        on_event=lambda kind, msg, level, data: events.append((kind, msg)),
    )
    assert report.passed, report.required_upgrades
    assert session.installs == 1
    install_cmd = next(c for c in session.commands if "AI Doctor: installing" in c)
    assert "python3-pip" in install_cmd and "python3-venv" in install_cmd
    assert "apt-get update" in install_cmd  # via launchforge_apt_update helper
    assert "ensurepip" in install_cmd  # fallback if the pip package is absent
    fixed = {r.key for r in report.remediations if r.outcome == "FIXED"}
    assert {"pkgmgr_pip3", "python_venv"} <= fixed
    kinds = [kind for kind, _ in events]
    assert "capability.remediation.start" in kinds
    assert any("AI Doctor" in msg and "installing automatically" in msg for _, msg in events)


def test_install_failure_blocks_with_reason_and_is_bounded():
    session = FakeSession(FRESH, install_code=100,
                          install_stderr="E: Unable to locate package python3-pip")
    report = scan_and_remediate(session, PLAN, "server-1")
    assert not report.passed
    assert session.installs == 2  # bounded rounds, no infinite loop
    assert any("AI Doctor tried" in upgrade for upgrade in report.required_upgrades)
    assert any("Unable to locate" in upgrade for upgrade in report.required_upgrades)
    assert all(r.outcome != "FIXED" for r in report.remediations)


def test_non_fixable_requirement_blocks_without_installing():
    session = FakeSession({**GOOD, "ram_mb": "128"})
    report = scan_and_remediate(session, PLAN, "server-1")
    assert not report.passed
    assert session.installs == 0
    assert any("RAM" in upgrade for upgrade in report.required_upgrades)


def test_occupied_port_is_never_auto_fixed():
    # Killing an unknown process on the user's server is not a known-safe fix.
    session = FakeSession({**GOOD, "listening": "22,30500"})
    report = scan_and_remediate(session, PLAN, "server-1")
    assert not report.passed
    assert session.installs == 0


def test_mixed_fixable_and_hardware_failure_fixes_then_blocks():
    session = FakeSession({**FRESH, "disk_free_mb": "50"})
    report = scan_and_remediate(session, PLAN, "server-1")
    assert not report.passed
    assert session.installs == 1  # pip fixed even though disk still blocks
    assert any(r.key == "pkgmgr_pip3" and r.outcome == "FIXED" for r in report.remediations)
    assert any("disk" in upgrade.lower() for upgrade in report.required_upgrades)


def test_healthy_server_installs_nothing():
    session = FakeSession(GOOD)
    report = scan_and_remediate(session, PLAN, "server-1")
    assert report.passed and session.installs == 0 and not report.remediations


def test_no_package_manager_means_not_fixable():
    checks = build_checks(PLAN, {**FRESH, "pkg": ""})
    pip = next(c for c in checks if c.key == "pkgmgr_pip3")
    assert pip.outcome is CheckOutcome.FAIL and not pip.auto_fixable


def test_scan_itself_stays_read_only():
    session = FakeSession(FRESH)
    report = scan(session, PLAN, "server-1")
    assert not report.passed
    assert session.installs == 0
    assert not any("apt-get install" in c for c in session.commands)


def test_python_runtime_verify_requires_pip_and_venv():
    from app.runtime_matrix import spec_for
    verify = spec_for("python").verify
    assert "python3 -m pip" in verify and "venv" in verify
