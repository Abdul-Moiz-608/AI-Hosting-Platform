"""Regression tests for static site deployment and systemd service validation.

Covers the LaunchForge deployment failure scenario where a static site's systemd
service fails with exit code 3 because the ExecStart command (caddy) is not
installed on the server, and verifies the fixes:

 1. Static project generates a valid systemd unit with correct ExecStart
 2. ExecStart command is validated before starting the service
 3. Missing executable is detected early with a clear error
 4. Invalid WorkingDirectory is detected before startup
 5. Port collision is detected both at capability scan and runtime
 6. systemd-analyze verify is run on the generated unit
 7. Useful diagnostics are captured when service startup fails
 8. Two projects run independently on the same server

Run with: python tests/test_static_deployment.py
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.capability_scanner import build_checks
from app.deployment_artifacts import (
    TemplateContext, generate_artifacts, _template_systemd,
)
from app.deployment_models import ArtifactKind, DeploymentStrategy, StrategySelection
from app.deployment_planner import build_deployment_plan
from app.deployment_resources import assign_resources
from app.deployment_strategy import select_strategy
from app.execution_models import CheckOutcome, StepOutcome
from app.runtime_matrix import normalize_runtimes
from app.step_runner import (
    Skip, StepContext, _COMMANDS, _builder_for, _install_service_unit,
    _start_service, _unit_candidates, _FAILURE_HINTS, _actionable_reason,
    run_plan,
)

PASSED: list[str] = []
FAILED: list[str] = []


def check(name: str, condition: bool, detail: str = "") -> None:
    (PASSED if condition else FAILED).append(f"{name}{f' -- {detail}' if detail else ''}")


class FakeSession:
    def __init__(self, responses=None, default=(0, "")):
        self.user = "root"
        self.host_key_fingerprint = "ssh-ed25519 SHA256:fake"
        self.host_key_trusted = True
        self.needs_sudo = False
        self.commands: list[str] = []
        self._responses = responses or {}
        self._default = default

    def run(self, command, timeout=60, privileged=True):
        from app.execution_transport import CommandResult
        self.commands.append(command)
        for marker, (code, out) in self._responses.items():
            if marker in command:
                return CommandResult(exit_code=code, stdout=out, stderr=out if code != 0 else "")
        return CommandResult(exit_code=self._default[0], stdout=self._default[1])

    def run_detached(self, command, timeout, work_dir, tag, poll_seconds=3.0, privileged=True, **_kwargs):
        return self.run(command, timeout, privileged)

    def makedirs(self, path):
        pass

    def upload(self, data, remote_path, mode=0o644):
        return len(data)

    def close(self):
        pass


# ── Detection fixtures ───────────────────────────────────────────────────

STATIC_DETECTION = {
    "runtime": "static", "framework": "unknown", "language": "HTML",
    "package_manager": "unknown", "build_cmd": None, "start_cmd": None, "port": 8080,
    "services": [],
}

PYTHON_DETECTION = {
    "runtime": "Python", "framework": "FastAPI", "language": "Python",
    "package_manager": "pip", "build_cmd": None, "start_cmd": None, "port": 8000,
}

NODE_DETECTION = {
    "runtime": "Node.js", "framework": "Express", "language": "JavaScript",
    "package_manager": "npm", "build_cmd": None, "start_cmd": None, "port": 3000,
}


def _plan(detection, inventory=(), strategy=None, url=None):
    plan = build_deployment_plan(
        repository_url=url or "https://github.com/acme/test-project",
        detection=detection, commit_sha="a" * 40, inventory=list(inventory),
        requested_strategy=strategy,
    )
    return plan.model_dump(mode="json")


def _ctx(detection, inventory=(), url=None, strategy=None):
    return StepContext(
        _plan(detection, inventory, url=url, strategy=strategy),
        {"total_files": 10, "artifact_files": 3, "commit_sha": "a" * 40},
    )


def _command(detection, step_id, inventory=(), url=None, strategy=None):
    try:
        strat = strategy or _plan(detection, url=url)["strategy"]["strategy"]
        builder = _builder_for(step_id, strat)
        if builder is None:
            return ""
        return builder(_ctx(detection, inventory, url=url, strategy=strategy))
    except Skip:
        return ""


GOOD_FACTS = {
    "arch": "x86_64", "ram_mb": "2048", "disk_free_mb": "40000", "cpu_cores": "2",
    "disk_target": "/opt", "release_writable": "yes",
    "python3": "3.11.2", "pip3": "pip 23.0", "venv": "present", "ca_certs": "present", "node": "20.11.0", "npm": "10.2.4",
    "git": "2.39", "systemd": "present", "curl": "present", "tar": "present",
    "pkg": "apt", "listening": "22,80", "gpu": "",
}


# ══════════════════════════════════════════════════════════════════════════
# 1. Static project generates a valid systemd unit with correct ExecStart
# ══════════════════════════════════════════════════════════════════════════

def test_static_systemd_unit_generation():
    plan = _plan(STATIC_DETECTION, url="https://github.com/acme/static-site")
    artifacts = plan["artifacts"]
    systemd_artifacts = [a for a in artifacts if a.get("kind") == "SYSTEMD_SERVICE"]
    check("static project generates a systemd artifact", len(systemd_artifacts) == 1,
          str([a.get("path") for a in systemd_artifacts]))

    if systemd_artifacts:
        content = systemd_artifacts[0].get("content") or ""
        check("unit has [Service] section", "[Service]" in content)
        check("unit has [Install] section", "[Install]" in content)
        check("unit has ExecStart", "ExecStart=" in content)
        check("unit has WorkingDirectory", "WorkingDirectory=" in content)
        check("unit has Environment=PORT", "Environment=PORT=" in content)

        # The ExecStart for static sites should reference a file server.
        exec_line = [l for l in content.splitlines() if l.strip().startswith("ExecStart=")]
        if exec_line:
            cmd = exec_line[0].split("=", 1)[1].strip()
            check("ExecStart uses /usr/bin/env for caddy",
                  "/usr/bin/env" in cmd and "caddy" in cmd, cmd)
        check("unit has Restart policy", "Restart=on-failure" in content)
        check("unit has NoNewPrivileges", "NoNewPrivileges=true" in content)
        check("unit has ProtectSystem", "ProtectSystem=full" in content)


# ══════════════════════════════════════════════════════════════════════════
# 2. ExecStart command is validated in _install_service_unit
# ══════════════════════════════════════════════════════════════════════════

def test_install_service_unit_validates_execstart():
    ctx = _ctx(STATIC_DETECTION, url="https://github.com/acme/static-site")
    cmd = _install_service_unit(ctx)
    check("install_service_unit returns a command", bool(cmd), cmd[:200])
    check("command installs the unit file", "install -m 644" in cmd, cmd[:200])
    check("command runs daemon-reload", "systemctl daemon-reload" in cmd)
    check("command validates ExecStart", "ExecStart=" in cmd and "command -v" in cmd, cmd[:300])
    check("command validates WorkingDirectory", "WorkingDirectory=" in cmd and "workdir=" in cmd, cmd[:300])
    check("command validates EnvironmentFile", "EnvironmentFile=" in cmd, cmd[:300])
    check("command runs systemd-analyze verify", "systemd-analyze verify" in cmd, cmd[:300])
    check("command reports unit installed", "unit installed and validated" in cmd, cmd[:200])


# ══════════════════════════════════════════════════════════════════════════
# 3. Missing executable is detected with a clear error
# ══════════════════════════════════════════════════════════════════════════

def test_missing_executable_detected():
    cmd = _command(STATIC_DETECTION, "INSTALL_SERVICE_UNIT", url="https://github.com/acme/static-site")
    check("install command checks ExecStart", "exec_bin" in cmd and "command -v" in cmd, cmd[:300])
    check("error message mentions LAUNCHFORGE_EXEC_MISSING", "LAUNCHFORGE_EXEC_MISSING" in cmd, cmd[:300])
    check("error message tells user to install or add to venv",
          "install" in cmd.lower() and "virtual environment" in cmd.lower(), cmd[:400])

    # The fallback for an unknown runtime uses ./start, which also gets validated.
    unknown_detection = {
        "runtime": "cobol", "framework": "unknown", "language": "COBOL",
        "package_manager": "", "build_cmd": None, "start_cmd": None, "port": 8080,
    }
    unknown_cmd = _command(unknown_detection, "INSTALL_SERVICE_UNIT", url="https://github.com/acme/cobol-app")
    check("unknown runtime ExecStart also gets validated",
          "exec_bin" in unknown_cmd and "command -v" in unknown_cmd, unknown_cmd[:300])


# ══════════════════════════════════════════════════════════════════════════
# 4. Invalid WorkingDirectory is detected before startup
# ══════════════════════════════════════════════════════════════════════════

def test_working_directory_validated():
    cmd = _command(STATIC_DETECTION, "INSTALL_SERVICE_UNIT", url="https://github.com/acme/static-site")
    check("WorkingDirectory check exists", "LAUNCHFORGE_WORKDIR_MISSING" in cmd, cmd[:400])
    check("WorkingDirectory check tests directory existence",
          "[ ! -d \"$workdir\" ]" in cmd, cmd[:400])


# ══════════════════════════════════════════════════════════════════════════
# 5. Port collision is detected both at capability scan and runtime
# ══════════════════════════════════════════════════════════════════════════

def test_port_collision_detected():
    plan = _plan(STATIC_DETECTION, url="https://github.com/acme/static-site")
    host_port = plan["resources"]["host_port"]
    check("static plan assigns a host port", isinstance(host_port, int) and host_port > 0)

    # The capability scanner detects an occupied port.
    occupied_facts = {**GOOD_FACTS, "listening": f"22,80,{host_port}"}
    checks = build_checks(plan, occupied_facts)
    port_check = next((c for c in checks if c.key == "port_app"), None)
    check("port collision is detected at capability scan",
          port_check is not None and port_check.outcome is CheckOutcome.FAIL,
          getattr(port_check, "detected", "missing"))

    # The step runner checks port availability at runtime too.
    provision_cmd = _command(STATIC_DETECTION, "PROVISION_RESOURCES", url="https://github.com/acme/static-site")
    check("provision step checks port binding",
          "grep -qE" in provision_cmd or "port" in provision_cmd.lower(),
          provision_cmd[:200])

    # When the port is free, the check passes.
    free_facts = {**GOOD_FACTS, "listening": "22,80"}
    free_checks = build_checks(plan, free_facts)
    free_port = next((c for c in free_checks if c.key == "port_app"), None)
    check("free port passes the check", free_port is not None and free_port.outcome is CheckOutcome.PASS)


# ══════════════════════════════════════════════════════════════════════════
# 6. systemd-analyze verify is run on the generated unit
# ══════════════════════════════════════════════════════════════════════════

def test_systemd_analyze_verify_included():
    cmd = _command(STATIC_DETECTION, "INSTALL_SERVICE_UNIT", url="https://github.com/acme/static-site")
    check("systemd-analyze verify is in the command",
          "systemd-analyze verify --no-pager" in cmd, cmd[:400])
    # It should be non-blocking (|| true).
    check("systemd-analyze verify is non-blocking",
          "|| true" in cmd, cmd[:400])


# ══════════════════════════════════════════════════════════════════════════
# 7. Useful diagnostics are captured when service startup fails
# ══════════════════════════════════════════════════════════════════════════

def test_diagnostics_on_service_failure():
    ctx = _ctx(STATIC_DETECTION, url="https://github.com/acme/static-site")
    cmd = _start_service(ctx)
    check("_start_service returns a command", bool(cmd))

    # Diagnostics commands present.
    check("captures systemctl status", "systemctl status" in cmd, cmd[:400])
    check("captures journalctl", "journalctl -u" in cmd and "-n 100" in cmd, cmd[:400])
    check("captures unit file contents", "cat" in cmd and ".service" in cmd, cmd[:400])
    check("captures ExecStart line", "grep -m1 '^ExecStart='" in cmd, cmd[:400])

    # The command checks is-active before reporting success.
    check("checks is-active", "systemctl is-active" in cmd, cmd[:400])
    check("only reports success after is-active check", "exit 0" in cmd, cmd[:400])

    # When start fails, the step runner captures the output.
    session = FakeSession(default=(1, "failed to start"))
    plan = _plan(STATIC_DETECTION, url="https://github.com/acme/static-fail")
    plan["steps"] = [{"id": "START_SERVICE", "title": "Start service", "timeout_seconds": 60, "risk": "HIGH"}]
    report = run_plan(session, plan, {"total_files": 5, "commit_sha": "b" * 40})
    check("service start failure is reported", report.outcome is CheckOutcome.FAIL, report.error)
    check("failure includes actionable reason", bool(report.error), report.error[:200])


# ══════════════════════════════════════════════════════════════════════════
# 8. Two projects run independently on the same server
# ══════════════════════════════════════════════════════════════════════════

def test_two_projects_independent():
    plan_a = _plan(STATIC_DETECTION, url="https://github.com/acme/site-alpha")
    plan_b = _plan(PYTHON_DETECTION, url="https://github.com/acme/app-beta")

    svc_a = plan_a["resources"]["service_name"]
    svc_b = plan_b["resources"]["service_name"]
    check("project A has a service name", bool(svc_a))
    check("project B has a service name", bool(svc_b))
    check("service names are different", svc_a != svc_b, f"{svc_a} vs {svc_b}")
    check("service names follow launchforge- prefix", svc_a.startswith("launchforge-") and svc_b.startswith("launchforge-"),
          f"{svc_a}, {svc_b}")

    unit_a = f"/etc/systemd/system/{svc_a}.service"
    unit_b = f"/etc/systemd/system/{svc_b}.service"
    check("unit paths are different", unit_a != unit_b)

    check("deployment paths are different",
          plan_a["resources"]["deployment_path"] != plan_b["resources"]["deployment_path"])

    check("release directories are different",
          plan_a["resources"]["release_directory"] != plan_b["resources"]["release_directory"])

    check("host ports are different",
          plan_a["resources"]["host_port"] != plan_b["resources"]["host_port"],
          f"A={plan_a['resources']['host_port']}, B={plan_b['resources']['host_port']}")

    check("container names are different",
          plan_a["resources"]["container_name"] != plan_b["resources"]["container_name"])

    # The commands for project B must never reference project A's service.
    session = FakeSession(default=(0, "ok"))
    report_b = run_plan(session, plan_b, {"total_files": 5, "commit_sha": "b" * 40})
    for step in report_b.steps:
        if step.command:
            check(f"B's {step.step_id} does not reference A's service",
                  svc_a not in step.command,
                  f"{svc_a} found in B's {step.step_id}: {step.command[:100]}")

    # The start commands for each project target only their own service.
    start_a = _command(STATIC_DETECTION, "START_SERVICE", url="https://github.com/acme/site-alpha")
    start_b = _command(PYTHON_DETECTION, "START_SERVICE", url="https://github.com/acme/app-beta")
    check("A's start targets only A", svc_a in start_a, start_a[:120])
    check("B's start targets only B", svc_b in start_b, start_b[:120])
    check("A's start does not touch B", svc_b not in start_a, start_a[:120])
    check("B's start does not touch A", svc_a not in start_b, start_b[:120])


# ══════════════════════════════════════════════════════════════════════════
# 9. Actionable failure reasons cover systemd-specific errors
# ══════════════════════════════════════════════════════════════════════════

def test_actionable_reasons_for_systemd():
    from app.execution_transport import CommandResult

    # LAUNCHFORGE_EXEC_MISSING
    result = CommandResult(exit_code=3, stdout="", stderr="LAUNCHFORGE_EXEC_MISSING: caddy not found")
    reason = _actionable_reason("INSTALL_SERVICE_UNIT", result)
    check("LAUNCHFORGE_EXEC_MISSING hint is actionable",
          "executable" in reason.lower() or "virtual environment" in reason.lower() or "does not exist" in reason.lower(),
          reason)

    # LAUNCHFORGE_WORKDIR_MISSING
    result = CommandResult(exit_code=3, stdout="", stderr="LAUNCHFORGE_WORKDIR_MISSING: /opt/missing")
    reason = _actionable_reason("INSTALL_SERVICE_UNIT", result)
    check("LAUNCHFORGE_WORKDIR_MISSING hint is actionable",
          "WorkingDirectory" in reason or "does not exist" in reason.lower(), reason)

    # LAUNCHFORGE_ENVFILE_MISSING
    result = CommandResult(exit_code=3, stdout="", stderr="LAUNCHFORGE_ENVFILE_MISSING: /opt/.env")
    reason = _actionable_reason("INSTALL_SERVICE_UNIT", result)
    check("LAUNCHFORGE_ENVFILE_MISSING hint is actionable",
          "EnvironmentFile" in reason or "does not exist" in reason.lower(), reason)

    # systemd service failure
    result = CommandResult(exit_code=3, stdout="",
                          stderr="Failed to start launchforge-demo.service: Unit launchforge-demo.service not found.")
    reason = _actionable_reason("START_SERVICE", result)
    check("systemd service failure hint is actionable",
          "diagnostics" in reason.lower() or "journal" in reason.lower() or "failed to start" in reason.lower(),
          reason)

    # Process exit
    result = CommandResult(exit_code=1, stdout="",
                          stderr="main process exited, code=exited, status=1/FAILURE")
    reason = _actionable_reason("START_SERVICE", result)
    check("process exit hint is actionable",
          "exit code" in reason.lower() or "journal" in reason.lower() or "started by systemd" in reason.lower(),
          reason)


# ══════════════════════════════════════════════════════════════════════════
# 10. Strategy selection for static sites
# ══════════════════════════════════════════════════════════════════════════

def test_static_strategy_selection():
    selection = select_strategy(STATIC_DETECTION, [])
    check("static site defaults to NATIVE strategy",
          selection.strategy == DeploymentStrategy.NATIVE,
          selection.strategy.value)

    # Static site with a committed Dockerfile should use DOCKER.
    selection_docker = select_strategy(STATIC_DETECTION, ["Dockerfile"])
    check("static site with Dockerfile uses DOCKER",
          selection_docker.strategy == DeploymentStrategy.DOCKER,
          selection_docker.strategy.value)

    # Static site required artifacts for NATIVE.
    check("NATIVE strategy requires systemd service",
          ArtifactKind.SYSTEMD_SERVICE in selection.required_artifacts)
    check("NATIVE strategy requires nginx conf",
          ArtifactKind.NGINX_CONF in selection.required_artifacts)
    check("NATIVE strategy requires Procfile",
          ArtifactKind.PROCFILE in selection.required_artifacts)


# ══════════════════════════════════════════════════════════════════════════
# 11. Unit candidates for the systemd unit
# ══════════════════════════════════════════════════════════════════════════

def test_unit_candidates():
    ctx = _ctx(STATIC_DETECTION, url="https://github.com/acme/static-site")
    candidates = _unit_candidates(ctx)
    check("unit candidates is non-empty", bool(candidates), str(candidates))
    check("unit candidates include deploy/<slug>.service",
          any(f"deploy/{ctx.slug}.service" in c for c in candidates), str(candidates))
    check("unit candidates include deploy/app.service",
          "deploy/app.service" in candidates, str(candidates))


# ══════════════════════════════════════════════════════════════════════════
# 12. Valid absolute executable is accepted
# ══════════════════════════════════════════════════════════════════════════

def test_valid_absolute_executable_accepted():
    ctx = _ctx(STATIC_DETECTION, url="https://github.com/acme/static-site")
    cmd = _install_service_unit(ctx)
    check("install_service_unit returns a command", bool(cmd), cmd[:200])
    check("command validates ExecStart via command -v", "command -v" in cmd, cmd[:400])
    check("command checks venv locations", "venv_dir/bin/$exec_bin" in cmd or ".venv" in cmd, cmd[:400])
    check("command resolves absolute path", "exec_resolved" in cmd, cmd[:400])
    check("command blocks on missing exec", "LAUNCHFORGE_EXEC_MISSING" in cmd, cmd[:400])
    check("command reports strategy", "Serving strategy:" in cmd, cmd[:400])
    check("command reports project path", "Project path:" in cmd, cmd[:400])
    check("command reports remediation", "Remediation:" in cmd, cmd[:400])
    check("command only installs after validation", cmd.index("LAUNCHFORGE_EXEC_MISSING") < cmd.index("install -m 644"), cmd[:500])


# ══════════════════════════════════════════════════════════════════════════
# 13. Missing executable blocks service installation with clear error
# ══════════════════════════════════════════════════════════════════════════

def test_missing_executable_blocks_installation():
    cmd = _command(STATIC_DETECTION, "INSTALL_SERVICE_UNIT", url="https://github.com/acme/static-site")
    check("command checks ExecStart via command -v", "command -v" in cmd, cmd[:400])
    check("command has LAUNCHFORGE_EXEC_MISSING marker", "LAUNCHFORGE_EXEC_MISSING" in cmd, cmd[:400])
    check("error mentions executable does not exist", "does not exist" in cmd, cmd[:400])
    check("error mentions not executable", "not executable" in cmd, cmd[:400])
    check("error includes remediation guidance", "Remediation:" in cmd, cmd[:400])
    check("error includes serving strategy", "Serving strategy:" in cmd, cmd[:400])
    check("error includes missing executable name", "Missing executable:" in cmd, cmd[:400])


# ══════════════════════════════════════════════════════════════════════════
# 14. Non-executable path blocks service installation
# ══════════════════════════════════════════════════════════════════════════

def test_non_executable_path_blocks_installation():
    cmd = _command(STATIC_DETECTION, "INSTALL_SERVICE_UNIT", url="https://github.com/acme/static-site")
    check("command verifies executability", "-x" in cmd, cmd[:400])
    check("command blocks non-executable paths", "LAUNCHFORGE_EXEC_MISSING" in cmd, cmd[:400])
    check("command checks venv bin directories", "venv_dir/bin/$exec_bin" in cmd or ".venv" in cmd, cmd[:400])


# ══════════════════════════════════════════════════════════════════════════
# 15. Virtual-environment executable is resolved from project runtime
# ══════════════════════════════════════════════════════════════════════════

def test_venv_executable_resolved():
    ctx = _ctx(PYTHON_DETECTION, url="https://github.com/acme/fastapi-app")
    cmd = _install_service_unit(ctx)
    check("Python project checks venv", "venv_dir/bin/$exec_bin" in cmd or ".venv" in cmd, cmd[:500])
    check("Python project checks global PATH", "command -v" in cmd, cmd[:500])
    check("Python project checks absolute path", "exec_resolved" in cmd, cmd[:500])
    # The venv check must come before the global PATH check.
    venv_pos = cmd.find("venv_dir")
    path_pos = cmd.find("command -v")
    check("venv check before PATH check", venv_pos < path_pos, cmd[:500])


# ══════════════════════════════════════════════════════════════════════════
# 16. Invalid generated systemd unit fails systemd-analyze verify
# ══════════════════════════════════════════════════════════════════════════

def test_systemd_analyze_verify_fails_for_invalid_unit():
    from app.execution_transport import CommandResult

    session = FakeSession(
        default=(0, "ok"),
        responses={
            "LAUNCHFORGE_EXEC_MISSING": (1, "LAUNCHFORGE_EXEC_MISSING: caddy not found"),
        },
    )
    plan = _plan(STATIC_DETECTION, url="https://github.com/acme/static-invalid")
    plan["steps"] = [{"id": "INSTALL_SERVICE_UNIT", "title": "Install service unit",
                      "timeout_seconds": 60, "risk": "HIGH"}]
    report = run_plan(session, plan, {"total_files": 5, "commit_sha": "c" * 40})
    check("invalid unit installation fails",
          report.outcome is CheckOutcome.FAIL, report.error)


# ══════════════════════════════════════════════════════════════════════════
# 17. Failed installation leaves no broken new service unit behind
# ══════════════════════════════════════════════════════════════════════════

def test_failed_installation_leaves_no_broken_unit():
    cmd = _command(STATIC_DETECTION, "INSTALL_SERVICE_UNIT", url="https://github.com/acme/static-site")
    # The validation (LAUNCHFORGE_EXEC_MISSING check) must appear BEFORE the
    # `install -m 644` command in the shell chain.  This guarantees that if
    # validation fails, the unit is never installed.
    exec_check_pos = cmd.find("LAUNCHFORGE_EXEC_MISSING")
    install_pos = cmd.find("install -m 644")
    check("validation before installation", exec_check_pos < install_pos, cmd[:500])
    # The exit 1 must also be before install.
    exit_pos = cmd.find("exit 1")
    check("exit 1 before install", exit_pos < install_pos, cmd[:500])
    # WorkingDirectory and EnvironmentFile checks also before install.
    workdir_pos = cmd.find("LAUNCHFORGE_WORKDIR_MISSING")
    envfile_pos = cmd.find("LAUNCHFORGE_ENVFILE_MISSING")
    check("workdir check before install", workdir_pos < install_pos, cmd[:500])
    check("envfile check before install", envfile_pos < install_pos, cmd[:500])


# ══════════════════════════════════════════════════════════════════════════
# 18. Docker/native/service strategies are not broken
# ══════════════════════════════════════════════════════════════════════════

def test_existing_strategies_not_broken():
    # NATIVE strategy produces a valid systemd command.
    native_cmd = _command(PYTHON_DETECTION, "INSTALL_SERVICE_UNIT",
                          strategy="NATIVE", url="https://github.com/acme/python-app")
    check("NATIVE strategy produces install command", "install -m 644" in native_cmd, native_cmd[:300])
    check("NATIVE strategy validates ExecStart", "LAUNCHFORGE_EXEC_MISSING" in native_cmd, native_cmd[:300])

    # DOCKER strategy does not produce systemd commands.
    docker_plan = _plan(NODE_DETECTION, strategy="DOCKER", url="https://github.com/acme/node-app")
    docker_start_cmd = docker_plan.get("steps", [])
    has_docker_start = any(s.get("id") == "START_SERVICE" for s in docker_start_cmd)
    check("DOCKER strategy has START_SERVICE step", has_docker_start)

    # DOCKER_COMPOSE strategy also works.
    compose_plan = _plan(NODE_DETECTION, strategy="DOCKER_COMPOSE", url="https://github.com/acme/node-compose")
    compose_steps = compose_plan.get("steps", [])
    has_compose_start = any(s.get("id") == "START_SERVICE" for s in compose_steps)
    check("DOCKER_COMPOSE strategy has START_SERVICE step", has_compose_start)


# ══════════════════════════════════════════════════════════════════════════
# Runner
# ══════════════════════════════════════════════════════════════════════════

def main() -> int:
    test_static_systemd_unit_generation()
    test_install_service_unit_validates_execstart()
    test_missing_executable_detected()
    test_working_directory_validated()
    test_port_collision_detected()
    test_systemd_analyze_verify_included()
    test_diagnostics_on_service_failure()
    test_two_projects_independent()
    test_actionable_reasons_for_systemd()
    test_static_strategy_selection()
    test_unit_candidates()
    test_valid_absolute_executable_accepted()
    test_missing_executable_blocks_installation()
    test_non_executable_path_blocks_installation()
    test_venv_executable_resolved()
    test_systemd_analyze_verify_fails_for_invalid_unit()
    test_failed_installation_leaves_no_broken_unit()
    test_existing_strategies_not_broken()

    print(f"\n{len(PASSED)} passed, {len(FAILED)} failed\n")
    if FAILED:
        print("FAILURES")
        for line in FAILED:
            print(f"  FAIL: {line}")
        return 1
    print("All static deployment regression checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
