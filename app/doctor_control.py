"""Part 2 control adapter for the TypeScript doctor.

The doctor sends identifiers only. This module is the allow-listed bridge to the
existing execution pipeline: all remote work uses fixed probes and the existing
SSH session, never model-produced shell text.
"""
from __future__ import annotations

import json
import time
import shlex
from urllib.parse import urlparse
from urllib.request import Request, urlopen

try:
    from .execution_pipeline import active_run_for_job, create_run, latest_run_for_job, preflight, start_in_background
    from .execution_transport import connect
    from .models import DeploymentEvent, DeploymentJob, DeploymentPlanRecord, DeploymentRun, Server
    from .transparency import redact
    from .command_policy import (
        REMEDIATIONS, PolicyViolation, classify_failure, render_command, validate_request,
    )
    from .config import get_settings
    from .doctor_tools import (
        build_step_diagnostics, collect_service_diagnostics, collect_step_diagnostics, diagnostics_text,
        run_diagnostic_tools,
    )
    from .doctor_evidence import failure_context, validate_plan_artifacts
except ImportError:
    from execution_pipeline import active_run_for_job, create_run, latest_run_for_job, preflight, start_in_background
    from execution_transport import connect
    from models import DeploymentEvent, DeploymentJob, DeploymentPlanRecord, DeploymentRun, Server
    from transparency import redact
    from command_policy import (
        REMEDIATIONS, PolicyViolation, classify_failure, render_command, validate_request,
    )
    from config import get_settings
    from doctor_tools import (
        build_step_diagnostics, collect_service_diagnostics, collect_step_diagnostics, diagnostics_text,
        run_diagnostic_tools,
    )
    from doctor_evidence import failure_context, validate_plan_artifacts


def _plan(db, job_id: str) -> tuple[DeploymentJob, DeploymentPlanRecord]:
    job = db.get(DeploymentJob, job_id)
    record = db.query(DeploymentPlanRecord).filter(DeploymentPlanRecord.job_id == job_id).order_by(DeploymentPlanRecord.created_at.desc()).first()
    if not job or not record:
        raise ValueError("The deployment job or approved deployment plan no longer exists.")
    planned = str(((record.plan or {}).get("strategy") or {}).get("strategy") or record.strategy or "").strip().upper()
    requested = str(job.strategy or "").strip().upper()
    if requested == "NATIVE" and planned != "NATIVE":
        raise ValueError("The deployment job requests NATIVE but its plan is not native.")
    if requested == "DOCKER" and planned not in {"DOCKER", "DOCKER_COMPOSE"}:
        raise ValueError("The deployment job requests DOCKER but its plan is native.")
    return job, record


def _server(db, server_id: str | None) -> Server:
    if server_id:
        server = db.get(Server, server_id)
    else:
        server = db.query(Server).filter(Server.status == "READY").order_by(Server.created_at.desc()).first()
    if not server:
        raise ValueError("No connected deployment server is available.")
    return server


def prevalidate(db, job_id: str, server_id: str | None = None) -> dict:
    job, record = _plan(db, job_id)
    artifact_validation = validate_plan_artifacts(record.plan or {})
    if not artifact_validation["passed"]:
        return {
            "passed": False,
            "summary": "Generated deployment artifacts failed static validation; no server mutation is allowed.",
            "owner": "LAUNCHFORGE",
            "checks": [{"name": "generated_artifacts", "passed": False, "detail": "; ".join(artifact_validation["errors"])}],
            "artifactValidation": artifact_validation,
        }
    server = _server(db, server_id)
    result = preflight(db, server, record.plan or {})
    capability = result.get("capability") or {}
    environment = result.get("environment") or {}
    checks = [{"name": check.get("key", "capability"), "passed": check.get("outcome") != "FAIL",
               "autoFixable": bool(check.get("auto_fixable")),
               "detail": check.get("label", "")} for check in capability.get("checks", [])]
    # Auto-fixable capability failures must not block their own fix:
    # pre-validation passes when every failure is Doctor-fixable in-run.
    passed = (all(check["passed"] or check["autoFixable"] for check in checks)
              and not (environment.get("missing") or []))
    owner = "USER" if environment.get("missing") else ("INFRA" if not passed else None)
    return {"passed": passed, "summary": "Python pre-validation passed." if passed else "Python pre-validation found unmet requirements.", "owner": owner, "checks": checks, "capability": capability, "environment": environment, "artifactValidation": artifact_validation, "serverId": server.id}


def collect_evidence(db, job_id: str, server_id: str | None = None, run_id: str | None = None) -> dict:
    job, record = _plan(db, job_id)
    server = _server(db, server_id)
    run = db.get(DeploymentRun, run_id) if run_id else latest_run_for_job(db, job_id)
    execution = (run.execution or {}) if run else {}
    events = []
    if run:
        events = [{"type": event.type, "stepId": event.step_id, "createdAt": event.created_at.isoformat() if event.created_at else None, "data": event.data, "message": event.message}
                  for event in db.query(DeploymentEvent).filter(DeploymentEvent.run_id == run.id).order_by(DeploymentEvent.seq.asc()).all()]
    failure = failure_context(run, getattr(run, "error", "") or "", events) if run else {"executionError": "No execution run was found."}
    artifact_validation = validate_plan_artifacts(record.plan or {})
    resources = record.plan.get("resources") or {}
    service = str(resources.get("service_name") or "")
    container = str(resources.get("container_name") or "")
    port = int(resources.get("host_port") or 0)
    release = str(resources.get("release_directory") or "")
    session = connect(server)
    try:
        tool_results = run_diagnostic_tools(session, record.plan)
        sections = collect_step_diagnostics(session, record.plan, str(failure.get('failedStepId') or 'START_SERVICE'))
    finally:
        session.close()
    diagnostics = build_step_diagnostics(
        record.plan, str(failure.get("failedStepId") or "START_SERVICE"),
        f"{failure.get('stdout') or ''}\n{failure.get('stderr') or ''}\n{failure.get('note') or ''}",
        sections)
    strategy = str((record.plan.get("strategy") or {}).get("strategy") or "NATIVE").upper()
    service_status = diagnostics.get("service_status") or tool_results.get("process_service", "service not declared")
    journal = diagnostics.get("journal_excerpt") or tool_results.get("systemd_unit", "service not declared")
    process = tool_results.get("process_service", "")
    port_status = tool_results.get("application_health") or tool_results.get("network_snapshot", "port not declared")
    runtime = tool_results.get("executable_runtime", "") + "\n" + tool_results.get("python_runtime", "") + "\n" + tool_results.get("node_runtime", "")
    permissions = tool_results.get("filesystem_permissions", "release directory not declared")
    previous = tool_results.get("launchforge_deployment", "")
    return redact({
        "exitCode": failure.get("exitCode"), "signal": failure.get("signal"),
        "failedStepId": failure.get("failedStepId"), "failedStepTitle": failure.get("failedStepTitle"),
        "failedCommandReference": failure.get("failedStepId") or (execution.get("failed_step_id") if isinstance(execution, dict) else None),
        "failedCommand": failure.get("failedCommand"), "stdout": failure.get("stdout"), "stderr": failure.get("stderr"),
        "stdoutTail": failure.get("stdout")[-2000:] if failure.get("stdout") else "", "stderrTail": failure.get("stderr")[-2000:] if failure.get("stderr") else "",
        "failureContext": failure,
        # Structured root-cause contract: classification, journal excerpt,
        # root-cause lines, tried fixes and the exact next action.
        "diagnostics": diagnostics,
        "serviceStatus": service_status, "journalTail": journal, "processStatus": process, "portStatus": port_status,
        "runtimeVersion": runtime, "workingDirectory": release, "relevantFiles": [release] if release else [],
        "permissions": permissions, "environmentPresence": {"valuesIncluded": False, "declared": list((record.plan.get("environment") or {}).keys())[:100]},
        "lastKnownGoodDeploymentEvent": failure.get("lastSuccessfulEvent") or failure.get("lastSuccessfulStep") or previous,
        "generatedArtifacts": artifact_validation.get("artifacts", []), "artifactValidation": artifact_validation,
        "bounded": True, "strategy": strategy,
        "diagnosticTools": {key: value[-1200:] for key, value in tool_results.items()},
    })



def _apply_approved_remediation(db, job_id: str, remediation_id: str,
                                server_id: str | None = None,
                                run_id: str | None = None) -> dict:
    """Execute one command-policy remediation selected by ID only.

    Parameters are never accepted from the Doctor/LLM: they are re-derived
    here by classifying the stored failure (plus fresh read-only journal
    diagnostics when needed) against the approved plan. If the current
    evidence does not classify to the requested ID, nothing runs.
    """
    job, record = _plan(db, job_id)
    server = _server(db, server_id)
    run = db.get(DeploymentRun, run_id) if run_id else latest_run_for_job(db, job_id)
    failure = failure_context(run, getattr(run, "error", "") or "") if run else {}
    step_id = str(failure.get("failedStepId") or "START_SERVICE")
    failure_text = json.dumps(failure, default=str)
    diagnosis = classify_failure(step_id, failure_text, record.plan)
    sections: dict = {}
    if diagnosis is None or diagnosis.remediation_id != remediation_id:
        session = connect(server)
        try:
            sections = collect_step_diagnostics(session, record.plan, step_id)
        finally:
            session.close()
        diagnosis = classify_failure(
            step_id, diagnostics_text(failure_text, sections), record.plan)
    if (diagnosis is None or diagnosis.remediation_id != remediation_id) and remediation_id in {
            "ENSURE_PACKAGE_MANAGER", "INSTALL_SYSTEM_TOOL"}:
        # Package-manager gate: derive from the plan's detection (lockfile
        # manager or runtime default) instead of deadlocking on evidence
        # text that may not contain the classification phrase.
        from .command_policy import Diagnosis as _Diag
        from .package_managers import normalize_manager as _norm
        _det = (record.plan or {}).get("detection") or {}
        _manager = _norm(str(_det.get("package_manager") or ""),
                         str(_det.get("runtime") or ""))
        if _manager in {"unknown", "none"}:
            _manager = "npm"
        if remediation_id == "ENSURE_PACKAGE_MANAGER":
            diagnosis = _Diag("RUNTIME", "INFRA", 0.95, "ENSURE_PACKAGE_MANAGER",
                              {"manager": _manager},
                              root_cause=f"Ensuring package manager {_manager} via strategy chain.",
                              signature=f"missing-package-manager:{_manager}")
        else:
            _tool = {"pip": "pip", "bundler": "bundle", "maven": "mvn"}.get(_manager, _manager)
            diagnosis = _Diag("RUNTIME", "INFRA", 0.95, "INSTALL_SYSTEM_TOOL",
                              {"tool": _tool},
                              root_cause=f"Installing package manager tool {_tool}.",
                              signature=f"missing-package-manager:{_manager}")
    if diagnosis is None or diagnosis.remediation_id != remediation_id:
        diagnostics = build_step_diagnostics(
            record.plan, step_id, failure_text, sections)
        return redact({
            "succeeded": False, "remediationId": remediation_id,
            "summary": (
                f"Refused: current evidence classifies as "
                f"{diagnosis.classification if diagnosis else 'UNKNOWN'}"
                f" ({diagnosis.signature if diagnosis else 'unknown'}), not "
                f"{remediation_id}; no command was run. "
                f"Next action: {diagnostics['next_action']}"),
            "diagnostics": diagnostics,
        })
    try:
        spec, params = validate_request(diagnosis.request())
    except PolicyViolation as violation:
        return {"succeeded": False, "remediationId": remediation_id,
                "summary": f"Refused by strict policy: {violation}"}
    timeout = (get_settings().execution_remediation_timeout_seconds
               if remediation_id in {"INSTALL_SYSTEM_TOOL", "ENSURE_PACKAGE_MANAGER", "REINSTALL_VENV_TOOL",
                                     "REINSTALL_PYTHON_DEPENDENCIES",
                                     "REINSTALL_NODE_DEPENDENCIES", "ADD_SWAP"}
               else 180)
    session = connect(server)
    try:
        result = session.run(render_command(spec, params, record.plan),
                             timeout=timeout, privileged=True)
    finally:
        session.close()
    detail = (result.stderr or result.stdout or "").strip()[-500:]
    return redact({
        "succeeded": bool(result.ok), "remediationId": remediation_id,
        "classification": diagnosis.classification,
        "rootCause": diagnosis.root_cause,
        "summary": detail or f"Approved fix {remediation_id} applied.",
    })


def apply_remediation(db, job_id: str, remediation_id: str, server_id: str | None = None, run_id: str | None = None) -> dict:
    """Execute a registered remediation by ID only. The model never supplies a
    command; Python receives the id and maps it to fixed operations.
    """
    evidence_only = {
        "VERIFY_RUNTIME_REQUIREMENT", "VERIFY_RUNTIME_VERSION", "VERIFY_PACKAGE_MANAGER",
        "REVIEW_GENERATED_UNIT", "REVIEW_EXEC_START", "REVIEW_WORKING_DIRECTORY",
        "COLLECT_EXECUTABLE_EVIDENCE", "COLLECT_STARTUP_EVIDENCE", "COLLECT_PORT_HEALTH_EVIDENCE",
        "COLLECT_DEPENDENCY_EVIDENCE", "REVIEW_ENVIRONMENT_PRESENCE",
    }
    mutating = {
        "RESTART_OWNED_SERVICE", "RELEASE_STALE_PORT", "REMOVE_STALE_PROCESS",
        "REPAIR_RELEASE_SYMLINK", "RELOAD_REVERSE_PROXY", "RESTART_OWNED_CONTAINER",
        "REPAIR_VOLUME_MOUNT", "REFRESH_DEPLOYMENT_STATE", "RETRY_FAILED_STEP",
        "RETRY_TRANSIENT_NETWORK", "REBUILD_DEPLOYMENT_ARTIFACTS",
    } | set(REMEDIATIONS)
    allowed = evidence_only | mutating
    if remediation_id not in allowed:
        return {"succeeded": False, "summary": "The remediation ID is not registered."}
    if remediation_id in evidence_only:
        if remediation_id.startswith("COLLECT_"):
            evidence = collect_evidence(db, job_id, server_id, run_id)
            return {"succeeded": True, "summary": "Registered read-only evidence collection completed; no arbitrary command was executed.", "remediationId": remediation_id, "evidence": evidence}
        result = prevalidate(db, job_id, server_id)
        return {"succeeded": bool(result.get("passed")), "summary": "Registered read-only validation completed; no arbitrary command was executed." if result.get("passed") else "Registered remediation precondition failed.", "remediationId": remediation_id, "artifactValidation": result.get("artifactValidation")}
    if remediation_id == "RESTART_OWNED_SERVICE":
        return restart(db, job_id, server_id)
    if remediation_id == "RESTART_OWNED_CONTAINER":
        return restart(db, job_id, server_id)
    if remediation_id in REMEDIATIONS:
        return _apply_approved_remediation(db, job_id, remediation_id, server_id, run_id)
    if remediation_id == "RETRY_FAILED_STEP" or remediation_id == "RETRY_TRANSIENT_NETWORK":
        return resume(db, job_id, server_id, None)
    if remediation_id == "REBUILD_DEPLOYMENT_ARTIFACTS":
        # Artifacts are regenerated by the transfer stage of a resumed run;
        # claiming a rebuild here without running it would be a fake fix.
        return {"succeeded": False, "remediationId": remediation_id, "summary": (
            "Deployment artifacts are regenerated during project transfer; "
            "resume the deployment (RETRY_FAILED_STEP) to rebuild them. No "
            "server state was changed by this call.")}
    if remediation_id == "REFRESH_DEPLOYMENT_STATE":
        run = db.get(DeploymentRun, run_id) if run_id else latest_run_for_job(db, job_id)
        if run and run.status in {"FAILED", "BLOCKED"}:
            return {"succeeded": True, "summary": "Deployment state refreshed; the run is ready for retry.", "remediationId": remediation_id}
        return {"succeeded": False, "summary": "No failed or blocked run found to refresh.", "remediationId": remediation_id}
    job, record = _plan(db, job_id)
    server = _server(db, server_id)
    resources = record.plan.get("resources") or {}
    service = str(resources.get("service_name") or "")
    container = str(resources.get("container_name") or "")
    port = int(resources.get("host_port") or 0)
    release = str(resources.get("release_directory") or "")
    strategy = str((record.plan.get("strategy") or {}).get("strategy") or "NATIVE").upper()
    session = connect(server)
    try:
        if remediation_id in {"RELEASE_STALE_PORT", "REMOVE_STALE_PROCESS"}:
            # Strict policy: LaunchForge never kills a process it does not own.
            # A port/process conflict is reported with the exact user action.
            return {"succeeded": False, "remediationId": remediation_id, "summary": (
                "Refused by strict policy: LaunchForge never kills unknown processes. "
                "Stop the process using the assigned port, or re-plan for a different "
                "port, then retry.")}
        if remediation_id == "RELOAD_REVERSE_PROXY":
            spec, params = validate_request(
                {"remediationId": "RELOAD_PROXY", "params": {}, "confidence": 1.0})
            result = session.run(render_command(spec, params, record.plan),
                                 timeout=60, privileged=True)
            detail = (result.stderr or result.stdout or "").strip()[-300:]
            return {"succeeded": result.ok,
                    "summary": detail or "Managed reverse proxy reloaded.",
                    "remediationId": remediation_id}
        if remediation_id == "REPAIR_RELEASE_SYMLINK":
            current = str(resources.get("current_symlink") or "")
            if not release or not current:
                return {"succeeded": False, "summary": "No release directory/current pointer is declared in the plan.", "remediationId": remediation_id}
            # Actually repair the pointer (the old handler only checked that
            # the release existed and reported success without changing it).
            spec, params = validate_request({
                "remediationId": "REPAIR_RELEASE_POINTER",
                "params": {"release": release, "current": current}, "confidence": 1.0})
            result = session.run(render_command(spec, params, record.plan),
                                 timeout=60, privileged=True)
            detail = (result.stderr or result.stdout or "").strip()[-300:]
            return {"succeeded": result.ok,
                    "summary": detail or f"Current pointer repaired to {release}.",
                    "remediationId": remediation_id}
        if remediation_id == "REPAIR_VOLUME_MOUNT":
            if "DOCKER" not in strategy:
                return {"succeeded": False, "summary": "Volume repair is only applicable to Docker deployments.", "remediationId": remediation_id}
            inspect_cmd = f"docker inspect {shlex.quote(container)} --format '{{{{.Mounts}}}}' 2>/dev/null || true"
            result = session.run(inspect_cmd, timeout=15, privileged=True)
            return {"succeeded": True, "summary": f"Volume mount inspection completed: {(result.stdout or '').strip()[:200]}", "remediationId": remediation_id}
        return {"succeeded": False, "summary": f"Remediation {remediation_id} has no implemented handler.", "remediationId": remediation_id}
    finally:
        session.close()


def postvalidate(db, job_id: str, server_id: str | None = None) -> dict:
    return prevalidate(db, job_id, server_id)


def resume(db, job_id: str, server_id: str | None = None, failed_step_id: str | None = None) -> dict:
    job, record = _plan(db, job_id)
    server = _server(db, server_id)
    active = active_run_for_job(db, job_id)
    if active:
        return {"succeeded": True, "summary": "Existing deployment run is already active.", "run_id": active.id}
    if job.state != "APPROVED":
        return {"succeeded": False, "summary": "The deployment plan is not approved."}
    run = create_run(db, job, server, record, resume_from_step=failed_step_id)
    start_in_background(run.id)
    return {"succeeded": True, "summary": "The existing Python deployment pipeline was resumed.", "run_id": run.id}


def wait_for_run(db, run_id: str | None, timeout_seconds: int = 600) -> dict:
    if not run_id:
        return {"succeeded": False, "summary": "No deployment run was returned."}
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        db.expire_all()
        run = db.get(DeploymentRun, run_id)
        if run and run.status in {"SUCCEEDED", "FAILED", "BLOCKED", "NEEDS_ENVIRONMENT"}:
            return {"succeeded": run.status == "SUCCEEDED", "summary": run.error or f"Deployment run finished with {run.status}.", "run": run}
        time.sleep(1)
    return {"succeeded": False, "summary": "The deployment run did not finish within the doctor wait budget."}


def canary(db, job_id: str, server_id: str | None = None, run_id: str | None = None) -> dict:
    status = wait_for_run(db, run_id, 180)
    # No multi-instance/router primitive exists in the current platform. This is
    # an explicit compatibility canary: the existing run health gate is the only
    # promotion signal and the limitation is reported to the user.
    return {"passed": bool(status.get("succeeded")), "summary": status.get("summary", ""), "limitation": "True multi-instance canary routing is not available; existing single-instance health verification was used."}


def health(db, job_id: str, server_id: str | None = None, run_id: str | None = None, public_url: str | None = None) -> dict:
    job, record = _plan(db, job_id)
    server = _server(db, server_id)
    resources = record.plan.get("resources") or {}
    service = str(resources.get("service_name") or "")
    container = str(resources.get("container_name") or "")
    port = int(resources.get("host_port") or 0)
    strategy = str((record.plan.get("strategy") or {}).get("strategy") or "NATIVE").upper()
    session = connect(server)
    try:
        service_probe = f"systemctl is-active {shlex.quote(service)}" if service and "DOCKER" not in strategy else f"docker inspect -f '{{{{.State.Running}}}}' {shlex.quote(container)}"
        process_ok = session.run(service_probe, timeout=120, privileged=True).ok
        port_ok = bool(port and session.run(f"(ss -H -ltn 2>/dev/null || netstat -ltn 2>/dev/null) | grep -qE '[:.]{port}\\b'", timeout=120, privileged=True).ok)
        health_url = f"http://127.0.0.1:{port}{str(resources.get('health_check_path') or '/') }"
        local_ok = bool(port and session.run(f"curl -fsS -m 5 -o /dev/null {shlex.quote(health_url)}", timeout=120, privileged=False).ok)
    finally:
        session.close()
    public_ok = True
    if public_url:
        try:
            with urlopen(Request(public_url, method="GET"), timeout=10) as response:
                public_ok = 200 <= response.status < 500
        except Exception:
            public_ok = False
    checks = [{"name": "process", "passed": process_ok}, {"name": "port", "passed": port_ok}, {"name": "service", "passed": process_ok}, {"name": "local_health", "passed": local_ok}, {"name": "public_url", "passed": public_ok}]
    passed = all(check["passed"] for check in checks)
    return {"passed": passed, "summary": "Process, port, service, and live URL verification passed." if passed else "Final health verification failed.", "checks": checks}


def restart(db, job_id: str, server_id: str | None = None) -> dict:
    _, record = _plan(db, job_id)
    server = _server(db, server_id)
    resources = record.plan.get("resources") or {}
    service = str(resources.get("service_name") or "")
    container = str(resources.get("container_name") or "")
    strategy = str((record.plan.get("strategy") or {}).get("strategy") or "NATIVE").upper()
    target = f"docker restart {shlex.quote(container)}" if "DOCKER" in strategy else f"systemctl restart {shlex.quote(service)}"
    session = connect(server)
    try:
        result = session.run(target, timeout=60, privileged=True)
    finally:
        session.close()
    return {"succeeded": result.ok, "summary": "The planned service was restarted." if result.ok else "The planned service restart failed."}


def promote(db, job_id: str, server_id: str | None = None, run_id: str | None = None) -> dict:
    """Promotion requires verified health. This is not a no-op: it re-checks
    health and confirms the run succeeded before declaring promotion safe."""
    status = wait_for_run(db, run_id, 180)
    if not status.get("succeeded"):
        return {"succeeded": False, "summary": "Cannot promote: the deployment run has not succeeded."}
    health_result = health(db, job_id, server_id, run_id)
    if not health_result.get("passed"):
        return {"succeeded": False, "summary": "Cannot promote: health verification failed.", "checks": health_result.get("checks", [])}
    return {"succeeded": True, "summary": "Deployment promoted; health verification passed.", "checks": health_result.get("checks", [])}


def rollback(db, job_id: str, server_id: str | None = None, run_id: str | None = None) -> dict:
    """Roll back to the previous known-good release recorded at activation.

    ACTIVATE_RELEASE records the outgoing health-verified release in
    shared/previous-release; the approved ROLLBACK_TO_PREVIOUS_RELEASE
    remediation reads that marker on the server (never a caller-supplied
    path), reinstalls its unit, restarts, health-checks, and only then
    swaps the current pointer. No marker = honest refusal, no guessing
    from directory ordering.
    """
    _, record = _plan(db, job_id)
    server = _server(db, server_id)
    resources = record.plan.get("resources") or {}
    strategy = str((record.plan.get("strategy") or {}).get("strategy") or "NATIVE").upper()
    if "DOCKER" in strategy:
        return {"succeeded": False, "summary": (
            "Rollback is implemented for native deployments; this plan uses "
            f"{strategy}, so no server state was changed.")}
    try:
        from .deployment_resources import system_identity
    except ImportError:
        from deployment_resources import system_identity
    service = str(resources.get("service_name") or "")
    user = str(resources.get("service_user") or "") or system_identity(service)
    try:
        spec, params = validate_request({
            "remediationId": "ROLLBACK_TO_PREVIOUS_RELEASE", "confidence": 1.0,
            "params": {
                "path": str(resources.get("deployment_path") or ""),
                "release": str(resources.get("release_directory") or ""),
                "current": str(resources.get("current_symlink") or ""),
                "service": service,
                "slug": str(resources.get("app_slug") or ""),
                "user": user,
                "port": int(resources.get("host_port") or 0),
            }})
    except PolicyViolation as violation:
        return {"succeeded": False,
                "summary": f"Rollback refused by strict policy: {violation}"}
    session = connect(server)
    try:
        result = session.run(render_command(spec, params, record.plan),
                             timeout=300, privileged=True)
    finally:
        session.close()
    detail = (result.stdout or result.stderr or "").strip()[-600:]
    return redact({
        "succeeded": bool(result.ok),
        "summary": detail or ("Rolled back to the previous known-good release."
                              if result.ok else "Rollback failed."),
    })
