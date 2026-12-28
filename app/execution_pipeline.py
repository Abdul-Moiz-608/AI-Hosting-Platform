"""Part E - execution pipeline and gating.

This module owns the ordering the phase is defined by, and refuses to advance
when a gate is shut:

    Gate 1 APPROVED
        -> Capability scan        PASS  (else BLOCKED, nothing written)
        -> Full project transfer  PASS  (else FAILED)
        -> Environment validation PASS  (else NEEDS_ENVIRONMENT, nothing started)
        -> Project validation     PASS  (else BLOCKED, user fixes the project)
        -> Step runner            PASS  (else FAILED at a named step)

Every transition is recorded through the transparency spine, so the dashboard and
the permanent audit log see the same redacted event stream.  Every stage report is
redacted again immediately before it is persisted, because a report is stored on
the run row rather than passing through :func:`app.transparency.emit`.
"""
from __future__ import annotations

import logging
import threading
from datetime import datetime
from typing import Any
from uuid import uuid4

from sqlalchemy.exc import SQLAlchemyError

try:
    from .capability_remediation import repair_validation_environment, scan_and_remediate
    from .capability_scanner import scan
    from .deployment_resources import build_live_urls
    from .database import SessionLocal
    from .environment_stage import (
        describe_environment, diagnose_health, runtime_summary, validate_environment,
        write_runtime_env,
    )
    from .execution_models import (
        CheckOutcome, EventLevel, RunPhase, RunStatus,
    )
    from .execution_transport import HostKeyMismatch, TransportError, connect
    from .models import DeploymentJob, DeploymentPlanRecord, DeploymentRun, Server
    from .plan_consistency import validate_plan_consistency
    from .project_transfer import TransferError, transfer_project
    from .project_validation import validate_project
    from .step_runner import run_plan
    from .transparency import emit, redact, reset_sequence
except ImportError:  # Supports the existing direct `python main.py` entrypoint.
    from capability_remediation import repair_validation_environment, scan_and_remediate
    from capability_scanner import scan
    from deployment_resources import build_live_urls
    from database import SessionLocal
    from environment_stage import (
        describe_environment, diagnose_health, runtime_summary, validate_environment,
        write_runtime_env,
    )
    from execution_models import (
        CheckOutcome, EventLevel, RunPhase, RunStatus,
    )
    from execution_transport import HostKeyMismatch, TransportError, connect
    from models import DeploymentJob, DeploymentPlanRecord, DeploymentRun, Server
    from plan_consistency import validate_plan_consistency
    from project_transfer import TransferError, transfer_project
    from project_validation import validate_project
    from step_runner import run_plan
    from transparency import emit, redact, reset_sequence

logger = logging.getLogger(__name__)

# Steps that actually build the application. Preflight validation never builds,
# so these are the only steps whose success means "the build worked".
_BUILD_STEPS = frozenset({"BUILD_IMAGE", "BUILD_APPLICATION"})


class GateClosed(RuntimeError):
    """Raised when a precondition for starting a run is not met."""


# ── Cancellation ───────────────────────────────────────────────────────────
# A run executes on a daemon thread in this process, so an in-process registry is
# what the thread checks. It is deliberately advisory: a cancelled run stops at
# the next step boundary or the next poll of a long step, and the remote process
# group is killed so nothing is left running on the user's server.

_CANCEL_LOCK = threading.Lock()
_CANCELLED: set[str] = set()


def request_cancel(run_id: str) -> None:
    with _CANCEL_LOCK:
        _CANCELLED.add(run_id)
    logger.info("Cancellation requested for deployment run %s", run_id)


def is_cancelled(run_id: str) -> bool:
    with _CANCEL_LOCK:
        return run_id in _CANCELLED


def _clear_cancel(run_id: str) -> None:
    with _CANCEL_LOCK:
        _CANCELLED.discard(run_id)


def _save(db, run: DeploymentRun, **fields: Any) -> None:
    for key, value in fields.items():
        setattr(run, key, value)
    try:
        db.commit()
    except SQLAlchemyError:
        db.rollback()
        logger.exception("Could not persist deployment run %s", run.id)


def _save_report(db, run: DeploymentRun, field: str, report: Any, **fields: Any) -> None:
    """Persist one stage report, redacted first.

    Stage reports are written straight onto the run row rather than passing through
    :func:`emit`, so they need the same redaction pass. Without it, a command output
    captured by a failing step could land in the database unredacted.
    """
    _save(db, run, **{field: redact(report.model_dump(mode="json"))}, **fields)


def create_run(db, job: DeploymentJob, server: Server, plan_record: DeploymentPlanRecord, resume_from_step: str | None = None) -> DeploymentRun:
    """Record a new execution attempt. Gate 1 must already be closed behind it."""
    if job.state != "APPROVED":
        raise GateClosed("The deployment plan must be approved before execution can start.")
    if not plan_record or not plan_record.valid:
        raise GateClosed("No approved, valid deployment plan is available for this job.")
    run = DeploymentRun(
        id=str(uuid4()), job_id=job.id, server_id=server.id, plan_id=plan_record.id,
        phase=RunPhase.CAPABILITY.value, status=RunStatus.PENDING.value,
    )
    if resume_from_step:
        run.execution = {"resume_from_step": resume_from_step}
    db.add(run)
    db.commit()
    db.refresh(run)
    return run


def active_run_for_job(db, job_id: str) -> DeploymentRun | None:
    return (
        db.query(DeploymentRun)
        .filter(DeploymentRun.job_id == job_id, DeploymentRun.status.in_([RunStatus.PENDING.value, RunStatus.RUNNING.value]))
        .order_by(DeploymentRun.created_at.desc())
        .first()
    )


def latest_run_for_job(db, job_id: str) -> DeploymentRun | None:
    return (
        db.query(DeploymentRun)
        .filter(DeploymentRun.job_id == job_id)
        .order_by(DeploymentRun.created_at.desc())
        .first()
    )


def serialize_run(run: DeploymentRun, server: Server | None = None, plan: dict | None = None) -> dict:
    execution = run.execution if isinstance(run.execution, dict) else {}
    diagnostics = execution.get("diagnostics")
    if not diagnostics:
        steps = execution.get("steps") if isinstance(execution.get("steps"), list) else []
        failed = next((step for step in steps
                       if isinstance(step, dict) and step.get("outcome") == "FAILED"), None)
        diagnostics = (failed or {}).get("diagnostics")
    live = (build_live_urls(server.host if server else None,
                            (plan or {}).get("resources") if isinstance(plan, dict) else None)
            if run.status == RunStatus.SUCCEEDED.value else
            {"live_url": None, "direct_url": None, "public_url": None,
             "health_url": None, "host": server.host if server else None,
             "port": None, "health_path": None})
    return {
        **live,
        "run_id": run.id,
        "job_id": run.job_id,
        "server_id": run.server_id,
        "plan_id": run.plan_id,
        "phase": run.phase,
        "status": run.status,
        "capability": run.capability,
        "transfer": run.transfer,
        # Schema, secret references and the generated file's location. Never a value.
        "environment": run.environment,
        "validation": run.validation,
        "execution": run.execution,
        # Root-cause contract for the failed step (journal excerpt,
        # classification, tried fixes, next action); null when not failed.
        "diagnostics": diagnostics,
        "error": run.error or "",
        "cancel_requested": is_cancelled(run.id),
        "created_at": run.created_at.isoformat() if run.created_at else None,
        "started_at": run.started_at.isoformat() if run.started_at else None,
        "finished_at": run.finished_at.isoformat() if run.finished_at else None,
    }


def preflight(db, server: Server, plan: dict[str, Any]) -> dict:
    """Read-only preflight against a real server.

    Verifies SSH access and the pinned host key, then the OS/architecture, RAM,
    disk, required runtimes, Docker, ports and release-directory permissions this
    plan needs. It installs nothing, starts nothing, transfers nothing, and
    modifies no application state - the only commands sent are the read-only
    capability probe and the identity checks the session needs to open.

    Returns the report as a dict; raises :class:`TransportError` when the session
    cannot be opened or the host key does not match.  Preflight never installs
    anything: auto-remediation happens inside a real deployment run.
    """
    session = connect(server)
    try:
        report = scan(session, plan, server.id)
        # First contact pins the key here too, so the deployment that follows has
        # something to verify against.
        if session.host_key_fingerprint and not server.host_key_fingerprint:
            try:
                server.host_key_fingerprint = session.host_key_fingerprint
                db.commit()
            except SQLAlchemyError:
                db.rollback()
                logger.exception("Could not persist the host key fingerprint for server %s", server.id)
        # The environment schema is pure text analysis over the plan, so preflight
        # can show what the deployment will require - and what is still missing -
        # without contacting the server for it and without starting anything.
        environment = validate_environment(db, plan, str(plan.get("repository_url") or ""))
        return {
            "server_id": server.id,
            "host": server.host,
            "ssh_user": session.user,
            "host_key_fingerprint": session.host_key_fingerprint,
            "host_key_trusted": session.host_key_trusted,
            "read_only": True,
            "capability": report.model_dump(mode="json"),
            "environment": redact(environment.model_dump(mode="json")),
            "declared_runtimes": runtime_summary(plan),
        }
    finally:
        session.close()


def start_in_background(run_id: str) -> None:
    """Run the pipeline on a daemon thread, mirroring the existing worker style."""
    threading.Thread(target=execute_run, args=(run_id,), daemon=True, name=f"deploy-{run_id[:8]}").start()


def execute_run(run_id: str) -> None:
    """Drive one execution run through all four gated stages."""
    db = SessionLocal()
    session = None
    try:
        run = db.get(DeploymentRun, run_id)
        if not run:
            logger.warning("Execution requested for unknown run %s", run_id)
            return
        if run.status not in {RunStatus.PENDING.value, RunStatus.RUNNING.value}:
            logger.info("Skipping run %s in status %s", run_id, run.status)
            return

        job = db.get(DeploymentJob, run.job_id)
        server = db.get(Server, run.server_id)
        plan_record = db.get(DeploymentPlanRecord, run.plan_id) if run.plan_id else None
        if not job or not server or not plan_record:
            _fail(db, run, "The job, server, or plan for this run no longer exists.")
            return
        if job.state != "APPROVED":
            _block(db, run, RunPhase.CAPABILITY, "Gate 1 is not approved for this deployment job.", [])
            return

        plan: dict[str, Any] = plan_record.plan or {}
        reset_sequence(run_id, 0)
        _save(db, run, status=RunStatus.RUNNING.value, started_at=datetime.utcnow())
        emit(run_id, "job.start", (
            f"Executing plan {plan.get('plan_id') or run.plan_id} on {server.label} ({server.host}) "
            f"using the {((plan.get('strategy') or {}).get('strategy')) or 'NATIVE'} strategy."
        ), phase=RunPhase.CAPABILITY.value, data={
            "job_id": job.id, "server_id": server.id, "plan_id": run.plan_id,
            "repository_url": job.repository_url,
        })

        # ── SSH session ───────────────────────────────────────────────────
        try:
            session = connect(server, on_retry=lambda attempt, exc: emit(
                run_id, "doctor.fixing",
                f"SSH session timed out ({exc}); AI Doctor is reconnecting "
                f"(attempt {attempt + 1}) — deployment continues automatically.",
                phase=RunPhase.CAPABILITY.value, level=EventLevel.WARN,
                data={"stage": "ssh", "attempt": attempt + 1},
            ))
        except HostKeyMismatch as exc:
            # A changed host key stops the deployment; it is never a warning.
            emit(run_id, "ssh.host_key_rejected", str(exc), phase=RunPhase.CAPABILITY.value,
                 level=EventLevel.ERROR, data={"expected": exc.expected, "presented": exc.actual})
            _block(db, run, RunPhase.CAPABILITY, str(exc), [
                "Confirm whether this server was intentionally rebuilt.",
                "If it was, reconnect the server so the new host key is trusted, then retry.",
                "If it was not, do not deploy: the SSH connection may be intercepted.",
            ])
            return
        except TransportError as exc:
            emit(run_id, "error", str(exc), phase=RunPhase.CAPABILITY.value, level=EventLevel.ERROR)
            _fail(db, run, str(exc))
            return
        emit(run_id, "ssh.connected", (
            f"SSH session established as {session.user}@{server.host}:{server.ssh_port}"
            f"{' with sudo' if session.needs_sudo else ' as root'}."
        ), phase=RunPhase.CAPABILITY.value, data={
            "user": session.user, "host_key": session.host_key_fingerprint,
            "host_key_trusted": session.host_key_trusted, "sudo": session.needs_sudo,
        })
        _trust_host_key(db, run, server, session)

        # ── Stage 1: capability ───────────────────────────────────────────
        emit(run_id, "capability.start", "Scanning the server against this plan's requirements. "
             "Missing system tools are installed automatically by the AI Doctor.",
             phase=RunPhase.CAPABILITY.value)
        capability = scan_and_remediate(
            session, plan, server.id,
            on_event=lambda kind, message, level, data: emit(
                run_id, kind, message, phase=RunPhase.CAPABILITY.value,
                level=EventLevel.ERROR if level == "ERROR" else EventLevel.INFO, data=data,
            ),
        )
        _save(db, run, capability=redact(capability.model_dump(mode="json")))
        for check in capability.checks:
            if check.outcome in {CheckOutcome.FAIL, CheckOutcome.WARN}:
                emit(run_id, "capability.check", f"{check.label}: needs {check.required}, found {check.detected}.",
                     phase=RunPhase.CAPABILITY.value,
                     level=EventLevel.ERROR if check.outcome is CheckOutcome.FAIL else EventLevel.WARN,
                     data={"key": check.key, "remedy": check.remedy})
        if not capability.passed:
            attempted = [r for r in capability.remediations if r.outcome != "FIXED"]
            # required_upgrades also carries one note per failed remediation
            # attempt; the requirement count is the blocking FAIL checks.
            unmet = sum(1 for c in capability.checks if c.outcome is CheckOutcome.FAIL)
            message = (
                f"Capability scan failed: {unmet or len(capability.required_upgrades)} requirement(s) are not met. "
                + ("The AI Doctor tried to fix what it safely could; the remaining items need your "
                   "attention. No application files were written to the server."
                   if attempted else
                   "These cannot be fixed automatically, so nothing was written to the server.")
            )
            emit(run_id, "capability.end", message, phase=RunPhase.CAPABILITY.value, level=EventLevel.ERROR,
                 data={"required_upgrades": capability.required_upgrades})
            _block(db, run, RunPhase.CAPABILITY, message, capability.required_upgrades)
            return
        fixed = [r.label for r in capability.remediations if r.outcome == "FIXED"]
        emit(run_id, "capability.end", (
            f"Capability scan passed ({sum(1 for c in capability.checks if c.outcome is CheckOutcome.PASS)}"
            f"/{len(capability.checks)} checks satisfied)."
            + (f" AI Doctor auto-fixed: {', '.join(fixed)}." if fixed else "")
        ), phase=RunPhase.CAPABILITY.value,
            data={"remediations": [r.model_dump(mode="json") for r in capability.remediations]})
        declared = runtime_summary(plan)
        if declared:
            emit(run_id, "capability.check", (
                f"The repository declares its own runtime version(s): {declared}. The runtime step "
                "provisions and verifies exactly those."
            ), phase=RunPhase.CAPABILITY.value, data={"declared_runtimes": declared})

        # ── Stage 2: full project transfer ────────────────────────────────
        _save(db, run, phase=RunPhase.TRANSFER.value)
        emit(run_id, "transfer.start", (
            "Transferring the complete approved release: source, frontend, manifests, lockfiles, "
            "migrations, assets and deployment files."
        ), phase=RunPhase.TRANSFER.value)
        try:
            transfer = transfer_project(
                session, plan, job.repository_url,
                on_progress=lambda kind, data: emit(
                    run_id, kind if kind == "file.write" else kind,
                    _transfer_message(kind, data), phase=RunPhase.TRANSFER.value, data=data,
                ),
            )
        except TransferError as exc:
            emit(run_id, "error", str(exc), phase=RunPhase.TRANSFER.value, level=EventLevel.ERROR)
            _fail(db, run, str(exc))
            return
        _save(db, run, transfer=redact(transfer.model_dump(mode="json")))
        if transfer.outcome is CheckOutcome.FAIL:
            emit(run_id, "error", transfer.error, phase=RunPhase.TRANSFER.value, level=EventLevel.ERROR)
            _fail(db, run, transfer.error)
            return
        for warning in transfer.warnings:
            emit(run_id, "transfer.warning", warning, phase=RunPhase.TRANSFER.value, level=EventLevel.WARN)

        # ── Stage 3: environment schema and values ───────────────────────
        # Before the project is validated and long before it is started: a
        # deployment that cannot be configured must not build, and must not leave
        # a half-configured service running.
        _save(db, run, phase=RunPhase.ENVIRONMENT.value)
        emit(run_id, "environment.start", (
            "Validating the environment schema discovered in the repository against the values you "
            "approved in LaunchForge. Only variable names, sources and secret references are recorded."
        ), phase=RunPhase.ENVIRONMENT.value)
        environment = validate_environment(db, plan, job.repository_url)
        _save_report(db, run, "environment", environment)
        for note in environment.notes:
            emit(run_id, "environment.note", note, phase=RunPhase.ENVIRONMENT.value,
                 level=EventLevel.WARN)
        if not environment.passed:
            emit(run_id, "environment.required", environment.error,
                 phase=RunPhase.ENVIRONMENT.value, level=EventLevel.ERROR, data={
                     # The structured contract the UI renders: schema only.
                     "missing": environment.missing,
                     "variables": [
                         variable.model_dump(mode="json") for variable in environment.variables
                     ],
                     "reliable": environment.reliable,
                 })
            _needs_environment(db, run, environment)
            return
        emit(run_id, "environment.end", (
            f"Environment validation passed. {describe_environment(environment)} The runtime file is "
            "generated on the server immediately before startup."
        ), phase=RunPhase.ENVIRONMENT.value, data={
            "required": [v.name for v in environment.variables if v.required],
            "secret_refs": {v.name: v.secret_ref for v in environment.variables if v.secret_ref},
        })

        if is_cancelled(run_id):
            _cancel(db, run, RunPhase.ENVIRONMENT)
            return

        # ── Stage 4: project validation ──────────────────────────────────
        _save(db, run, phase=RunPhase.VALIDATION.value)
        emit(run_id, "validation.start", (
            "Running preflight validation on the transferred project. This checks syntax, types, "
            "dependencies and the deployment definition without building the application."
        ), phase=RunPhase.VALIDATION.value)
        # Infrastructure failures (PEP 668 system Python, missing venv,
        # package-index network, ...) are the server's problem, not the
        # project's: the AI Doctor repairs the environment and preflight is
        # retried, bounded to 2 rounds. Only genuine project errors block
        # with "fix the project".
        validation = validate_project(session, plan)
        validation_deferred = False
        for _round in range(2):
            infra = validation.infrastructure_failures
            if not infra or validation.project_failures:
                break
            repair_validation_environment(
                session, plan, [c.key for c in infra],
                on_event=lambda kind, message, level, data: emit(
                    run_id, kind, message, phase=RunPhase.VALIDATION.value,
                    level=EventLevel.ERROR if level == "ERROR" else EventLevel.INFO,
                    data=data,
                ),
            )
            if is_cancelled(run_id):
                _cancel(db, run, RunPhase.VALIDATION)
                return
            validation = validate_project(session, plan)
        _save_report(db, run, "validation", validation)
        for check in validation.checks:
            if check.outcome in {CheckOutcome.FAIL, CheckOutcome.WARN}:
                emit(run_id, "build/test", f"{check.label}: {check.detail or check.outcome.value}",
                     phase=RunPhase.VALIDATION.value, step_id=check.key,
                     level=EventLevel.ERROR if check.outcome is CheckOutcome.FAIL else EventLevel.WARN,
                     data={"location": check.location, "output": check.output,
                           "category": check.category})
        if not validation.passed and validation.infrastructure_failures \
                and not validation.project_failures:
            # Infrastructure-only preflight failure (e.g. package index
            # unreachable through a proxy) must not dead-end the deploy:
            # the install step is authoritative, may succeed from cache,
            # and its Doctor loop owns network repair/retry with full
            # evidence. Live 2026-12-28: todo app blocked here while the
            # wheels were already in the server pip cache.
            emit(run_id, "validation.end", (
                "Preflight could not fully verify dependencies because of "
                "the server environment (not your project). Continuing: "
                "the install step will verify for real and the AI Doctor "
                "will repair/retry there if needed."
            ), phase=RunPhase.VALIDATION.value, level=EventLevel.WARN,
                data={"failures": validation.failures})
            validation_deferred = True
        if not validation.passed and not validation_deferred:
            message = (
                "Preflight validation failed. The transferred project has errors, so nothing was built "
                "and no service was started. Fix the project and retry."
            )
            emit(run_id, "validation.end", message, phase=RunPhase.VALIDATION.value, level=EventLevel.ERROR,
                 data={"failures": validation.failures})
            _block(db, run, RunPhase.VALIDATION, message, validation.failures)
            return
        if not validation_deferred:
            emit(run_id, "validation.end", (
                f"Preflight validation passed ({sum(1 for c in validation.checks if c.outcome is CheckOutcome.PASS)}"
                f"/{len(validation.checks)} checks satisfied). The application has not been built yet."
            ), phase=RunPhase.VALIDATION.value)

        # ── Stage 5: step runner ─────────────────────────────────────────
        _save(db, run, phase=RunPhase.EXECUTION.value)
        # Extract resume_from_step for step-level resume (spec requirement #8).
        execution_data = run.execution if isinstance(run.execution, dict) else {}
        resume_from_step = execution_data.get("resume_from_step") if execution_data else None
        emit(run_id, "execution.start", (
            f"Running {len(plan.get('steps') or [])} planned steps in order."
            + (f" Resuming from step '{resume_from_step}'." if resume_from_step else "")
        ), phase=RunPhase.EXECUTION.value)
        # Plan consistency audit: plans generated before a consistency fix
        # may reference paths no earlier step creates (e.g. a unit
        # WorkingDirectory under the `current` pointer). The step runner
        # self-heals those, so warn in the transparency log instead of
        # blocking a retry the user was told would work.
        for inconsistency in validate_plan_consistency(plan):
            emit(run_id, "execution.warning", (
                f"Plan consistency: {inconsistency} The step runner will "
                "self-heal this on the server."
            ), phase=RunPhase.EXECUTION.value, level=EventLevel.WARN)

        def _run_steps(transfer_report):
            transfer_context = {
                **transfer_report.model_dump(mode="json"),
                "compose_file": _compose_file_name(plan),
            }
            return run_plan(
                session, plan, transfer_context,
                on_event=lambda kind, step_id, data: emit(
                    run_id, kind, _step_message(kind, step_id, data),
                    phase=RunPhase.EXECUTION.value, step_id=step_id,
                    level=EventLevel.ERROR if data.get("outcome") == "FAILED" else EventLevel.INFO,
                    data=data,
                ),
                # The runtime environment file is written over SFTP by this callback,
                # so no environment value is ever placed on a command line.
                env_writer=lambda active_session, _ctx: write_runtime_env(
                    db, active_session, plan, job.repository_url, environment,
                ),
                cancelled=lambda: is_cancelled(run_id),
                start_from=resume_from_step,
            )

        execution = _run_steps(transfer)
        # Bounded recovery: if the release directory itself vanished between
        # transfer and unit install, force one re-transfer (bypassing reuse)
        # and re-run the steps once. Never loop.
        if execution.outcome is CheckOutcome.FAIL and "LAUNCHFORGE_RELEASE_MISSING" in (
            execution.error or ""
        ):
            emit(run_id, "execution.recovery", (
                "AI Doctor: release directory missing on the server — "
                "re-transferring the project once and retrying the steps."
            ), phase=RunPhase.EXECUTION.value, level=EventLevel.WARN)
            try:
                transfer = transfer_project(
                    session, plan, job.repository_url, force=True,
                    on_progress=lambda kind, data: emit(
                        run_id, kind, _transfer_message(kind, data),
                        phase=RunPhase.TRANSFER.value, data=data,
                    ),
                )
            except TransferError:
                transfer = None
            if transfer is not None and transfer.outcome is not CheckOutcome.FAIL:
                _save(db, run, transfer=redact(transfer.model_dump(mode="json")))
                execution = _run_steps(transfer)
        # Persist any health endpoint auto-discovered during VERIFY_HEALTH
        # back into the stored plan, so future deploys probe it first and
        # never re-discover (or fail on a missing root route) again.
        try:
            if plan_record is not None and plan_record.plan != plan:
                plan_record.plan = plan
                db.commit()
        except SQLAlchemyError:
            db.rollback()
            logger.exception("Could not persist auto-discovered health path")
        # The environment report gains the generated file's path and mode.
        _save_report(db, run, "environment", environment)
        _save_report(db, run, "execution", execution)
        if execution.outcome is CheckOutcome.FAIL:
            # A failed health check gets an explanation, not just a verdict.
            if execution.failed_step_id == "VERIFY_HEALTH":
                execution.diagnosis = diagnose_health(session, plan, execution, environment)
                _save_report(db, run, "execution", execution)
                emit(run_id, "health.diagnosis", (
                    f"{execution.diagnosis.summary} Likely cause: "
                    f"{execution.diagnosis.likely_cause.replace('_', ' ')}."
                ), phase=RunPhase.EXECUTION.value, level=EventLevel.ERROR,
                    data=redact({
                        **execution.diagnosis.model_dump(mode="json"),
                        "diagnostics": (execution.diagnostics.model_dump(mode="json")
                                        if execution.diagnostics else None),
                    }))
            if any(step.cancelled for step in execution.steps):
                _cancel(db, run, RunPhase.EXECUTION)
                return
            emit(run_id, "error", execution.error, phase=RunPhase.EXECUTION.value, level=EventLevel.ERROR,
                 data={"failed_step_id": execution.failed_step_id,
                       "diagnostics": (execution.diagnostics.model_dump(mode="json")
                                       if execution.diagnostics else None)})
            _fail(db, run, execution.error)
            return

        _save(db, run, phase=RunPhase.DONE.value, status=RunStatus.SUCCEEDED.value,
              finished_at=datetime.utcnow(), error=None)
        live = build_live_urls(server.host, plan.get("resources"))
        emit(run_id, "done", (
            f"Deployment complete: {execution.completed_steps}/{execution.total_steps} steps finished. "
            + (f"Your project is live at {live['live_url']}. " if live["live_url"] else "")
            + f"{transfer.total_files} project files are live from "
            f"{(plan.get('resources') or {}).get('current_symlink') or 'the release directory'}."
            + (f" Runtime: {', '.join(f'{k} {v}' for k, v in sorted(execution.detected_runtime_version.items()))}."
               if execution.detected_runtime_version else "")
        ), phase=RunPhase.DONE.value, data={
            **live,
            "host_port": (plan.get("resources") or {}).get("host_port"),
            "reverse_proxy_host": (plan.get("resources") or {}).get("reverse_proxy_host"),
            "detected_runtime_version": execution.detected_runtime_version,
        })
    except Exception as exc:  # A crash here must still leave an auditable run.
        logger.exception("Execution run %s failed unexpectedly", run_id)
        try:
            emit(run_id, "error", f"The execution run stopped unexpectedly: {exc}", level=EventLevel.ERROR)
            run = db.get(DeploymentRun, run_id)
            if run:
                _fail(db, run, f"The execution run stopped unexpectedly: {exc}")
        except Exception:
            logger.exception("Could not record the unexpected failure for run %s", run_id)
    finally:
        # The cancellation flag belongs to one run; a retry starts clean.
        _clear_cancel(run_id)
        if session is not None:
            session.close()
        db.close()


def _compose_file_name(plan: dict[str, Any]) -> str:
    """The compose file this plan actually placed in the release."""
    for artifact in plan.get("artifacts") or []:
        if isinstance(artifact, dict) and artifact.get("kind") == "DOCKER_COMPOSE" and artifact.get("path"):
            return str(artifact["path"]).replace("\\", "/").lstrip("/")
    return "docker-compose.yml"


def _transfer_message(kind: str, data: dict) -> str:
    if kind == "transfer.fetch":
        return "Fetching the approved commit from the repository."
    if kind == "transfer.pack":
        return (
            f"Packing {data.get('files', 0)} project files and {data.get('artifacts', 0)} generated "
            f"deployment artifact(s) ({(data.get('bytes') or 0) // 1024} KB)."
        )
    if kind == "file.write":
        return f"Writing {(data.get('bytes') or 0) // 1024} KB release archive to {data.get('path')}."
    if kind == "transfer.reused":
        return (
            f"Project already on server — reusing the transferred release "
            f"({data.get('files', 0)} files, {(data.get('bytes') or 0) // 1024} KB) "
            f"and skipping transfer."
        )
    if kind == "transfer.done":
        categories = ", ".join(f"{count} {name}" for name, count in (data.get("categories") or {}).items())
        return (
            f"Project transfer complete: {data.get('files', 0)} files "
            f"({(data.get('bytes') or 0) // 1024} KB){f' — {categories}' if categories else ''}. "
            f"{data.get('excluded', 0)} path(s) withheld as secrets, caches or vendored trees."
        )
    return kind


def _step_message(kind: str, step_id: str, data: dict) -> str:
    if kind == "step.start":
        # 0 is not "no time at all": it is this platform's way of recording that
        # the step has no deployment-level deadline, only stall supervision.
        budget = (
            "no deployment-level timeout" if data.get("unbounded")
            else f"timeout {data.get('timeout_seconds')}s"
        )
        return f"{data.get('title') or step_id} started ({budget}, risk {data.get('risk')})."
    if kind in {"step.remediation", "doctor.audit", "step.diagnostics",
                "doctor.fixing", "doctor.verifying", "doctor.fixed"}:
        return str(data.get("message") or kind)
    if kind == "step.retry":
        return f"{step_id} attempt {data.get('attempt')} failed on {data.get('reason')}; retrying."
    if kind == "install.progress":
        # Per-package progress, with a percentage whenever a real denominator is
        # known. This is what the dashboard renders beside the log.
        return str(data.get("message") or "")
    if kind == "runtime.version":
        versions = data.get("versions") or {}
        return "Runtime verified: " + ", ".join(
            f"{name} {value}" for name, value in sorted(versions.items())
        ) + "."
    outcome = data.get("outcome")
    title = data.get("title") or step_id
    if outcome == "SKIPPED":
        return f"{title} skipped: {data.get('note') or 'not applicable'}"
    if outcome == "FAILED":
        reason = data.get("actionable_failure_reason") or ""
        resumed = f" It was resumed {data.get('resumed')} time(s) first." if data.get("resumed") else ""
        return f"{title} failed: {data.get('note') or 'unknown error'}{resumed} {reason}".strip()
    # The build is the only place the application is actually built; say so
    # explicitly so it is never confused with the preflight validation stage.
    if step_id in _BUILD_STEPS:
        return f"Build completed successfully in {data.get('duration_seconds', 0)}s ({title})."
    resumed = f" after {data.get('resumed')} resume(s)" if data.get("resumed") else ""
    return f"{title} finished in {data.get('duration_seconds', 0)}s{resumed}."


def _trust_host_key(db, run: DeploymentRun, server: Server, session) -> None:
    """Pin the host key on first successful connection.

    A mismatch never reaches here - :func:`connect` refuses it. This only records
    the fingerprint the first time, so later connections have something to check
    against. The value is a public fingerprint, never key material.
    """
    fingerprint = session.host_key_fingerprint
    if not fingerprint or server.host_key_fingerprint == fingerprint:
        return
    try:
        server.host_key_fingerprint = fingerprint
        db.commit()
    except SQLAlchemyError:
        db.rollback()
        logger.exception("Could not persist the host key fingerprint for server %s", server.id)
        return
    emit(run.id, "ssh.host_key_trusted", (
        f"Host key for {server.host} recorded as trusted on first connection. "
        "A different key on a later deployment will stop the run."
    ), phase=run.phase, data={"fingerprint": fingerprint})


def _block(db, run: DeploymentRun, phase: RunPhase, message: str, remedies: list[str]) -> None:
    """Stop the run at a shut gate, leaving the server as this stage found it."""
    _save(db, run, phase=phase.value, status=RunStatus.BLOCKED.value,
          error=message, finished_at=datetime.utcnow())
    emit(run.id, "blocked", message, phase=phase.value, level=EventLevel.ERROR,
         data={"remedies": remedies})


def _needs_environment(db, run: DeploymentRun, environment) -> None:
    """Halt before startup because required environment values are missing.

    A distinct terminal state, because the fix is different from every other stop:
    the user enters values in LaunchForge and resumes. Nothing was built and nothing was
    started, so there is nothing to roll back.
    """
    _save(db, run, phase=RunPhase.ENVIRONMENT.value, status=RunStatus.NEEDS_ENVIRONMENT.value,
          error=environment.error, finished_at=datetime.utcnow())
    emit(run.id, "blocked", environment.error, phase=RunPhase.ENVIRONMENT.value,
         level=EventLevel.ERROR, data={
             "code": "ENVIRONMENT_REQUIRED",
             "missing": environment.missing,
             "variables": [v.model_dump(mode="json") for v in environment.variables],
             "reliable": environment.reliable,
             "remedies": [
                 f"Enter a value for {name} in LaunchForge." for name in environment.missing[:10]
             ] + ([] if environment.reliable else [
                 "Add a .env.example to the repository so LaunchForge can discover the full schema.",
             ]),
         })


def _cancel(db, run: DeploymentRun, phase: RunPhase) -> None:
    """Record a cancellation. The remote process group was already killed."""
    message = (
        "The deployment was cancelled. Any long-running step was stopped on the server, so nothing "
        "was left running unattended."
    )
    _save(db, run, phase=phase.value, status=RunStatus.FAILED.value,
          error=message, finished_at=datetime.utcnow())
    emit(run.id, "error", message, phase=phase.value, level=EventLevel.WARN,
         data={"cancelled": True})


def _fail(db, run: DeploymentRun, message: str) -> None:
    _save(db, run, status=RunStatus.FAILED.value, error=message, finished_at=datetime.utcnow())
    emit(run.id, "error", message, phase=run.phase, level=EventLevel.ERROR)
    # Recovery is delegated to the same TypeScript doctor and the same approved
    # deployment job. It never creates a second deployment job or executor.
    try:
        from .ai_doctor_bridge import start_failure_ai_doctor
    except ImportError:
        from ai_doctor_bridge import start_failure_ai_doctor
    start_failure_ai_doctor(db, run, message)
