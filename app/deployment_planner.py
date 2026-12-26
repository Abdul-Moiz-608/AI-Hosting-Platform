"""Part D.5 - deployment plan compilation and persistence.

The planner consumes the ``RepositoryAnalysis`` produced by Part C and emits an
ordered ``DeploymentPlan`` of *named operations*.  It never clones, never
re-analyzes, and never emits a shell command.
"""
from __future__ import annotations

import logging
from datetime import datetime
from typing import Any, Iterable
from uuid import uuid4

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

try:
    from .config import get_settings
    from .deployment_artifacts import generate_artifacts
    from .deployment_models import (
        ArtifactStatus, DeploymentPlan, DeploymentStep, DeploymentStrategy,
        PlanSummary, ResourceAssignment, RiskLevel, StrategySelection,
    )
    from .deployment_resources import assign_resources
    from .deployment_strategy import ARTIFACT_LABELS, select_strategy
    from .env_schema import classify as classify_environment, schema_from_detection
    from .models import DeploymentPlanRecord
    from .plan_consistency import validate_plan_consistency
    from .runtime_matrix import is_unsafe_start_command, normalize_runtimes
except ImportError:  # Supports the existing direct `python main.py` entrypoint.
    from config import get_settings
    from deployment_artifacts import generate_artifacts
    from deployment_models import (
        ArtifactStatus, DeploymentPlan, DeploymentStep, DeploymentStrategy,
        PlanSummary, ResourceAssignment, RiskLevel, StrategySelection,
    )
    from deployment_resources import assign_resources
    from deployment_strategy import ARTIFACT_LABELS, select_strategy
    from env_schema import classify as classify_environment, schema_from_detection
    from models import DeploymentPlanRecord
    from plan_consistency import validate_plan_consistency
    from runtime_matrix import is_unsafe_start_command, normalize_runtimes

logger = logging.getLogger(__name__)

PLANNER_VERSION = "1.0.0"
LOW_CONFIDENCE_THRESHOLD = 0.78
_RISK_ORDER = {RiskLevel.LOW: 0, RiskLevel.MEDIUM: 1, RiskLevel.HIGH: 2}


class DeploymentPlanningError(RuntimeError):
    pass


def _step(
    step_id: str, title: str, description: str, dependencies: list[str],
    timeout_seconds: int, rollback: str, risk: RiskLevel = RiskLevel.LOW,
) -> DeploymentStep:
    return DeploymentStep(
        id=step_id, title=title, description=description, dependencies=dependencies,
        timeout_seconds=max(1, int(timeout_seconds)), rollback=rollback, risk=risk,
    )


def _preflight_steps(res: ResourceAssignment, selection: StrategySelection) -> list[DeploymentStep]:
    settings = get_settings()
    base = settings.deployment_step_timeout_seconds
    artifact_names = ", ".join(ARTIFACT_LABELS[kind] for kind in selection.missing_artifacts) or "none"
    return [
        _step(
            "CHECK_SERVER", "Check server readiness",
            "Confirm the target server is registered, reachable, and reports the runtime facts this "
            f"strategy needs before anything is written to {res.deployment_path}.",
            [], 60, "No change has been made; the deployment is abandoned.", RiskLevel.LOW,
        ),
        _step(
            "CREATE_RELEASE", "Create release directory",
            f"Create the immutable release directory {res.release_directory} alongside the shared "
            f"environment file {res.env_file_path}.",
            ["CHECK_SERVER"], 60, "Remove the newly created release directory; the previous release stays active.", RiskLevel.LOW,
        ),
        _step(
            "SYNC_SOURCE", "Sync repository source",
            "Transfer the analyzed revision into the release directory. The revision is the one Part C "
            "already resolved, so the repository is never analyzed again.",
            ["CREATE_RELEASE"], base, "Delete the release directory contents and keep the previous release live.", RiskLevel.LOW,
        ),
        _step(
            "GENERATE_ARTIFACTS", "Write deployment artifacts",
            f"Write the artifacts this plan generated ({artifact_names}) into the release directory. "
            "Artifacts already committed to the repository are left untouched.",
            ["SYNC_SOURCE"], 120, "Remove the written artifacts from the release directory.", RiskLevel.LOW,
        ),
        _step(
            "VALIDATE_ARTIFACTS", "Re-validate artifacts on host",
            "Re-run artifact validation against the files as they landed on the server and stop the "
            "deployment if any error-level finding appears.",
            ["GENERATE_ARTIFACTS"], 60, "Abort before any service is started; nothing is running yet.", RiskLevel.LOW,
        ),
        _step(
            "PROVISION_RESOURCES", "Provision assigned resources",
            f"Reserve host port {res.host_port}, create the {', '.join(res.networks) or 'default'} network(s) "
            f"and the {len(res.volumes)} declared volume(s).",
            ["VALIDATE_ARTIFACTS"], 120, "Release the reserved port and remove any network or volume created by this step.", RiskLevel.MEDIUM,
        ),
    ]


def _closing_steps(res: ResourceAssignment, previous: str, strategy: DeploymentStrategy) -> list[DeploymentStep]:
    settings = get_settings()
    return [
        _step(
            "VERIFY_HEALTH", "Verify application health",
            f"Probe http://127.0.0.1:{res.host_port}{res.health_check_path} until it reports healthy or "
            "the timeout expires.",
            [previous], settings.deployment_health_timeout_seconds,
            "Stop the new service and restore the previously active release.", RiskLevel.MEDIUM,
        ),
        _step(
            "ATTACH_PROXY", "Attach reverse proxy",
            f"Publish {res.reverse_proxy_host} through the reverse proxy and point it at host port "
            f"{res.host_port}, then request a certificate.",
            ["VERIFY_HEALTH"], 120,
            "Restore the previous proxy configuration and reload the proxy.", RiskLevel.MEDIUM,
        ),
        _step(
            "ACTIVATE_RELEASE", "Activate release",
            f"Repoint {res.current_symlink} at {res.release_directory} so the new release becomes current.",
            ["ATTACH_PROXY"], 60,
            "Repoint the current symlink at the previous release and restart the service.", RiskLevel.HIGH,
        ),
        _step(
            "MARK_SUCCESS", "Mark deployment successful",
            "Record the release as active, retain the previous release for rollback, and publish the "
            "deployment result to the dashboard.",
            ["ACTIVATE_RELEASE"], 30,
            "No rollback is required; this step only records the outcome.", RiskLevel.LOW,
        ),
    ]


def _strategy_steps(strategy: DeploymentStrategy, res: ResourceAssignment, detection: dict[str, Any]) -> list[DeploymentStep]:
    settings = get_settings()
    build_timeout = settings.deployment_build_timeout_seconds
    # Install steps are governed by DEPLOYMENT_INSTALL_TIMEOUT_SECONDS, which is 0
    # by default and means "no deployment-level deadline". The number recorded on
    # the step is only the nominal expectation shown in the plan; the runner reads
    # the policy from settings, so a slow mirror no longer fails a deployment.
    install_timeout = settings.deployment_install_timeout_seconds
    install_note = (
        f"This step is capped at {install_timeout}s." if install_timeout > 0 else
        "This step has no deployment-level timeout: a slow mirror or a large lockfile is not a "
        "deployment failure. It is still supervised, so a stalled install is resumed and its process "
        "is never left running unattended."
    )
    # A plan still has to record a positive number; the effective policy above is
    # what the runner enforces.
    install_declared = install_timeout if install_timeout > 0 else build_timeout
    steps: list[DeploymentStep] = []

    if strategy is DeploymentStrategy.DOCKER:
        steps.append(_step(
            "BUILD_IMAGE", "Build container image",
            f"Build the image {res.image_name} from the Dockerfile in the release directory.",
            ["PROVISION_RESOURCES"], build_timeout,
            "Delete the partially built image layers; no container has started yet.", RiskLevel.MEDIUM,
        ))
        steps.append(_step(
            "START_SERVICE", "Start container",
            f"Start container {res.container_name} from {res.image_name}, publishing {res.host_port} to "
            f"container port {res.app_port} with an always-restart policy.",
            ["BUILD_IMAGE"], 180,
            "Stop and remove the new container, then restart the previous container.", RiskLevel.HIGH,
        ))
        return steps

    if strategy is DeploymentStrategy.DOCKER_COMPOSE:
        steps.append(_step(
            "PULL_IMAGES", "Pull compose images",
            "Pull every externally published image referenced by the compose file so the build step only "
            f"has to build first-party services. {install_note}",
            ["PROVISION_RESOURCES"], install_declared,
            "Remove the pulled images; nothing has started yet.", RiskLevel.LOW,
        ))
        steps.append(_step(
            "BUILD_IMAGE", "Build compose services",
            f"Build every compose service that declares a build context, tagging the application as "
            f"{res.image_name}.",
            ["PULL_IMAGES"], build_timeout,
            "Delete the partially built image layers; no service has started yet.", RiskLevel.MEDIUM,
        ))
        steps.append(_step(
            "START_SERVICE", "Start compose project",
            f"Bring the {res.app_slug} compose project up in dependency order and wait for every backing "
            "service healthcheck to pass.",
            ["BUILD_IMAGE"], 300,
            "Bring the compose project down and restart the previous project revision.", RiskLevel.HIGH,
        ))
        return steps

    if strategy is DeploymentStrategy.NATIVE:
        runtimes = normalize_runtimes(detection)
        runtime_label = runtimes.describe()
        declared = ", ".join(
            f"{runtime.label} (declared in {runtimes.source_for(runtime.id)})"
            for runtime in runtimes.declared()
        )
        steps.append(_step(
            "INSTALL_RUNTIME", "Ensure runtime present",
            f"Ensure {runtime_label} and its package manager "
            f"({detection.get('package_manager') or 'default'}) are installed at a compatible version. "
            "Each runtime is provisioned and then verified on its own before anything is built, and its "
            "exact version is recorded."
            + (f" Versions the repository declared: {declared}." if declared else "")
            + f" {install_note}",
            ["PROVISION_RESOURCES"], install_declared,
            "Leave the previously installed runtime untouched; no application change has occurred.", RiskLevel.MEDIUM,
        ))
        steps.append(_step(
            "INSTALL_DEPENDENCIES", "Install dependencies",
            f"Install the project dependencies for each detected ecosystem ({runtime_label}) into the "
            f"release directory from the committed lockfile. {install_note}",
            ["INSTALL_RUNTIME"], install_declared,
            "Discard the release directory dependency tree.", RiskLevel.LOW,
        ))
        # A compiled runtime must be built even when no build command was detected,
        # otherwise there is no artifact to start.
        primary = runtimes.primary
        compiled = primary is not None and primary.spec.compiled
        builds = bool(detection.get("build_cmd")) or compiled
        if builds:
            steps.append(_step(
                "BUILD_APPLICATION", "Build application",
                "Run the project build so compiled assets exist before the service unit is installed.",
                ["INSTALL_DEPENDENCIES"], build_timeout,
                "Discard the build output in the release directory.", RiskLevel.MEDIUM,
            ))
        if compiled:
            steps.append(_step(
                "VERIFY_BUILD_ARTIFACT", "Verify build artifact",
                f"Confirm the build produced a runnable {primary.label} artifact in the release before a "
                "start command is generated for it, so a missing or empty artifact stops the deployment "
                "here rather than at service start.",
                ["BUILD_APPLICATION"], 120,
                "Discard the build output; no service has been installed or started yet.", RiskLevel.LOW,
            ))
        if compiled:
            unit_dependency = "VERIFY_BUILD_ARTIFACT"
        elif builds:
            unit_dependency = "BUILD_APPLICATION"
        else:
            unit_dependency = "INSTALL_DEPENDENCIES"
        steps.append(_step(
            "INSTALL_SERVICE_UNIT", "Install service unit",
            f"Install the {res.service_name} systemd unit and reload the service manager so the unit is "
            "known but not yet started."
            + (" The start command is generated here from the artifact that was just verified."
               if compiled else ""),
            [unit_dependency], 120,
            "Remove the new unit file and reload the service manager.", RiskLevel.MEDIUM,
        ))
        steps.append(_step(
            "START_SERVICE", "Start service",
            f"Enable and start {res.service_name} bound to host port {res.host_port}.",
            ["INSTALL_SERVICE_UNIT"], 180,
            "Stop the new unit and restart the previously active unit.", RiskLevel.HIGH,
        ))
        return steps

    return steps


def compile_steps(selection: StrategySelection, resources: ResourceAssignment, detection: dict[str, Any]) -> list[DeploymentStep]:
    """Return the ordered, dependency-linked operations for this strategy."""
    steps = _preflight_steps(resources, selection)
    steps.extend(_strategy_steps(selection.strategy, resources, detection))
    steps.extend(_closing_steps(resources, "START_SERVICE", selection.strategy))
    steps = _insert_runtime_env_step(steps, resources)
    known = {step.id for step in steps}
    for step in steps:
        step.dependencies = [dep for dep in step.dependencies if dep in known]
    return steps


def _insert_runtime_env_step(steps: list[DeploymentStep], res: ResourceAssignment) -> list[DeploymentStep]:
    """Place the runtime environment generation immediately before startup.

    The environment file has to be written as late as possible: it is generated
    from the approved secret store, it lives outside the release, and regenerating
    it right before the service starts is what guarantees the running application
    sees the values the user most recently approved. Every strategy gets the step,
    because a container, a compose project and a systemd unit all read the same
    file.
    """
    index = next((position for position, step in enumerate(steps) if step.id == "START_SERVICE"), None)
    if index is None:
        return steps
    start = steps[index]
    env_step = _step(
        "GENERATE_RUNTIME_ENV", "Generate runtime environment",
        f"Write the approved environment values to {res.env_file_path} with mode 0600, outside the "
        "release directory, immediately before the application starts. The file is never committed, "
        "never included in an artifact, and never streamed; only variable names and secret "
        "references are recorded.",
        list(start.dependencies), 60,
        "Remove the generated environment file; no service has been started yet.", RiskLevel.LOW,
    )
    start.dependencies = ["GENERATE_RUNTIME_ENV"]
    return [*steps[:index], env_step, *steps[index:]]


def _collect_warnings(detection: dict[str, Any], selection: StrategySelection, resources: ResourceAssignment, artifacts) -> list[str]:
    warnings: list[str] = []
    confidence = detection.get("confidence")
    if isinstance(confidence, (int, float)) and confidence < LOW_CONFIDENCE_THRESHOLD:
        warnings.append(
            f"Part C reported {round(float(confidence) * 100)}% detection confidence; review the strategy "
            "before running this plan."
        )
    if not detection.get("start_cmd"):
        warnings.append("No start command was detected; the planner used the runtime default.")
    else:
        rejected = is_unsafe_start_command(detection.get("start_cmd"))
        if rejected:
            warnings.append(
                f"The detected start command was not used because {rejected}. A start command is "
                "generated instead, after the build, from the artifact that actually exists."
            )
    runtimes = normalize_runtimes(detection)
    if len(runtimes.runtimes) > 1:
        primary = runtimes.primary
        others = ", ".join(r.label for r in runtimes.build_only)
        warnings.append(
            f"This project needs several runtimes ({runtimes.describe()}). "
            f"{primary.label if primary else 'The primary runtime'} serves the application; {others} "
            f"{'is' if len(runtimes.build_only) == 1 else 'are'} installed and built but not supervised."
        )
    for unknown in runtimes.unsupported:
        warnings.append(
            f"Runtime '{unknown}' is not supported for native deployment; the capability scan will block "
            "this plan unless the server already provides it."
        )
    if not detection.get("port"):
        warnings.append(f"No port was detected; port {resources.app_port} was assumed from the runtime default.")
    warnings.extend(_environment_warnings(detection, resources))
    for artifact in artifacts:
        if artifact.status is ArtifactStatus.FAILED:
            warnings.append(f"{ARTIFACT_LABELS[artifact.kind]} could not be generated: {artifact.note}")
        if artifact.validation:
            warnings.extend(artifact.validation.warnings)
    return list(dict.fromkeys(warnings))


def _environment_warnings(detection: dict[str, Any], resources: ResourceAssignment) -> list[str]:
    """Surface genuinely required environment variables that are missing.

    The deployment halts before startup when a required value is missing, so
    saying so at planning time is what lets a user fix it without a failed run.
    Only HIGH-confidence required variables with no default are surfaced.
    """
    warnings: list[str] = []
    discovery = detection.get("env_discovery") or {}
    variables = classify_environment(schema_from_detection(detection))
    required = [item.name for item in variables if item.required]
    secrets = [item.name for item in variables if item.required and item.is_secret]

    if required:
        warnings.append(
            f"{len(required)} environment variable(s) are required before this application can start: "
            f"{', '.join(required[:10])}"
            f"{f' and {len(required) - 10} more' if len(required) > 10 else ''}. "
            f"Enter their values in LaunchForge; they are stored encrypted and written to "
            f"{resources.env_file_path} on the server immediately before startup."
        )
    if secrets:
        warnings.append(
            f"{len(secrets)} required variable(s) are secrets and are stored encrypted, referenced by "
            f"ID, and never written to a log, an event or an artifact: {', '.join(secrets[:10])}."
        )
    for note in discovery.get("notes") or []:
        warnings.append(str(note))
    return warnings


def build_deployment_plan(
    repository_url: str,
    detection: dict[str, Any],
    commit_sha: str | None = None,
    job_id: str | None = None,
    inventory: Iterable[str] = (),
    existing_contents: dict[str, str] | None = None,
    taken_ports: Iterable[int] = (),
    existing_allocation: dict[str, Any] | None = None,
    requested_strategy: str | None = None,
) -> DeploymentPlan:
    """Turn one repository analysis into a complete deployment plan."""
    if not repository_url:
        raise DeploymentPlanningError("A repository URL is required to build a deployment plan.")
    detection = dict(detection or {})
    inventory = list(inventory or [])

    selection = select_strategy(detection, inventory, requested_strategy)
    resources = assign_resources(
        repository_url=repository_url, detection=detection, strategy=selection.strategy,
        commit_sha=commit_sha, taken_ports=taken_ports, existing_allocation=existing_allocation,
    )
    artifacts = generate_artifacts(selection, detection, resources, inventory, existing_contents)
    validations = [artifact.validation for artifact in artifacts if artifact.validation]
    steps = compile_steps(selection, resources, detection)
    warnings = _collect_warnings(detection, selection, resources, artifacts)
    errors = [error for validation in validations for error in validation.errors]
    errors.extend(
        f"{ARTIFACT_LABELS[artifact.kind]} is required by the {selection.strategy.value} strategy but could not be produced."
        for artifact in artifacts if artifact.status is ArtifactStatus.FAILED
    )

    highest_risk = RiskLevel.LOW
    for step in steps:
        if _RISK_ORDER[step.risk] > _RISK_ORDER[highest_risk]:
            highest_risk = step.risk

    # Pre-execution consistency: no step may assume a path no earlier step
    # creates (e.g. a unit WorkingDirectory under the `current` pointer,
    # which only exists after activation). Fail at planning time, not on
    # the user's server.
    plan_dict = {
        "strategy": selection.model_dump(mode="json"),
        "resources": resources.model_dump(mode="json"),
        "steps": [step.model_dump(mode="json") for step in steps],
        "artifacts": [artifact.model_dump(mode="json") for artifact in artifacts],
    }
    errors.extend(validate_plan_consistency(plan_dict))

    summary = PlanSummary(
        total_steps=len(steps),
        total_artifacts=len(artifacts),
        generated_artifacts=sum(1 for a in artifacts if a.status is ArtifactStatus.GENERATED),
        reused_artifacts=sum(1 for a in artifacts if a.status is ArtifactStatus.REUSED),
        failed_artifacts=sum(1 for a in artifacts if a.status is ArtifactStatus.FAILED),
        total_warnings=len(warnings),
        total_errors=len(errors),
        estimated_duration_seconds=sum(step.timeout_seconds for step in steps),
        highest_risk=highest_risk,
    )
    return DeploymentPlan(
        plan_id=str(uuid4()), job_id=job_id, repository_url=repository_url, commit_sha=commit_sha,
        generated_at=datetime.utcnow(), planner_version=PLANNER_VERSION, valid=not errors,
        detection=detection, strategy=selection, artifacts=artifacts, validations=validations,
        resources=resources, steps=steps, warnings=warnings,
        errors=list(dict.fromkeys(errors)), summary=summary,
    )


# ── Persistence helpers ────────────────────────────────────────────────────

def _allocation_context(db: Session, repository_url: str) -> tuple[list[int], dict[str, Any] | None]:
    """Return ports already claimed by other repositories and this repository's own allocation."""
    taken: list[int] = []
    own: dict[str, Any] | None = None
    try:
        records = db.query(DeploymentPlanRecord).order_by(DeploymentPlanRecord.created_at.desc()).all()
    except SQLAlchemyError:
        logger.exception("Could not read existing deployment plans for port allocation")
        return taken, None
    for record in records:
        resources = (record.plan or {}).get("resources") or {}
        port = resources.get("host_port")
        if record.repository_url == repository_url:
            if own is None:
                own = resources
            continue
        if isinstance(port, int):
            taken.append(port)
    return taken, own


def save_plan(db: Session, plan: DeploymentPlan) -> DeploymentPlanRecord:
    record = DeploymentPlanRecord(
        id=plan.plan_id, job_id=plan.job_id, repository_url=plan.repository_url,
        commit_sha=plan.commit_sha, strategy=plan.strategy.strategy.value,
        valid=plan.valid, plan=plan.model_dump(mode="json"),
    )
    db.add(record)
    db.commit()
    return record


def plan_repository(
    db: Session,
    repository_url: str,
    detection: dict[str, Any],
    commit_sha: str | None = None,
    job_id: str | None = None,
    inventory: Iterable[str] = (),
    existing_contents: dict[str, str] | None = None,
    persist: bool = True,
    requested_strategy: str | None = None,
) -> DeploymentPlan:
    """Build - and by default store - the deployment plan for one analysis."""
    taken_ports, existing_allocation = _allocation_context(db, repository_url)
    plan = build_deployment_plan(
        repository_url=repository_url, detection=detection, commit_sha=commit_sha, job_id=job_id,
        inventory=inventory, existing_contents=existing_contents,
        taken_ports=taken_ports, existing_allocation=existing_allocation,
        requested_strategy=requested_strategy,
    )
    if persist:
        try:
            save_plan(db, plan)
        except SQLAlchemyError:
            db.rollback()
            logger.exception("Could not persist deployment plan for %s", repository_url)
    return plan


def latest_plan_for_job(db: Session, job_id: str) -> DeploymentPlanRecord | None:
    return (
        db.query(DeploymentPlanRecord)
        .filter(DeploymentPlanRecord.job_id == job_id)
        .order_by(DeploymentPlanRecord.created_at.desc())
        .first()
    )


def latest_plan_for_repository(db: Session, repository_url: str) -> DeploymentPlanRecord | None:
    return (
        db.query(DeploymentPlanRecord)
        .filter(DeploymentPlanRecord.repository_url == repository_url)
        .order_by(DeploymentPlanRecord.created_at.desc())
        .first()
    )
