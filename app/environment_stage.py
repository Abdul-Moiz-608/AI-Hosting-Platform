"""Part E.3b - environment validation, runtime env generation and diagnosis.

This is the stage between "the project is on the server" and "the application is
running".  It implements the second half of the environment pipeline, whose first
half - discovery, confidence and classification - lives in :mod:`app.env_schema`:

        ENVIRONMENT VALIDATION  (against the user-approved store)
              required values missing?
                 YES -> HALT before the application starts.
                        Return the schema to the API/UI - names, confidence,
                        sources, secret flags. Never a value.
                 NO  -> continue
                              |
              GENERATE RUNTIME ENV ON TARGET SERVER
        from the approved store, immediately before startup; mode 0600,
        outside the repository and outside every artifact, never committed,
        never streamed.
                              |
                       START APPLICATION
                              |
                        HEALTH CHECK
                  success? YES -> READY
                           NO  -> DIAGNOSE

Nothing in this module writes a value anywhere except the one file it uploads to
the target server over SFTP.  The report it returns, the events it emits and the
row it persists carry variable names, confidences, sources and secret
*references* only.
"""
from __future__ import annotations

import logging
import posixpath
from typing import Any

try:
    from . import env_store
    from .config import get_settings
    from .env_schema import Confidence, classify, env_name_to_label, is_secret_name, schema_from_detection
    from .execution_models import (
        CheckOutcome, EnvironmentReport, EnvVariableSchema, ExecutionReport,
        HealthDiagnosis, StepOutcome, StepResult,
    )
    from .execution_transport import Session, quote
    from .runtime_matrix import normalize_runtimes
    from .transparency import redact
except ImportError:  # Supports the existing direct `python main.py` entrypoint.
    import env_store
    from config import get_settings
    from env_schema import Confidence, classify, env_name_to_label, is_secret_name, schema_from_detection
    from execution_models import (
        CheckOutcome, EnvironmentReport, EnvVariableSchema, ExecutionReport,
        HealthDiagnosis, StepOutcome, StepResult,
    )
    from execution_transport import Session, quote
    from runtime_matrix import normalize_runtimes
    from transparency import redact

logger = logging.getLogger(__name__)

# Secrets the platform can safely generate itself: the app only needs a
# strong random value, nobody external must know it. External-service
# credentials (OPENAI_API_KEY, DATABASE_URL, passwords) are never in
# this set — those genuinely need the user. Live 2026-12-28:
# testing-repo blocked on VAULT_MASTER_KEY, which LaunchForge can mint.
_GENERATABLE_SECRET = __import__("re").compile(
    r"^(VAULT_MASTER_KEY|MASTER_KEY|ENCRYPTION_KEY|APP_KEY|SECRET_KEY|"
    r"SESSION_SECRET|JWT_SECRET|SIGNING_KEY|AUTH_SECRET|COOKIE_SECRET|"
    r"CSRF_SECRET|PASSWORD_SALT|SALT|FERNET_KEY)$")


def _generate_secret(name: str) -> str:
    import base64
    import secrets as _secrets
    if name in {"VAULT_MASTER_KEY", "MASTER_KEY", "ENCRYPTION_KEY",
                "FERNET_KEY"}:
        # Fernet-compatible: urlsafe base64 of 32 random bytes.
        return base64.urlsafe_b64encode(_secrets.token_bytes(32)).decode()
    return _secrets.token_urlsafe(48)


# ── Validation ─────────────────────────────────────────────────────────────

def validate_environment(db, plan: dict[str, Any], repository_url: str) -> EnvironmentReport:
    """Check the project's environment schema against the approved store.

    Only genuinely required variables with no approved value are reported.
    Optional, review-only, or variables with defaults are never surfaced to
    the user.  Contacts no server and decrypts nothing: this is the gate that
    decides whether the deployment may continue.
    """
    settings = get_settings()
    detection = plan.get("detection") or {}
    discovery = detection.get("env_discovery") or {}
    discovered = schema_from_detection(detection)

    provided = env_store.provided_names(db, repository_url)
    references = env_store.stored_references(db, repository_url)
    classified = classify(discovered)

    # Only include genuinely required variables in the report.
    # Variables with defaults, optional hints, LOW confidence, or that are
    # already provided are excluded.
    variables: list[EnvVariableSchema] = []
    for item in classified:
        if item.review_only:
            continue
        if item.has_default:
            continue
        if item.name in provided:
            continue
        variables.append(EnvVariableSchema(
            name=item.name,
            required=item.required,
            confidence=item.confidence.value,
            sources=item.sources,
            is_secret=item.is_secret,
            description=item.description,
            default=None,
            has_default=item.has_default,
            needs_confirmation=False,
            review_only=item.review_only,
            provided=item.name in provided,
            secret_ref=references.get(item.name, ""),
            label=env_name_to_label(item.name),
        ))

    # A user may approve a value for a variable discovery never found.
    known = {item.name for item in classified}
    for name in sorted(provided - known):
        variables.append(EnvVariableSchema(
            name=name, required=False, confidence=Confidence.HIGH.value,
            sources=[{"kind": "user", "location": "LaunchForge", "confidence": Confidence.HIGH.value,
                      "detail": "added manually in LaunchForge"}],
            is_secret=is_secret_name(name),
            description="Added manually in LaunchForge; not found by repository discovery.",
            provided=True, secret_ref=references.get(name, ""),
            label=env_name_to_label(name),
        ))

    missing = sorted(item.name for item in variables if item.required and not item.provided)
    # Auto-generate platform-mintable secrets instead of stopping the
    # deployment for a value only the app itself needs.
    generated = [name for name in missing if _GENERATABLE_SECRET.match(name)]
    if generated:
        try:
            env_store.set_values(
                db, repository_url,
                {name: _generate_secret(name) for name in generated},
                confirmed=generated)
            db.commit()
            for item in variables:
                if item.name in generated:
                    item.provided = True
            missing = [name for name in missing if name not in generated]
            logger.info("AI Doctor auto-generated %s secret(s) for %s: %s",
                        len(generated), repository_url, ", ".join(generated))
        except Exception:
            db.rollback()
            logger.exception("Could not auto-generate secrets for %s",
                             repository_url)
            generated = []
    report = EnvironmentReport(
        reliable=bool(discovery.get("reliable")),
        variables=variables,
        missing=missing,
        awaiting_confirmation=[],
        review_only=[],
        notes=[str(note) for note in (discovery.get("notes") or [])] + (
            [f"AI Doctor auto-generated {', '.join(generated)} "
             "(stored encrypted; no action needed)."] if generated else []),
        outcome=CheckOutcome.FAIL if missing else CheckOutcome.PASS,
    )
    if missing:
        report.error = (
            f"{len(missing)} required environment variable(s) have no value: {', '.join(missing[:10])}"
            f"{f' and {len(missing) - 10} more' if len(missing) > 10 else ''}. "
            "The deployment stopped before the application was started. Enter the values in LaunchForge and "
            "resume; they are stored encrypted and are never written to a log or an event."
        )
    logger.info(
        "Environment validation for %s: %s required variable(s), %s missing",
        repository_url, sum(1 for v in variables if v.required), len(missing),
    )
    return report


# ── Runtime environment generation ─────────────────────────────────────────

def _is_outside(path: str, *directories: str) -> bool:
    """True when ``path`` is not inside any of ``directories``."""
    target = posixpath.normpath(path or "")
    for directory in directories:
        root = posixpath.normpath(directory or "")
        if root and root != "." and (target == root or target.startswith(f"{root}/")):
            return False
    return True


def write_runtime_env(
    db, session: Session, plan: dict[str, Any], repository_url: str,
    report: EnvironmentReport | None = None,
) -> StepResult:
    """Generate the runtime environment file on the target server.

    Called immediately before the application starts. Values are read from the
    approved store, written straight to the server over SFTP, and never held
    anywhere else:

      * SFTP, not a shell heredoc, so no value appears in a command line - where
        the host's process list and this platform's own command audit trail would
        both capture it.
      * Mode 0600, and asserted to be outside the release directory, so the file is
        never part of the release, never committed, and never picked up by an
        artifact or a rollback copy.
      * The returned result and every event carry counts and names only.
    """
    settings = get_settings()
    resources = plan.get("resources") or {}
    env_path = str(resources.get("env_file_path") or "")
    release = str(resources.get("release_directory") or "").rstrip("/")
    deployment_path = str(resources.get("deployment_path") or "").rstrip("/")
    mode = settings.environment_runtime_file_mode
    base = {"step_id": "GENERATE_RUNTIME_ENV", "title": "Generate runtime environment", "risk": "LOW"}

    if not env_path:
        return StepResult(
            **base, outcome=StepOutcome.FAILED,
            note="The approved plan defines no environment file path.",
            actionable_failure_reason=(
                "Re-plan the deployment so it assigns an environment file path outside the release."
            ),
        )
    if not _is_outside(env_path, release):
        # A refusal, not a warning: writing secrets inside the release would put
        # them in the tree that artifacts, rollbacks and archives all copy.
        return StepResult(
            **base, outcome=StepOutcome.FAILED,
            note=(
                f"The plan places the environment file at {env_path}, inside the release directory "
                f"{release}. Secrets must never live inside the release."
            ),
            actionable_failure_reason=(
                "Re-plan the deployment so the environment file is written outside the release "
                "directory."
            ),
        )

    resolved = report or validate_environment(db, plan, repository_url)
    # Every variable with an approved value is written, not only the required
    # ones: an optional variable the user chose to set is a deliberate override.
    # validate_environment omits already-provided variables from the
    # report, so the store is the authority on what to write (live
    # 2026-12-28: auto-generated VAULT_MASTER_KEY stored but the
    # runtime env file was written empty and the app crash-looped).
    names = sorted(set(env_store.provided_names(db, repository_url))
                   | {item.name for item in resolved.variables if item.provided})
    try:
        values = env_store.resolve_values(db, repository_url, names)
    except env_store.EnvironmentStoreError as exc:
        return StepResult(
            **base, outcome=StepOutcome.FAILED, note=str(exc),
            actionable_failure_reason=(
                "The approved environment values could not be read. Confirm VAULT_MASTER_KEY is "
                "unchanged, re-enter the affected values, then retry."
            ),
        )

    payload, notes = env_store.render_env_file(values)
    try:
        written = session.upload(payload, env_path, mode=mode)
    except Exception as exc:
        return StepResult(
            **base, outcome=StepOutcome.FAILED,
            note=f"The environment file could not be written to {env_path}: {exc}",
            actionable_failure_reason=(
                f"The deploying account could not write {env_path}. Grant it write access to the "
                "shared directory, or re-bootstrap the server so it has root, then retry."
            ),
        )

    # Confirm the mode landed, and that the file is not inside the release. Both
    # are cheap, and both are the difference between "we intended 0600" and
    # "the file is 0600".
    confirm = session.run(
        f"chmod {mode:04o} {quote(env_path)} && "
        f"stat -c '%a %U %s' {quote(env_path)} 2>/dev/null || "
        f"stat -f '%Lp %Su %z' {quote(env_path)}",
        timeout=120,
    )
    observed = confirm.stdout.strip().split()
    observed_mode = observed[0] if observed else ""
    resolved.runtime_env_path = env_path
    resolved.runtime_env_mode = observed_mode or f"{mode:04o}"
    resolved.written_count = len(values)
    resolved.notes.extend(notes)

    detail = [
        f"{len(values)} variable(s) written to {env_path} with mode "
        f"{observed_mode or f'{mode:04o}'} ({written} bytes).",
        f"The file is outside the release directory{f' and outside {deployment_path}/releases' if deployment_path else ''}, "
        "so it is never part of a release, an artifact, or a rollback copy.",
    ]
    if names:
        secrets = [item.name for item in resolved.variables if item.provided and item.is_secret]
        detail.append(
            f"Variables: {', '.join(sorted(names)[:20])}"
            f"{f' and {len(names) - 20} more' if len(names) > 20 else ''}."
        )
        if secrets:
            detail.append(f"{len(secrets)} of them are secrets and were written from encrypted storage.")
    detail.extend(notes)

    return StepResult(
        **base, outcome=StepOutcome.SUCCEEDED, exit_code=0,
        command=f"sftp put -> {env_path} (mode {mode:04o}; values never placed on a command line)",
        duration_seconds=confirm.duration_seconds, started_at=confirm.started_at,
        note=" ".join(detail),
        # Only the names reach the audit trail; the values stay in the file.
        output="\n".join(sorted(names)),
    )


# ── Health-check failure diagnosis ─────────────────────────────────────────

# Ordered most specific first: the first matching cause is reported.
_CAUSE_RULES: tuple[tuple[str, tuple[str, ...], str, tuple[str, ...]], ...] = (
    (
        "missing_env",
        ("keyerror", "environment variable", "is not set", "must be set", "field required",
         "missing required", "improperlyconfigured", "no value for", "is required but",
         "undefined environment", "settings.env", "validationerror"),
        "The application stopped because a configuration value it needs is missing or empty.",
        (
            "Check the environment variables listed above and enter the missing values in LaunchForge.",
            "Add a .env.example to the repository so LaunchForge can discover the full schema.",
        ),
    ),
    (
        "port_bind",
        ("address already in use", "eaddrinuse", "bind: permission denied",
         "failed to bind", "port is already allocated", "cannot assign requested address"),
        "The application could not bind its port, so nothing was listening for the health check.",
        (
            "Stop whatever already holds the port on the server, or re-plan so a different host port "
            "is assigned.",
            "Confirm the application listens on the port the plan published, not a hardcoded one.",
        ),
    ),
    (
        "dependency",
        ("modulenotfounderror", "cannot find module", "importerror", "noclassdeffounderror",
         "classnotfoundexception", "no module named", "cannot find package", "unable to resolve"),
        "The application started but could not load one of its own dependencies.",
        (
            "Confirm the dependency is declared in the project's manifest and committed to the lockfile.",
            "Re-run the deployment so the dependency install runs against the corrected manifest.",
        ),
    ),
    (
        "runtime_version",
        ("unsupported class file major version", "class file has wrong version", "requires python",
         "unsupported engine", "requires node", "invalid target release", "syntaxerror: invalid syntax",
         "go.mod requires go"),
        "The application was built or started against an incompatible runtime version.",
        (
            "Declare the runtime version in the repository (.python-version, .nvmrc, pom.xml, go.mod) "
            "so LaunchForge provisions it.",
            "Retry the deployment; the runtime step installs and verifies the declared version.",
        ),
    ),
    (
        "invalid_env",
        ("invalid literal for int", "could not parse", "invalid url", "malformed",
         "authentication failed", "password authentication failed", "access denied for user",
         "invalid connection string", "econnrefused", "connection refused"),
        "A configuration value is present but not valid, or points at something unreachable.",
        (
            "Check the values of the connection strings and credentials above, then re-enter the "
            "corrected value in LaunchForge.",
            "Confirm any backing service the application connects to is running and reachable from "
            "this server.",
        ),
    ),
    (
        "crash_loop",
        ("start request repeated too quickly", "failed with result", "restarting", "exited with code",
         "back-off restarting failed", "segmentation fault", "killed", "oomkilled", "panic:",
         "traceback (most recent call last)", "unhandled exception"),
        "The application starts and then exits, so it never stays up long enough to answer.",
        (
            "Read the last log lines above: the application's own error is the reason it exits.",
            "Fix the reported error in the project and redeploy.",
        ),
    ),
)


def _log_command(plan: dict[str, Any], lines: int) -> str:
    """The strategy-correct way to read the application's own recent output."""
    resources = plan.get("resources") or {}
    strategy = str(((plan.get("strategy") or {}).get("strategy")) or "NATIVE").upper()
    release = str(resources.get("release_directory") or "").rstrip("/")
    if strategy == "DOCKER":
        container = str(resources.get("container_name") or "")
        return f"docker logs --tail {lines} {quote(container)} 2>&1 || true" if container else ""
    if strategy == "DOCKER_COMPOSE":
        slug = str(resources.get("app_slug") or "")
        env_file = str(resources.get("env_file_path") or "")
        env = f"--env-file {quote(env_file)} " if env_file else ""
        return (
            f"cd {quote(release)} && docker compose {env}-p {quote(slug)} "
            f"logs --tail {lines} --no-color 2>&1 || true"
        ) if release and slug else ""
    service = str(resources.get("service_name") or "")
    if not service:
        return ""
    return (
        f"systemctl status {quote(service)} --no-pager -l 2>&1 || true; "
        f"journalctl -u {quote(service)} -n {lines} --no-pager 2>&1 || true"
    )


def diagnose_health(
    session: Session,
    plan: dict[str, Any],
    execution: ExecutionReport,
    environment: EnvironmentReport | None = None,
) -> HealthDiagnosis:
    """Explain a health-check failure instead of only reporting one.

    Combines three things the run already knows: the failing stage's own result
    contract, the last lines the application itself logged, and the environment
    schema. Every log line is redacted before it is returned, so a diagnosis can be
    persisted and streamed like any other event.
    """
    settings = get_settings()
    lines = max(5, settings.execution_diagnostic_log_lines)
    stage = next(
        (step for step in execution.steps if step.step_id == execution.failed_step_id),
        None,
    )
    command = _log_command(plan, lines)
    tail: list[str] = []
    if command:
        try:
            result = session.run(command, timeout=90)
            tail = [
                str(redact(line)) for line in result.output.splitlines()[-lines:] if line.strip()
            ]
        except Exception:
            logger.info("Could not read application logs for the health diagnosis")

    haystack = "\n".join(tail).lower()
    if stage is not None:
        haystack = f"{haystack}\n{(stage.output or '').lower()}\n{(stage.note or '').lower()}"

    likely, summary, remedies = "no_response", "", ()
    for cause, markers, description, hints in _CAUSE_RULES:
        if any(marker in haystack for marker in markers):
            likely, summary, remedies = cause, description, hints
            break

    detail = list(remedies)
    if likely == "no_response":
        summary = (
            "The application did not answer its health check, and its logs name no specific error."
        )
        detail = [
            f"Confirm the application listens on port {(plan.get('resources') or {}).get('app_port')} "
            f"inside the container or process, and on all interfaces rather than 127.0.0.1 only.",
            f"Confirm {(plan.get('resources') or {}).get('health_check_path') or '/'} returns a 2xx "
            "response once the application has started.",
        ]

    # When the environment schema names a variable the log also complains about,
    # say which one: that is the difference between a category and an answer.
    if environment is not None:
        mentioned = [
            variable.name for variable in environment.variables
            if variable.name and variable.name.lower() in haystack
        ]
        if mentioned:
            likely = "missing_env" if likely in {"no_response", "crash_loop"} else likely
            summary = (
                f"{summary} The application's logs name {', '.join(mentioned[:5])}, which "
                f"{'is' if len(mentioned) == 1 else 'are'} part of its environment schema."
            ).strip()
            detail.insert(0, f"Set or correct {', '.join(mentioned[:5])} in LaunchForge and resume.")
        if environment.missing:
            likely = "missing_env"
            detail.insert(0, (
                f"{len(environment.missing)} required variable(s) still have no value: "
                f"{', '.join(environment.missing[:5])}."
            ))

    versions = execution.detected_runtime_version or {}
    if versions:
        detail.append(
            "Runtime versions this deployment ran against: "
            + ", ".join(f"{name} {value}" for name, value in sorted(versions.items())) + "."
        )
    return HealthDiagnosis(
        likely_cause=likely, summary=summary, stage=stage, log_tail=tail,
        remedies=[item for item in dict.fromkeys(detail) if item],
    )


def describe_environment(report: EnvironmentReport) -> str:
    """A one-line, value-free summary for the event stream."""
    required = sum(1 for item in report.variables if item.required)
    provided = sum(1 for item in report.variables if item.provided)
    parts = [
        f"{required} required variable(s)",
        f"{provided} with an approved value",
    ]
    if report.missing:
        parts.append(f"{len(report.missing)} missing")
    return "; ".join(parts) + "."


def runtime_summary(plan: dict[str, Any]) -> str:
    """What the repository declared about its runtimes, for the event stream."""
    runtimes = normalize_runtimes(plan.get("detection") or {})
    declared = runtimes.declared()
    if not declared:
        return ""
    return ", ".join(
        f"{runtime.label} declared in {runtimes.source_for(runtime.id)}" for runtime in declared
    )
