"""Part E - typed contracts for the deployment execution phase.

Part D compiled a ``DeploymentPlan`` of named operations.  Part E is what turns
that approved plan into a running application, in four explicitly separated
stages that must succeed in order:

    CAPABILITY -> TRANSFER -> VALIDATION -> EXECUTION

Installing dependencies is *not* deployment.  The ``TransferReport`` below
records the complete approved release that landed on the server, and the
``ValidationReport`` proves that release is not broken before any service is
started.
"""
from __future__ import annotations

from datetime import datetime
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field


class RunPhase(str, Enum):
    """Ordered stages of one execution run."""

    CAPABILITY = "CAPABILITY"
    TRANSFER = "TRANSFER"
    # Environment schema is validated against the approved secret store here. A
    # missing required value halts the run *before* the application is started.
    ENVIRONMENT = "ENVIRONMENT"
    VALIDATION = "VALIDATION"
    EXECUTION = "EXECUTION"
    DONE = "DONE"


class RunStatus(str, Enum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    # A gate refused to open. The run stopped before the next stage and the
    # server was left exactly as the previous stage found it.
    BLOCKED = "BLOCKED"
    # The run stopped because required environment values are missing. It is
    # distinct from BLOCKED because the user resolves it by entering values in
    # LaunchForge and resuming, not by changing the server or the project.
    NEEDS_ENVIRONMENT = "NEEDS_ENVIRONMENT"
    FAILED = "FAILED"
    SUCCEEDED = "SUCCEEDED"


class CheckOutcome(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    WARN = "WARN"
    SKIPPED = "SKIPPED"


class StepOutcome(str, Enum):
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    # Already satisfied by an earlier stage or not applicable to this host.
    SKIPPED = "SKIPPED"


class EventLevel(str, Enum):
    INFO = "INFO"
    WARN = "WARN"
    ERROR = "ERROR"


# ── E.1 Capability scanning ────────────────────────────────────────────────

class CapabilityCheck(BaseModel):
    """One requirement the approved plan places on the target server."""

    model_config = ConfigDict(extra="forbid")
    key: str
    label: str
    # What the plan needs, and what the server actually reported.
    required: str
    detected: str
    outcome: CheckOutcome = CheckOutcome.PASS
    # Present only when the check did not pass; this is what the user must fix.
    remedy: str = ""
    # False for advisory checks, which can warn but never block the run.
    blocking: bool = True
    # True when the AI Doctor has a deterministic, known-safe fix for this
    # failure (install a missing tool) that may run without an LLM call or a
    # user click. Hardware/identity failures are never auto-fixable.
    auto_fixable: bool = False
    # Human-readable name of that fix, e.g. "install python3-pip python3-venv".
    remediation: str = ""


class CapabilityRemediation(BaseModel):
    """One auto-fix the Doctor applied during the capability stage."""

    model_config = ConfigDict(extra="forbid")
    key: str
    label: str
    action: str
    # FIXED | FAILED | STILL_FAILING
    outcome: str = "FAILED"
    detail: str = ""
    attempt: int = 1


class CapabilityReport(BaseModel):
    model_config = ConfigDict(extra="forbid")
    server_id: str
    strategy: str
    outcome: CheckOutcome = CheckOutcome.PASS
    checks: list[CapabilityCheck] = Field(default_factory=list)
    # Flattened remedies for the blocking failures, in display order.
    required_upgrades: list[str] = Field(default_factory=list)
    # Auto-fixes applied before this report was finalised, in order.
    remediations: list[CapabilityRemediation] = Field(default_factory=list)
    probe_source: str = "ssh"
    scanned_at: datetime | None = None

    @property
    def passed(self) -> bool:
        return self.outcome is not CheckOutcome.FAIL


# ── E.2 Full project transfer ──────────────────────────────────────────────

class TransferredFile(BaseModel):
    model_config = ConfigDict(extra="forbid")
    path: str
    size_bytes: int = 0
    sha256: str = ""
    # REPOSITORY for approved-commit content, ARTIFACT for plan-generated files.
    origin: str = "REPOSITORY"


class TransferReport(BaseModel):
    """Proof that the complete approved release reached the server."""

    model_config = ConfigDict(extra="forbid")
    outcome: CheckOutcome = CheckOutcome.PASS
    commit_sha: str = ""
    release_directory: str = ""
    # True when an identical, complete release was already on the server and
    # the transfer was skipped (retry after a later-stage failure).
    reused: bool = False
    # Content fingerprint of the transferred payload (paths + sizes + hashes).
    fingerprint: str = ""
    total_files: int = 0
    total_bytes: int = 0
    repository_files: int = 0
    artifact_files: int = 0
    # Categories proving this is a project transfer, not a package install.
    categories: dict[str, int] = Field(default_factory=dict)
    manifest: list[TransferredFile] = Field(default_factory=list)
    # Files deliberately withheld (secrets, caches, vendored trees).
    excluded_paths: list[str] = Field(default_factory=list)
    excluded_count: int = 0
    warnings: list[str] = Field(default_factory=list)
    error: str = ""


# ── E.3 Project validation ─────────────────────────────────────────────────

class ValidationCheck(BaseModel):
    """One check run against the project as it actually landed on the server."""

    model_config = ConfigDict(extra="forbid")
    key: str
    label: str
    outcome: CheckOutcome = CheckOutcome.PASS
    # Where the user should look. Empty when the check passed.
    detail: str = ""
    location: str = ""
    # Redacted, truncated command output kept for the audit log.
    output: str = ""
    blocking: bool = True
    # "project" = the transferred code/manifests are wrong and the user must
    # fix them. "infrastructure" = the server environment prevented the check
    # (PEP 668 system Python, missing venv/pip, package-index network, ...);
    # those route to AI Doctor auto-remediation + retry, never to a
    # "your project has errors" block.
    category: str = "project"


class ValidationReport(BaseModel):
    model_config = ConfigDict(extra="forbid")
    outcome: CheckOutcome = CheckOutcome.PASS
    strategy: str = ""
    checks: list[ValidationCheck] = Field(default_factory=list)
    # Actionable "fix your project" messages for the blocking failures.
    failures: list[str] = Field(default_factory=list)
    error: str = ""

    @property
    def passed(self) -> bool:
        return self.outcome is not CheckOutcome.FAIL

    @property
    def infrastructure_failures(self) -> list[ValidationCheck]:
        return [c for c in self.checks
                if c.outcome is CheckOutcome.FAIL and c.category == "infrastructure"]

    @property
    def project_failures(self) -> list[ValidationCheck]:
        return [c for c in self.checks
                if c.outcome is CheckOutcome.FAIL and c.category != "infrastructure"]


# ── E.4 Step execution ─────────────────────────────────────────────────────

class StepDiagnostics(BaseModel):
    """Structured root-cause diagnostics for a failed step.

    This is the contract the dashboard renders instead of a bare exit code:
    what actually failed (``root_cause`` + the exact ``root_cause_lines``
    from the journal/app log), how LaunchForge classified it, the bounded
    redacted evidence it collected over SSH, which approved fixes were
    already tried, and the one exact ``next_action``.  Every text field is
    secret-redacted and length-bounded before it reaches this model.
    """

    model_config = ConfigDict(extra="forbid")
    root_cause: str = ""
    # Broad taxonomy: SYSTEMD | RUNTIME | PERMISSION | FILESYSTEM | NETWORK |
    # DNS | TLS | PORT_CONFLICT | DEPENDENCY | USER_CODE | USER_CONFIG |
    # DATABASE | CACHE | SERVER | ENVIRONMENT | UNKNOWN
    classification: str = "UNKNOWN"
    # INFRA | LAUNCHFORGE | USER — who owns the fix.
    owner: str = "INFRA"
    confidence: float = 0.0
    # Fine-grained signature, e.g. "systemd-203-exec", "module-not-found:flask".
    signature: str = ""
    # The exact error lines the classification rests on (traceback tail,
    # journal error lines), redacted, newest last.
    root_cause_lines: list[str] = Field(default_factory=list)
    # Bounded journal excerpt (last lines of `journalctl -u <unit> -n 100`).
    journal_excerpt: str = ""
    service_status: str = ""
    # systemd show properties, e.g. {"ExecMainStatus": "203", "Result": "exit-code"}.
    service_properties: dict[str, str] = Field(default_factory=dict)
    exec_main_status: str = ""
    result: str = ""
    unit_file: str = ""
    exec_start: str = ""
    working_directory: str = ""
    # Listening-socket lines for the app/host port (`ss -ltnp` filtered).
    port_status: str = ""
    directory_listing: str = ""
    app_log_tail: str = ""
    # Bounded resource snapshot (free/swapon/df) as context only; its rows
    # are never root-cause/exact-error lines.
    resources: str = ""
    # Bounded tail of the failed step's own log file (ls header stripped).
    step_log_tail: str = ""
    # Approved remediations already attempted for this step, in order:
    # {"remediation_id", "classification", "result": FIXED|FAILED, "detail"}.
    tried_fixes: list[dict] = Field(default_factory=list)
    # Approved remediation selected for this signature, when one exists.
    remediation_id: str = ""
    # The one exact action that resolves this failure.
    next_action: str = ""


class StepResult(BaseModel):
    """The result contract every stage returns, whatever it did.

    The fields below are the whole contract: what ran, how it ended, how long it
    took, which runtime version it ran against, and - when it failed - the one
    sentence that tells the user what to do. The real failing command and its real
    exit code are always preserved: a step whose piped command failed is never
    reported as a success.
    """

    model_config = ConfigDict(extra="forbid")
    step_id: str
    title: str
    outcome: StepOutcome = StepOutcome.SUCCEEDED
    # The exact command that ran, as it was sent to the server. Shell-quoted and
    # built only from the fixed step library, so it is safe to display.
    command: str = ""
    exit_code: int | None = None
    duration_seconds: float = 0.0
    started_at: str = ""
    attempts: int = 1
    # True when the step ran detached so it could survive a dropped SSH session.
    detached: bool = False
    # How many times a stalled or dropped long step had to be resumed.
    resumed: int = 0
    # True when the step was cancelled, and when it went silent past its budget.
    cancelled: bool = False
    stalled: bool = False
    note: str = ""
    # Bounded summary of the combined stdout/stderr, truncated for display only.
    output: str = ""
    # Separate streams are retained for the Doctor evidence contract. They are
    # bounded at serialization time and are never treated as an instruction.
    stdout: str = ""
    stderr: str = ""
    # SSH reports this as null when the remote command returned a normal exit
    # status. A signal is only populated when the transport can observe one.
    signal: int | None = None
    # Exact runtime versions this step ran against, keyed by runtime id. Recorded
    # by the provisioning step and carried forward, so a build failure can always
    # be traced to the toolchain it actually used.
    detected_runtime_version: dict[str, str] = Field(default_factory=dict)
    # One sentence naming what to change. Empty when the step succeeded.
    actionable_failure_reason: str = ""
    risk: str = "LOW"
    # Structured root-cause diagnostics on failure (journal excerpt,
    # classification, tried fixes, exact next action). None on success.
    diagnostics: StepDiagnostics | None = None


class ExecutionReport(BaseModel):
    model_config = ConfigDict(extra="forbid")
    outcome: CheckOutcome = CheckOutcome.PASS
    ssh_user: str = ""
    host_key_fingerprint: str = ""
    steps: list[StepResult] = Field(default_factory=list)
    completed_steps: int = 0
    total_steps: int = 0
    failed_step_id: str = ""
    error: str = ""
    # Every runtime version this run actually provisioned and verified.
    detected_runtime_version: dict[str, str] = Field(default_factory=dict)
    # Populated when the health check failed, so the dashboard can show *why*
    # rather than only that it did.
    diagnosis: "HealthDiagnosis | None" = None
    # Mirror of the failed step's diagnostics, so the dashboard/API can read
    # the root cause without scanning the step list.
    diagnostics: StepDiagnostics | None = None


# ── E.5 Environment schema, validation and secret references ───────────────

class EnvVariableSchema(BaseModel):
    """One variable's schema. This model never carries a configured value."""

    model_config = ConfigDict(extra="forbid")
    name: str
    required: bool = False
    # HIGH auto-requires, MEDIUM is not a reason to ask by itself, LOW is review-only.
    confidence: str = "LOW"
    sources: list[dict] = Field(default_factory=list)
    is_secret: bool = False
    description: str = ""
    # Present only when the project itself declared a default.
    default: str | None = None
    has_default: bool = False
    needs_confirmation: bool = False
    review_only: bool = False
    # True when an approved value exists in the secret store for this variable.
    provided: bool = False
    # Opaque store reference. Never the value itself.
    secret_ref: str = ""
    # Human-readable label derived from the variable name, e.g. "Database URL" for DATABASE_URL.
    label: str = ""


class EnvironmentReport(BaseModel):
    """Result of validating a project's environment schema against the store.

    Persisted with the run and streamed to the dashboard. It carries the schema,
    the secret *references*, and nothing else: no value from the store, the repo,
    or the server ever reaches this model.
    """

    model_config = ConfigDict(extra="forbid")
    outcome: CheckOutcome = CheckOutcome.PASS
    # True when a HIGH-confidence source described the schema. False means the
    # user is asked to add `.env.example` rather than shown guessed variables.
    reliable: bool = False
    variables: list[EnvVariableSchema] = Field(default_factory=list)
    # Names of required variables with no approved value. Non-empty means HALT.
    missing: list[str] = Field(default_factory=list)
    # MEDIUM-confidence variables awaiting the user's confirmation.
    awaiting_confirmation: list[str] = Field(default_factory=list)
    # LOW-confidence variables surfaced for review only, never enforced.
    review_only: list[str] = Field(default_factory=list)
    # Where the runtime env file was written, and how many variables it holds.
    runtime_env_path: str = ""
    runtime_env_mode: str = ""
    written_count: int = 0
    notes: list[str] = Field(default_factory=list)
    error: str = ""

    @property
    def passed(self) -> bool:
        return self.outcome is not CheckOutcome.FAIL


class HealthDiagnosis(BaseModel):
    """Why the health check failed, assembled from the stage contract and logs."""

    model_config = ConfigDict(extra="forbid")
    # missing_env | invalid_env | port_bind | crash_loop | dependency |
    # runtime_version | no_response | unknown
    likely_cause: str = "unknown"
    summary: str = ""
    # The stage contract of the step that failed, so the real command and exit
    # code stay attached to the diagnosis.
    stage: StepResult | None = None
    # Last N redacted log lines from the application itself.
    log_tail: list[str] = Field(default_factory=list)
    remedies: list[str] = Field(default_factory=list)


ExecutionReport.model_rebuild()
