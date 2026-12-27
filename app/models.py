from datetime import datetime
from sqlalchemy import Boolean, DateTime, Integer, JSON, String, Text, Index
from sqlalchemy.orm import Mapped, mapped_column
try:
    from .database import Base
except ImportError:
    from database import Base


class Server(Base):
    __tablename__ = "servers"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    label: Mapped[str] = mapped_column(String(80))
    host: Mapped[str] = mapped_column(String(255))
    declared_provider: Mapped[str | None] = mapped_column(String(32), nullable=True)
    resolved_provider: Mapped[str | None] = mapped_column(String(32), nullable=True)
    provider_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    ssh_port: Mapped[int] = mapped_column(Integer, default=22)
    status: Mapped[str] = mapped_column(String(32), default="AWAITING_BOOTSTRAP")
    public_key: Mapped[str] = mapped_column(Text)
    encrypted_private_key: Mapped[str] = mapped_column(Text)
    token_digest: Mapped[str] = mapped_column(String(64), unique=True)
    token_expires_at: Mapped[datetime] = mapped_column(DateTime)
    # Set when the installer exchanges the bootstrap token for its configuration,
    # which makes that token single-use.
    token_used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    # Issued at handshake so the installed server can keep reporting heartbeats.
    agent_token_digest: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # Last time the server communicated with the API. Drives the displayed
    # connection status; the registration itself is never removed.
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    # SSH host key fingerprint trusted on first connection. A later connection
    # presenting a different key is refused. This is a public fingerprint, never
    # key material.
    host_key_fingerprint: Mapped[str | None] = mapped_column(String(128), nullable=True)
    facts: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    bootstrapped_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class DeploymentJob(Base):
    __tablename__ = "deployment_jobs"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    repository_url: Mapped[str] = mapped_column(String(255), index=True)
    owner: Mapped[str] = mapped_column(String(39))
    repo: Mapped[str] = mapped_column(String(100))
    state: Mapped[str] = mapped_column(String(32), default="QUEUED", index=True)
    retry_budget: Mapped[int] = mapped_column(Integer, default=3)
    repository_metadata: Mapped[dict] = mapped_column(JSON)
    # Deployment strategy chosen in the dashboard. NULL keeps the automatic
    # detection that ran before the selection step existed.
    strategy: Mapped[str | None] = mapped_column(String(32), nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    enqueued_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    # Part 1 doctor lifecycle only; no secrets or full model context are stored.
    doctor_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    doctor_detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    doctor_updated_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    # Part 2 result is redacted before persistence; it is the job-level doctor
    # report, kept separate from the execution run and never used as execution state.
    doctor_report: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    doctor_outcome: Mapped[str | None] = mapped_column(String(32), nullable=True)


Index("ix_deployment_jobs_repo_active", DeploymentJob.repository_url, DeploymentJob.state)


class RepositoryAnalysis(Base):
    __tablename__ = "repository_analyses"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    job_id: Mapped[str] = mapped_column(String(36), index=True)
    repository_url: Mapped[str] = mapped_column(String(255), index=True)
    commit_sha: Mapped[str] = mapped_column(String(40), index=True)
    detection: Mapped[dict] = mapped_column(JSON)
    inventory: Mapped[list | None] = mapped_column(JSON, nullable=True)
    analysis_source: Mapped[str] = mapped_column(String(32), default="rule_engine")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


Index("uq_repository_analysis_commit", RepositoryAnalysis.repository_url, RepositoryAnalysis.commit_sha, unique=True)


class DeploymentPlanRecord(Base):
    """Part D output: the deployment plan compiled from a repository analysis."""

    __tablename__ = "deployment_plans"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    job_id: Mapped[str | None] = mapped_column(String(36), index=True, nullable=True)
    repository_url: Mapped[str] = mapped_column(String(255), index=True)
    commit_sha: Mapped[str | None] = mapped_column(String(40), index=True, nullable=True)
    strategy: Mapped[str] = mapped_column(String(32), default="DOCKER")
    valid: Mapped[bool] = mapped_column(Boolean, default=True)
    plan: Mapped[dict] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


Index("ix_deployment_plans_repo_created", DeploymentPlanRecord.repository_url, DeploymentPlanRecord.created_at)


class DeploymentRun(Base):
    """Part E output: one execution attempt of an approved deployment plan.

    A run is created only after Gate 1 approval and records the four ordered
    stages separately, so a blocked capability scan is never confused with a
    broken project or a failed step.
    """

    __tablename__ = "deployment_runs"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    job_id: Mapped[str] = mapped_column(String(36), index=True)
    server_id: Mapped[str] = mapped_column(String(36), index=True)
    plan_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    phase: Mapped[str] = mapped_column(String(32), default="CAPABILITY")
    status: Mapped[str] = mapped_column(String(32), default="PENDING", index=True)
    capability: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    transfer: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    # Environment schema, secret references and the runtime file that was written.
    # Never any environment value.
    environment: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    validation: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    execution: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


Index("ix_deployment_runs_job_created", DeploymentRun.job_id, DeploymentRun.created_at)


class DeploymentEvent(Base):
    """Append-only audit record for one execution event.

    Rows are only ever inserted. Every message and payload is redacted before it
    reaches this table, so the permanent log can be read without exposing a
    secret.
    """

    __tablename__ = "deployment_events"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    run_id: Mapped[str] = mapped_column(String(36), index=True)
    # Monotonic per run, so the live stream and the audit log agree on order.
    seq: Mapped[int] = mapped_column(Integer, default=0)
    type: Mapped[str] = mapped_column(String(48))
    phase: Mapped[str | None] = mapped_column(String(32), nullable=True)
    step_id: Mapped[str | None] = mapped_column(String(48), nullable=True)
    level: Mapped[str] = mapped_column(String(16), default="INFO")
    message: Mapped[str] = mapped_column(Text)
    data: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


Index("ix_deployment_events_run_seq", DeploymentEvent.run_id, DeploymentEvent.seq)


class EnvironmentValue(Base):
    """One approved environment value for one repository, encrypted at rest.

    The row's ``id`` is the *secret reference*: it is what deployment events,
    plans, API responses and the dashboard are allowed to carry. ``encrypted_value``
    is ciphertext produced by the platform vault and is only ever decrypted inside
    :func:`app.env_store.resolve_values`, immediately before the runtime
    environment file is written to the target server.

    Values are never returned by any API, never logged, and never streamed.
    """

    __tablename__ = "environment_values"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    repository_url: Mapped[str] = mapped_column(String(255), index=True)
    # Exact-case variable name, as the project declared it.
    name: Mapped[str] = mapped_column(String(128), index=True)
    encrypted_value: Mapped[str] = mapped_column(Text)
    # Flagged from the name patterns and the discovery source hints.
    is_secret: Mapped[bool] = mapped_column(Boolean, default=False)
    # True when the user confirmed a MEDIUM-confidence variable should be
    # enforced. Recorded separately from the value so a variable can be confirmed
    # as "not needed" without one.
    confirmed: Mapped[bool] = mapped_column(Boolean, default=False)
    # True when a value is present. A confirmation-only row has none.
    has_value: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


Index(
    "uq_environment_values_repo_name",
    EnvironmentValue.repository_url, EnvironmentValue.name, unique=True,
)


class DoctorKnowledge(Base):
    """AI Doctor learning: failure signature -> approved fix -> outcome.

    One row per (signature, remediation). Successful fixes are ranked
    first for the same signature on future deployments; repeatedly
    failing ones are demoted. No secrets, no user code, no log bodies.
    """

    __tablename__ = "doctor_knowledge"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    signature: Mapped[str] = mapped_column(String(128), index=True)
    remediation_id: Mapped[str] = mapped_column(String(64), index=True)
    classification: Mapped[str] = mapped_column(String(48), default="")
    successes: Mapped[int] = mapped_column(Integer, default=0)
    failures: Mapped[int] = mapped_column(Integer, default=0)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


Index(
    "uq_doctor_knowledge_signature_fix",
    DoctorKnowledge.signature, DoctorKnowledge.remediation_id, unique=True,
)
