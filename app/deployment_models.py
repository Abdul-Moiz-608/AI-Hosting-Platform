"""Part D - typed contracts for the deployment planning engine.

These models describe a *plan* only.  Nothing in this module connects to a
server, runs a command, or touches a checked-out repository.  The engine
consumes the ``RepositoryAnalysis`` produced by Part C and emits a
``DeploymentPlan`` that later stages can execute.
"""
from __future__ import annotations

from datetime import datetime
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field


class DeploymentStrategy(str, Enum):
    DOCKER = "DOCKER"
    DOCKER_COMPOSE = "DOCKER_COMPOSE"
    NATIVE = "NATIVE"


class ArtifactKind(str, Enum):
    DOCKERFILE = "DOCKERFILE"
    DOCKER_COMPOSE = "DOCKER_COMPOSE"
    CADDYFILE = "CADDYFILE"
    NGINX_CONF = "NGINX_CONF"
    SYSTEMD_SERVICE = "SYSTEMD_SERVICE"
    PROCFILE = "PROCFILE"


class ArtifactSource(str, Enum):
    EXISTING = "EXISTING"
    TEMPLATE = "TEMPLATE"
    LLM = "LLM"
    UNAVAILABLE = "UNAVAILABLE"


class ArtifactStatus(str, Enum):
    REUSED = "REUSED"
    GENERATED = "GENERATED"
    FAILED = "FAILED"


class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class StrategySelection(BaseModel):
    """Output of the deterministic strategy rule chain."""

    model_config = ConfigDict(extra="forbid")
    strategy: DeploymentStrategy
    rule_id: str
    reason: str
    required_artifacts: list[ArtifactKind] = Field(default_factory=list)
    missing_artifacts: list[ArtifactKind] = Field(default_factory=list)
    existing_artifacts: list[ArtifactKind] = Field(default_factory=list)
    detected_files: list[str] = Field(default_factory=list)


class ArtifactValidation(BaseModel):
    """Result of validating a single artifact before it is used."""

    model_config = ConfigDict(extra="forbid")
    kind: ArtifactKind
    path: str
    valid: bool = True
    warnings: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)


class GeneratedArtifact(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: ArtifactKind
    path: str
    status: ArtifactStatus
    source: ArtifactSource
    content: str | None = None
    size_bytes: int = 0
    language: str = "text"
    note: str = ""
    validation: ArtifactValidation | None = None


class VolumeMount(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str
    target: str
    driver: str = "local"


class ResourceAssignment(BaseModel):
    """Every allocation the executor needs, resolved without collisions."""

    model_config = ConfigDict(extra="forbid")
    app_slug: str
    service_name: str
    # Linux system user/group the native unit runs as (<=32 chars; derived
    # from service_name, which itself may be longer).
    service_user: str = ""
    container_name: str
    image_name: str
    app_port: int = Field(ge=1, le=65535)
    host_port: int = Field(ge=1, le=65535)
    deployment_path: str
    release_directory: str
    current_symlink: str
    env_file_path: str
    volumes: list[VolumeMount] = Field(default_factory=list)
    networks: list[str] = Field(default_factory=list)
    reverse_proxy_host: str
    health_check_path: str = "/"
    # Ordered probe candidates: analysis-detected route first, then common
    # health endpoints. VERIFY_HEALTH auto-discovers among these and the
    # discovered path is persisted back into health_check_path, so a
    # missing root route never fails a deployment or asks the user to
    # add one.
    health_candidates: list[str] = Field(default_factory=list)
    # Route verified 2xx/3xx at deploy time; primary live link points here.
    verified_path: str = ""
    candidate_paths: list[str] = Field(default_factory=list)
    static_output_dir: str = ""
    reused_allocation: bool = False


class DeploymentStep(BaseModel):
    """One named operation. Never a shell command."""

    model_config = ConfigDict(extra="forbid")
    id: str
    title: str
    description: str
    dependencies: list[str] = Field(default_factory=list)
    timeout_seconds: int = Field(ge=1)
    rollback: str
    risk: RiskLevel = RiskLevel.LOW


class PlanSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")
    total_steps: int = 0
    total_artifacts: int = 0
    generated_artifacts: int = 0
    reused_artifacts: int = 0
    failed_artifacts: int = 0
    total_warnings: int = 0
    total_errors: int = 0
    estimated_duration_seconds: int = 0
    highest_risk: RiskLevel = RiskLevel.LOW


class DeploymentPlan(BaseModel):
    model_config = ConfigDict(extra="forbid")
    plan_id: str
    job_id: str | None = None
    repository_url: str
    commit_sha: str | None = None
    generated_at: datetime
    planner_version: str = "1.0.0"
    valid: bool = True
    detection: dict = Field(default_factory=dict)
    strategy: StrategySelection
    artifacts: list[GeneratedArtifact] = Field(default_factory=list)
    validations: list[ArtifactValidation] = Field(default_factory=list)
    resources: ResourceAssignment
    steps: list[DeploymentStep] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    summary: PlanSummary = Field(default_factory=PlanSummary)
