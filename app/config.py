import re
from functools import lru_cache
from pathlib import Path

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def _unglue_env_value(value: object) -> object:
    """Repair a value glued to the next .env key.

    A .env without a trailing newline plus an older start script appending
    ``DOCTOR_URL=...`` produced ``GROQ_MODEL=openai/gpt-oss-120bDOCTOR_URL=
    http://127.0.0.1:8010`` on one line, which then showed verbatim in the
    Doctor status. Model names/URLs never contain ``KEY=``, so cut the
    value at a glued key assignment instead of propagating the corruption.
    """
    if not isinstance(value, str):
        return value
    cleaned = value.strip().strip('"').strip("'")
    glued = re.search(r"[A-Z][A-Z0-9_]{2,}=", cleaned)
    if glued:
        cleaned = cleaned[:glued.start()].strip()
    return cleaned


PROJECT_ROOT = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=PROJECT_ROOT / ".env", env_file_encoding="utf-8")
    app_name: str = "LaunchForge"
    # Terminal verbosity (LOG_LEVEL): info keeps deployment events and
    # errors visible while suppressing dashboard polling GETs; debug
    # shows every request including polling.
    log_level: str = "info"
    environment: str = "development"
    api_host: str = "0.0.0.0"
    
    api_port: int = 8000
    # External URL used by VPS bootstrap jobs. There is intentionally no localhost fallback.
    public_api_base_url: str = ""
    # Test/local-only escape hatch (default OFF): when true, a loopback
    # http://127.0.0.1:<port> PUBLIC_API_BASE_URL is accepted so a server
    # running on the same machine (local E2E proof, development) can run
    # the real bootstrap flow. Production validation is unchanged: without
    # this flag only an external HTTPS URL (or the tunnel) is accepted,
    # and even with it, non-loopback HTTP is still rejected.
    allow_local_bootstrap_base_url: bool = False
    pinggy_ssh_host: str = "free.pinggy.io"
    pinggy_ssh_port: int = 443
    pinggy_token: str = ""
    pinggy_timeout_seconds: int = 18  # legacy; per-provider cap below wins
    pinggy_health_path: str = "/api/health"
    vault_master_key: str
    # When set, dashboard/API routes require this token (Bearer or X-Admin-Token).
    # Leave empty only for trusted local development.
    admin_token: str = ""
    # Shared secret between the API and the AI Deployment Doctor service.
    doctor_shared_token: str = ""
    tunnel_auto_start: bool = False
    # Each tunnel provider (Pinggy, localhost.run, ...) gets at most this
    # many seconds before the next provider is tried, so connecting can
    # never hang indefinitely.
    tunnel_attempt_timeout_seconds: int = 15
    # Public-side verification of the bootstrap base URL: before a
    # bootstrap command is issued (and periodically while a server is
    # AWAITING_BOOTSTRAP) <base>/api/health must answer through the
    # tunnel/configured URL. A dead/rotated tunnel answers 502/503 while
    # its SSH process still looks alive, so the printed URL alone is
    # never trusted. Attempts are bounded retries for propagation delay.
    tunnel_health_check_timeout_seconds: float = 5.0
    tunnel_health_check_attempts: int = 3
    # Background monitor cadence while any server awaits bootstrap; it
    # restarts a dead tunnel (next providers first) and bumps the tunnel
    # version so the dashboard can prompt regenerating the command.
    # Set TUNNEL_HEALTH_MONITOR_ENABLED=false or interval 0 to disable.
    tunnel_health_check_interval_seconds: float = 20.0
    tunnel_health_monitor_enabled: bool = True
    database_url: str = "sqlite:///./data/onboarding.db"
    cors_origins: str = "http://localhost:8000"
    github_token: str = ""
    # Read from the REDIS_URL environment variable. The default is used only when
    # REDIS_URL is absent; setting it to an empty string selects the in-memory queue.
    # 127.0.0.1 rather than localhost: localhost is dual-stack, so a down Redis costs
    # one connect attempt per address family before the refusal surfaces.
    redis_url: str = "redis://127.0.0.1:6379/0"
    groq_api_key: str = ""
    # Second Groq key: the Doctor distributes diagnosis load across every
    # configured API (round-robin + failover), never pressuring one key.
    groq_api_key_fallback: str = ""
    groq_model: str = "openai/gpt-oss-120b"
    groq_fallback_model: str = "llama-3.3-70b-versatile"
    groq_base_url: str = "https://api.groq.com/openai"
    # Optional Kimi-compatible endpoint for the Doctor. Neither key is
    # required: without one the Doctor runs fully in deterministic mode
    # (known-signature classification + approved remediations).
    kimi_api_key: str = ""
    kimi_base_url: str = "https://api.hcnsec.cn/"
    kimi_model: str = "kimi-k3"
    kimi_fallback_model: str = ""
    # auto | groq | kimi | deterministic. Auto prefers Groq, then Kimi,
    # then deterministic mode. The Doctor never escalates solely because
    # no LLM key is configured.
    # Generic OpenAI-compatible second provider (any vendor with a
    # /v1/chat/completions endpoint). Set all three in .env; the Doctor
    # pool then shares load between Groq and this provider automatically.
    llm_api_key_2: str = ""
    llm_base_url_2: str = ""
    llm_model_2: str = ""
    llm_fallback_model_2: str = ""
    llm_provider_name_2: str = "provider-2"
    doctor_llm_provider: str = "auto"
    # Optional TypeScript AI Deployment Doctor service.
    doctor_url: str = "http://127.0.0.1:8010"
    doctor_callback_base_url: str = ""
    analysis_timeout_seconds: int = 120
    # GitHub API request timeout and retry behavior.  A single metadata request
    # should not block longer than this; transient TLS/network failures are
    # retried up to ``github_retry_attempts`` times with exponential backoff.
    github_timeout_seconds: int = 30
    github_retry_attempts: int = 3
    # Public-repo validation/branch lookup uses git ls-remote (no REST
    # quota); the REST API is cached optional enrichment only. Optional
    # GITHUB_TOKEN (fine-grained, read-only) enables private repos and
    # raises the API limit to 5000/hour; it is never logged or shown.
    github_prefer_git: bool = True
    github_cache_ttl_seconds: int = 3600

    # Part D - deployment planning. Every value below is a planning input only;
    # nothing here executes on a server.
    deployment_base_path: str = "/opt/launchforge"
    deployment_release_root: str = "releases"
    deployment_port_range_start: int = 30000
    deployment_port_range_end: int = 30999
    deployment_proxy_domain: str = "apps.local"
    deployment_network_prefix: str = "launchforge"
    deployment_health_path: str = "/"
    deployment_build_timeout_seconds: int = 900
    deployment_health_timeout_seconds: int = 180
    deployment_step_timeout_seconds: int = 300
    # Dependency installation has no deployment-level deadline by default. A slow
    # mirror or a large lockfile is not a deployment failure, and the old 900s cap
    # killed correct installs. 0 means "no deadline": the work still runs as a
    # single supervised, cancellable, resumable detached process, so nothing is
    # orphaned. Set a positive number of seconds to reinstate a hard cap.
    deployment_install_timeout_seconds: int = 0
    # The artifact generator only calls Groq when no internal template matches.
    deployment_artifact_llm_enabled: bool = True

    # Part E - deployment execution. These bound the capability scan, the project
    # transfer and the step runner; none of them change the approved plan.
    # The bootstrap script installs the key for $SUDO_USER, which differs per
    # provider image, so the session is attempted against each name in order.
    execution_ssh_users: str = "root,ubuntu,debian,admin,ec2-user,opc,azureuser"
    execution_ssh_connect_timeout_seconds: int = 60
    execution_capability_timeout_seconds: int = 120
    # AI Doctor auto-remediation of capability blockers (missing pip/venv/
    # tools): bounded install timeout and bounded rounds, then it blocks
    # with an explanation instead of looping.
    execution_remediation_timeout_seconds: int = 900
    execution_remediation_max_rounds: int = 2
    execution_validation_timeout_seconds: int = 600
    execution_transfer_timeout_seconds: int = 900
    # Retries apply only to steps the runner marks idempotent.
    execution_step_retry_attempts: int = 2
    execution_detached_poll_seconds: float = 3.0
    # Capability floors. The Docker figure is added on top for container builds.
    execution_min_ram_mb: int = 512
    execution_docker_extra_ram_mb: int = 512
    execution_min_free_disk_mb: int = 2048
    execution_min_cpu_cores: int = 1
    # Transfer bounds. A release larger than this is refused rather than truncated.
    execution_transfer_max_file_bytes: int = 25 * 1024 * 1024
    execution_transfer_max_total_bytes: int = 512 * 1024 * 1024
    execution_transfer_max_files: int = 20000
    # How much of the file manifest is returned to the dashboard.
    execution_manifest_preview_files: int = 200

    # ── Long-running installs: progress, stall detection and resume ──────
    # A detached step reports its progress this often. Each poll returns only the
    # new log bytes, so package-by-package progress reaches the dashboard live.
    execution_progress_poll_seconds: float = 5.0
    # No new output at all for this long means the install is stuck (a dead
    # mirror, a hung DNS lookup, a lost route). The step is then resumed rather
    # than left hanging forever.
    execution_install_stall_seconds: int = 600
    # How many times a stalled or connection-dropped install is resumed. Resuming
    # reattaches to the process already running on the host when it survived, and
    # re-runs the idempotent install when it did not.
    execution_install_resume_attempts: int = 3

    # ── Runtime auto-provisioning ────────────────────────────────────────
    # Version-targeted runtimes are installed from the vendor's own distribution
    # (NodeSource, go.dev) when the distribution's own packages are too old.
    # Disabling this restricts provisioning to distribution packages only; a
    # project needing a newer runtime then fails with an actionable message
    # instead of being built against an incompatible one.
    runtime_provision_vendor_sources: bool = True
    runtime_provision_timeout_seconds: int = 1800

    # ── Environment discovery, validation and secret storage ─────────────
    # A MEDIUM-confidence variable (found only in source code) is not enforced
    # until the user confirms it. Disabling this enforces MEDIUM as if it were
    # HIGH, which can block a deployment on a variable the project does not
    # actually require.
    environment_require_medium_confirmation: bool = True
    # A `.env` committed to the repository is treated as sensitive and is never
    # read, uploaded, logged or streamed unless this is explicitly enabled. Even
    # then, only variable *names* are taken from it; values are always redacted.
    environment_allow_repo_dotenv: bool = False
    # Mode of the runtime environment file generated on the target server.
    environment_runtime_file_mode: int = 0o600
    # Log lines kept for health-check failure diagnosis.
    execution_diagnostic_log_lines: int = 40

    @field_validator("groq_model", "groq_fallback_model", "kimi_model",
                     "kimi_fallback_model", "doctor_url", "llm_model_2",
                     "llm_fallback_model_2", "llm_base_url_2",
                     "groq_base_url", "kimi_base_url", mode="after")
    @classmethod
    def _repair_glued_env_values(cls, value: str) -> str:
        return str(_unglue_env_value(value) or "")


@lru_cache
def get_settings() -> Settings:
    return Settings()
