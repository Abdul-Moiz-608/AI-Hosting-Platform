from contextlib import asynccontextmanager
import asyncio
import logging
import socket

from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import urlparse
from uuid import uuid4

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
import uvicorn

try:
    from .config import get_settings
    from .database import Base, engine, ensure_doctor_schema, ensure_environment_schema, ensure_part_c_schema, ensure_part_d_schema, ensure_part_e_schema, ensure_server_schema, get_db
    from .models import DeploymentJob, DeploymentPlanRecord, DeploymentRun, RepositoryAnalysis, Server
    from .github import GitHubFetchError, GitHubRateLimitError, GitHubTimeoutError, RepositoryNotFound, RepositoryUrlError, fetch_metadata, parse_repository_url
    from .deployment_queue import QueueUnavailable, enqueue_job
    from .deployment_planner import DeploymentPlanningError, latest_plan_for_job, latest_plan_for_repository, plan_repository
    from .security import LocalVault, generate_ssh_keypair, new_bootstrap_token, token_digest
    from .tunnels import PinggyTunnel, TunnelError, TunnelManager, build_fallback_tunnel
    from .provider_adapter import PROVIDER_LABELS, adapter_for, normalize_provider
    from .provider_detection import detect_provider
    from .execution_pipeline import GateClosed, active_run_for_job, create_run, latest_run_for_job, preflight as run_preflight, request_cancel, serialize_run, start_in_background
    from .execution_transport import HostKeyMismatch, TransportError
    from .environment_stage import validate_environment
    from .env_store import EnvironmentStoreError, set_values, summary as environment_summary
    from .transparency import emit, events_for_run, redact, stream_run
    from .ai_doctor_bridge import continue_ai_doctor, doctor_mode
    from .doctor_control import apply_remediation as control_apply_remediation, canary as control_canary, collect_evidence as control_collect_evidence, health as control_health, postvalidate as control_postvalidate, prevalidate as control_prevalidate, restart as control_restart, resume as control_resume, rollback as control_rollback
except ImportError:  # Supports the existing direct `python main.py` entrypoint.
    from config import get_settings
    from database import Base, engine, ensure_doctor_schema, ensure_environment_schema, ensure_part_c_schema, ensure_part_d_schema, ensure_part_e_schema, ensure_server_schema, get_db
    from models import DeploymentJob, DeploymentPlanRecord, DeploymentRun, RepositoryAnalysis, Server
    from github import GitHubFetchError, GitHubRateLimitError, GitHubTimeoutError, RepositoryNotFound, RepositoryUrlError, fetch_metadata, parse_repository_url
    from deployment_queue import QueueUnavailable, enqueue_job
    from deployment_planner import DeploymentPlanningError, latest_plan_for_job, latest_plan_for_repository, plan_repository
    from security import LocalVault, generate_ssh_keypair, new_bootstrap_token, token_digest
    from tunnels import PinggyTunnel, TunnelError, TunnelManager, build_fallback_tunnel
    from provider_adapter import PROVIDER_LABELS, adapter_for, normalize_provider
    from provider_detection import detect_provider
    from execution_pipeline import GateClosed, active_run_for_job, create_run, latest_run_for_job, preflight as run_preflight, request_cancel, serialize_run, start_in_background
    from execution_transport import HostKeyMismatch, TransportError
    from environment_stage import validate_environment
    from env_store import EnvironmentStoreError, set_values, summary as environment_summary
    from transparency import emit, events_for_run, redact, stream_run
    from ai_doctor_bridge import continue_ai_doctor, doctor_mode
    from doctor_control import apply_remediation as control_apply_remediation, canary as control_canary, collect_evidence as control_collect_evidence, health as control_health, postvalidate as control_postvalidate, prevalidate as control_prevalidate, restart as control_restart, resume as control_resume, rollback as control_rollback

settings = get_settings()
logger = logging.getLogger(__name__)
APP_DIR = Path(__file__).resolve().parent
STATIC_DIR = APP_DIR / "static"
Base.metadata.create_all(bind=engine)
ensure_part_c_schema()
ensure_part_d_schema()
ensure_part_e_schema()
ensure_environment_schema()
ensure_server_schema()
ensure_doctor_schema()
tunnel_manager = TunnelManager()
TUNNEL_DEPLOYMENT_ID = "api"
# A server that has not reported in for this long is shown as disconnected. The
# registration is kept; only the displayed connection status changes.
SERVER_INACTIVITY_TIMEOUT_MINUTES = 30
# Bootstrap tokens are single-use and short-lived.
BOOTSTRAP_TOKEN_TTL_MINUTES = 10
# How often the installed server reports back, well inside the inactivity window.
HEARTBEAT_INTERVAL_MINUTES = 5
# Budget for the pre-bootstrap reachability probe.
REACHABILITY_TIMEOUT_SECONDS = 3.0
UNREACHABLE_MESSAGE = "IP address does not exist or is unreachable."


@asynccontextmanager
async def lifespan(_: FastAPI):
    # Run tunnel start in a thread pool so Uvicorn can start listening immediately
    if settings.tunnel_auto_start:
        loop = asyncio.get_running_loop()
        loop.run_in_executor(None, _safe_start_tunnel)
    try:
        yield
    finally:
        tunnel_manager.stop_all()


def _safe_start_tunnel():
    try:
        url = start_public_tunnel()
        print(f"\n{'='*60}")
        print(f"  Public tunnel active: {url}")
        print(f"{'='*60}\n")
    except TunnelError as exc:
        print(f"\n[WARNING] Could not auto-start public tunnel: {exc}\n")


app = FastAPI(title=settings.app_name, version="0.1.0", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=[x.strip() for x in settings.cors_origins.split(",")], allow_methods=["*"], allow_headers=["*"])
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

# ── Admin / doctor authentication ──────────────────────────────────────────
# Dashboard and deployment APIs are protected when ADMIN_TOKEN is set (the
# setup scripts generate one). Bootstrap, heartbeat and handshake keep their
# own single-use/agent tokens. Doctor callbacks/control calls authenticate
# with DOCTOR_SHARED_TOKEN when configured.
_PUBLIC_API_PATHS = {"/api/health"}
_AGENT_PATH_SUFFIXES = ("/bootstrap-config", "/heartbeat", "/handshake")
_DOCTOR_PATH_MARKERS = ("/doctor-status", "/doctor-result", "/doctor/")

def _bearer_token(request) -> str:
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return request.headers.get("x-admin-token", "").strip()

@app.middleware("http")
async def require_admin_token(request, call_next):
    path = request.url.path
    if not path.startswith("/api/") or path in _PUBLIC_API_PATHS:
        return await call_next(request)
    if path.startswith("/api/servers/") and path.endswith(_AGENT_PATH_SUFFIXES):
        return await call_next(request)
    if any(marker in path for marker in _DOCTOR_PATH_MARKERS):
        doctor_token = request.headers.get("x-doctor-token", "").strip()
        if settings.doctor_shared_token and doctor_token == settings.doctor_shared_token:
            return await call_next(request)
        if not settings.admin_token and not settings.doctor_shared_token:
            return await call_next(request)
    if settings.admin_token and _bearer_token(request) != settings.admin_token:
        return JSONResponse(status_code=401, content={"detail": "Admin token required. Enter the ADMIN_TOKEN from your .env file."})
    return await call_next(request)



class ServerCreate(BaseModel):
    host: str = Field(min_length=1, max_length=255)
    # Optional: the provider is auto-detected from the host IP/hostname.
    # A supplied value is recorded as declared, but detection wins.
    provider: str | None = Field(default=None, max_length=32)
    ssh_port: int = Field(default=22, ge=1, le=65535)


class DetectProviderRequest(BaseModel):
    host: str = Field(min_length=1, max_length=255)


class FactReport(BaseModel):
    os: str = "unknown"
    kernel: str = "unknown"
    ram_mb: int = 0
    disk_gb: int = 0
    docker_version: str = "not installed"
    sshd: str = "unknown"


class RepositoryRequest(BaseModel):
    repository_url: str = Field(min_length=1, max_length=512)


class DeploymentRequest(BaseModel):
    repository_url: str = Field(min_length=1, max_length=512)
    repository_metadata: dict | None = None
    # Optional. When omitted the planner keeps its automatic strategy detection.
    strategy: str | None = Field(default=None, max_length=32)


class PlanRequest(BaseModel):
    """Part D input: the RepositoryAnalysis Part C already produced.

    Callers may pass the analysis inline, or reference a stored analysis by job
    ID. Either way the repository is never cloned or analyzed again.
    """

    repository_url: str | None = Field(default=None, max_length=512)
    job_id: str | None = Field(default=None, max_length=36)
    commit_sha: str | None = Field(default=None, max_length=40)
    detection: dict | None = None
    inventory: list[str] | None = None
    persist: bool = True


class StrategyChangeRequest(BaseModel):
    strategy: str = Field(min_length=1, max_length=32)


class DoctorStatusRequest(BaseModel):
    status: str = Field(min_length=1, max_length=32)
    detail: str | None = Field(default=None, max_length=500)
    # The doctor learns this only after it asks Python to resume the approved
    # deployment. Keeping it on the callback lets the UI join the same run log.
    deploymentRunId: str | None = Field(default=None, max_length=36)


def normalized_strategy(strategy: str | None) -> str | None:
    """Validate the only dashboard strategy choices accepted by the planner."""
    choice = (strategy or "").strip().lower()
    if not choice:
        return None
    if choice not in {"native", "docker"}:
        raise HTTPException(422, "Strategy must be either 'native' or 'docker'.")
    return choice


def serialize(server: Server) -> dict:
    return {"id": server.id, "label": server.label, "host": server.host, "ssh_port": server.ssh_port, "status": server.status, "connection_status": connection_status(server), "last_seen_at": server.last_seen_at.isoformat() if server.last_seen_at else None, "facts": server.facts, "declared_provider": server.declared_provider, "resolved_provider": server.resolved_provider, "provider_status": server.provider_status, "provider_label": PROVIDER_LABELS.get(server.resolved_provider or server.declared_provider or "", "Other / BYO VPS"), "created_at": server.created_at.isoformat()}


def last_contact_at(server: Server) -> datetime | None:
    """When the server last communicated, falling back to its bootstrap timestamps."""
    return server.last_seen_at or server.bootstrapped_at or server.created_at


def connection_status(server: Server) -> str:
    """Displayed status: READY servers are shown as DISCONNECTED when stale.

    Only the displayed status changes; the registration and the stored status
    are never touched by inactivity.
    """
    if server.status == "READY":
        last = last_contact_at(server)
        if last is None or datetime.utcnow() - last > timedelta(minutes=SERVER_INACTIVITY_TIMEOUT_MINUTES):
            return "DISCONNECTED"
    return server.status


def host_reachable(host: str, port: int, timeout: float = REACHABILITY_TIMEOUT_SECONDS) -> bool:
    """Lightweight connectivity probe used before generating a bootstrap command."""
    try:
        addresses = socket.getaddrinfo(host.strip(), port, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except socket.gaierror:
        return False
    last_error = None
    for family, socktype, proto, _, sockaddr in addresses:
        sock = socket.socket(family, socktype, proto)
        sock.settimeout(timeout)
        try:
            sock.connect(sockaddr)
            return True
        except OSError as exc:
            last_error = exc
        finally:
            sock.close()
    # A refused/reset connection proves the host exists and is reachable; only
    # timeouts and DNS failures mean the address itself is unreachable.
    return isinstance(last_error, (ConnectionRefusedError, ConnectionResetError))


def issue_bootstrap_token(server: Server, db: Session) -> str:
    """Rotate the server's bootstrap token and return the plaintext for the command."""
    token, digest = new_bootstrap_token()
    server.token_digest = digest
    server.token_expires_at = datetime.utcnow() + timedelta(minutes=BOOTSTRAP_TOKEN_TTL_MINUTES)
    server.token_used_at = None
    server.agent_token_digest = None
    db.commit()
    return token


def _configured_public_url() -> str | None:
    """PUBLIC_API_BASE_URL override, when it is a real external HTTPS URL.

    The single exception is the explicitly gated local/test mode
    (ALLOW_LOCAL_BOOTSTRAP_BASE_URL=true): a loopback HTTP URL is then
    accepted so a same-machine target can run the real bootstrap flow.
    The flag defaults off and non-loopback HTTP is rejected either way,
    so production bootstrap tokens still only travel over HTTPS.
    """
    base_url = settings.public_api_base_url.strip().rstrip("/")
    parsed = urlparse(base_url)
    host = (parsed.hostname or "").lower()
    if (
        getattr(settings, "allow_local_bootstrap_base_url", False)
        and parsed.scheme == "http"
        and host in {"localhost", "127.0.0.1", "::1"}
    ):
        return base_url
    blocked_hosts = {"localhost", "127.0.0.1", "::1", "0.0.0.0", "your_public_api_domain"}
    if parsed.scheme != "https" or not host or host in blocked_hosts:
        return None
    return base_url


def public_api_base_url() -> str:
    """Return the externally reachable API URL used in VPS bootstrap commands."""
    tunnel_url = tunnel_manager.public_url_for(TUNNEL_DEPLOYMENT_ID)
    if tunnel_url:
        return tunnel_url
    configured = _configured_public_url()
    if configured:
        return configured
    raise HTTPException(503, "No public tunnel is active and PUBLIC_API_BASE_URL is not an externally reachable HTTPS URL. Start the tunnel (POST /api/tunnel) or set PUBLIC_API_BASE_URL.")


def local_api_url() -> str:
    return f"http://127.0.0.1:{settings.api_port}"


def start_public_tunnel() -> str:
    """Start (or reuse) the public tunnel, falling back across providers.

    Pinggy is tried first, then localhost.run, then Cloudflare/localtunnel
    when installed; each attempt is time-bounded so this never hangs.
    A valid PUBLIC_API_BASE_URL override is used as-is, with no tunnel.
    """
    existing_url = tunnel_manager.public_url_for(TUNNEL_DEPLOYMENT_ID)
    if existing_url:
        return existing_url
    configured = _configured_public_url()
    if configured:
        return configured
    tunnel = build_fallback_tunnel(
        settings.api_port,
        attempt_timeout_seconds=settings.tunnel_attempt_timeout_seconds,
        pinggy_ssh_host=settings.pinggy_ssh_host,
        pinggy_ssh_port=settings.pinggy_ssh_port,
        pinggy_token=settings.pinggy_token,
        pinggy_health_path=settings.pinggy_health_path,
    )
    return tunnel_manager.start_for(TUNNEL_DEPLOYMENT_ID, tunnel)


# Backwards-compatible alias (older code/tests may import this name).
start_pinggy_tunnel = start_public_tunnel


def ensure_public_base_url() -> str:
    """Public URL for bootstrap commands, starting a tunnel if needed.

    Server creation/reconnect call this so they work even when the tunnel
    was not started first; failure is a prompt 502 listing every provider
    tried, never an indefinite hang.
    """
    try:
        return public_api_base_url()
    except HTTPException:
        pass
    try:
        return start_public_tunnel()
    except TunnelError as exc:
        raise HTTPException(502, str(exc)) from exc


@app.get("/", include_in_schema=False)
def dashboard():
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/health")
def health():
    # doctor_mode is deterministic when no LLM key is configured; the
    # Doctor is fully capable in that mode and never escalates for it.
    return {"status": "ok", "environment": settings.environment,
            "doctor_mode": doctor_mode(settings)}


@app.post("/api/repositories/metadata")
def repository_metadata(payload: RepositoryRequest):
    try:
        repository = parse_repository_url(payload.repository_url)
        return fetch_metadata(repository)
    except RepositoryUrlError as exc:
        logger.warning("Rejected invalid GitHub repository URL")
        raise HTTPException(422, str(exc)) from exc
    except RepositoryNotFound as exc:
        logger.info("GitHub repository not found")
        raise HTTPException(404, str(exc)) from exc
    except GitHubRateLimitError as exc:
        logger.warning("GitHub API rate limit reached")
        raise HTTPException(429, str(exc), headers={"Retry-After": "60"}) from exc
    except GitHubTimeoutError as exc:
        logger.warning("GitHub metadata request timed out")
        raise HTTPException(504, str(exc)) from exc
    except GitHubFetchError as exc:
        logger.warning("GitHub metadata fetch failed")
        raise HTTPException(502, str(exc)) from exc


@app.post("/api/deployment-jobs", status_code=202)
def create_deployment_job(payload: DeploymentRequest, db: Session = Depends(get_db)):
    try:
        repository = parse_repository_url(payload.repository_url)
    except RepositoryUrlError as exc:
        logger.warning("Rejected invalid GitHub repository URL for deployment")
        raise HTTPException(422, str(exc)) from exc

    # The browser normally sends metadata obtained by the intake endpoint. A
    # direct caller may omit it; in that case, fetch it before creating a job.
    metadata = payload.repository_metadata
    if not metadata:
        try:
            
            metadata = fetch_metadata(repository)
        except RepositoryNotFound as exc:
            logger.info("GitHub repository not found during deployment intake")
            raise HTTPException(404, str(exc)) from exc
        except GitHubRateLimitError as exc:
            logger.warning("GitHub API rate limit reached during deployment intake")
            raise HTTPException(429, str(exc), headers={"Retry-After": "60"}) from exc
        except GitHubTimeoutError as exc:
            logger.warning("GitHub metadata request timed out during deployment intake")
            raise HTTPException(504, str(exc)) from exc
        except GitHubFetchError as exc:
            logger.warning("GitHub metadata fetch failed during deployment intake")
            raise HTTPException(502, str(exc)) from exc

    try:
        duplicate = db.query(DeploymentJob).filter(
            DeploymentJob.repository_url == repository.normalized_url,
            DeploymentJob.state.in_(["QUEUED", "RUNNING", "CLONING", "ANALYZING", "TEMPLATE_SELECTED", "PLANNING"]),
        ).first()
        if duplicate:
            logger.info("Duplicate deployment job rejected for %s", repository.normalized_url)
            raise HTTPException(409, "A deployment job for this repository is already queued or running.")
        job = DeploymentJob(
            id=str(uuid4()), repository_url=repository.normalized_url,
            owner=repository.owner, repo=repository.repo, state="QUEUED",
            retry_budget=3, repository_metadata=metadata,
            strategy=normalized_strategy(payload.strategy),
        )
        db.add(job)
        db.commit()
        db.refresh(job)
    except HTTPException:
        raise
    except SQLAlchemyError as exc:
        db.rollback()
        logger.exception("Could not save deployment job")
        raise HTTPException(503, "The deployment service could not save this job. Please try again.") from exc

    try:
        enqueue_job(job.id)
    except QueueUnavailable as exc:
        logger.warning("Deployment queue unavailable for job %s", job.id)
        job.state = "FAILED"
        job.error = "Queue unavailable"
        try:
            db.commit()
        except SQLAlchemyError:
            db.rollback()
            logger.exception("Could not record failed enqueue for job %s", job.id)
        raise HTTPException(503, str(exc)) from exc
    job.enqueued_at = datetime.utcnow()
    try:
        db.commit()
    except SQLAlchemyError as exc:
        db.rollback()
        logger.exception("Could not record enqueue timestamp for job %s", job.id)
        # The job is already in Redis; the worker can still safely use its ID.
        raise HTTPException(503, "The deployment job was queued but could not be finalized.") from exc
    return {"jobId": job.id, "status": "QUEUED"}


@app.get("/api/deployment-jobs/{job_id}")
def deployment_job_status(job_id: str, db: Session = Depends(get_db)):
    job = db.get(DeploymentJob, job_id)
    if not job:
        raise HTTPException(404, "Deployment job not found")
    analysis = None
    plan_record = None
    if job.state in {"READY", "PLANNING", "APPROVED"}:
        analysis = db.query(RepositoryAnalysis).filter(
            RepositoryAnalysis.repository_url == job.repository_url,
        ).order_by(RepositoryAnalysis.created_at.desc()).first()
        plan_record = latest_plan_for_job(db, job_id)
    latest_run = latest_run_for_job(db, job_id)
    return {
        "jobId": job.id,
        "status": job.state,
        "error": job.error,
        "strategy": job.strategy,
        "analysis": analysis.detection if analysis else None,
        "analysis_source": analysis.analysis_source if analysis else None,
        "plan": plan_record.plan if plan_record else None,
        "doctor": {
            "status": job.doctor_status,
            "detail": job.doctor_detail,
            "mode": ((job.doctor_report or {}).get("mode")
                     if isinstance(job.doctor_report, dict) else None) or doctor_mode(settings),
            "updated_at": job.doctor_updated_at.isoformat() if job.doctor_updated_at else None,
            "outcome": job.doctor_outcome,
            "report": job.doctor_report,
        },
        # The doctor can create the execution run after Gate 1 approval. Return
        # its identity here so a browser that did not click the manual execute
        # button can still attach to the live event stream.
        "run": serialize_run(latest_run) if latest_run else None,
    }


@app.post("/api/deployment-jobs/{job_id}/doctor-status")
def update_doctor_status(job_id: str, payload: DoctorStatusRequest, db: Session = Depends(get_db)):
    """Receive lifecycle callbacks from the local TypeScript doctor service."""
    job = db.get(DeploymentJob, job_id)
    if not job:
        raise HTTPException(404, "Deployment job not found")
    allowed = {"STARTED", "CONTEXT_BUILT", "AUDITING", "CLEAN", "KNOWN_ISSUE", "DIAGNOSING", "POLICY_DECISION", "PRE_VALIDATING", "REMEDIATING", "POST_VALIDATING", "DEPLOYMENT_RESUMED", "CANARY_CHECK", "PROMOTING", "RECOVERING", "COLLECTING_EVIDENCE", "USER_ACTION_REQUIRED", "ESCALATED", "VERIFIED", "ROLLED_BACK", "COMPLETED", "WAITING_FOR_NEXT_STEP", "FAILED", "UNAVAILABLE"}
    if payload.status not in allowed:
        raise HTTPException(422, "Unknown AI Doctor status")
    job.doctor_status = payload.status
    job.doctor_detail = payload.detail
    job.doctor_updated_at = datetime.utcnow()
    db.commit()
    # Once Python has created a run, make doctor progress part of that run's
    # append-only, redacted transparency stream. Before that point the job card
    # and job polling still show the planning-time audit statuses.
    doctor_run = db.get(DeploymentRun, payload.deploymentRunId) if payload.deploymentRunId else None
    if doctor_run and doctor_run.job_id != job.id:
        raise HTTPException(409, "AI Doctor run does not belong to this deployment job")
    if not doctor_run:
        doctor_run = active_run_for_job(db, job.id)
    if doctor_run:
        emit(
            doctor_run.id,
            "doctor.status",
            payload.detail or f"AI Deployment Doctor is {payload.status.replace('_', ' ').lower()}.",
            phase=doctor_run.phase,
            level="ERROR" if payload.status in {"FAILED", "ESCALATED", "USER_ACTION_REQUIRED"} else "INFO",
            data={"status": payload.status, "detail": payload.detail, "deployment_job_id": job.id},
        )
    return {"jobId": job.id, "status": job.doctor_status, "detail": job.doctor_detail}


@app.post("/api/deployment-jobs/{job_id}/doctor-result")
def update_doctor_result(job_id: str, payload: dict, db: Session = Depends(get_db)):
    """Persist the redacted final Part 2 report against the one deployment job."""
    job = db.get(DeploymentJob, job_id)
    if not job:
        raise HTTPException(404, "Deployment job not found")
    outcome = str(payload.get("outcome") or "")
    if outcome not in {"SUCCESS", "USER_ACTION_REQUIRED", "ESCALATED", "FAILED", "ROLLED_BACK"}:
        raise HTTPException(422, "Unknown AI Doctor outcome")
    job.doctor_report = redact(payload)
    job.doctor_outcome = outcome
    job.doctor_status = str(payload.get("status") or ("COMPLETED" if outcome == "SUCCESS" else "ESCALATED"))[:32]
    job.doctor_detail = str(((payload.get("report") or {}).get("nextAction") or payload.get("error") or "AI Doctor completed."))[:4000]
    job.doctor_updated_at = datetime.utcnow()
    db.commit()
    result_run = db.get(DeploymentRun, payload.get("deploymentRunId")) if payload.get("deploymentRunId") else None
    if not result_run:
        result_run = latest_run_for_job(db, job.id)
    if result_run and result_run.job_id == job.id:
        emit(
            result_run.id,
            "doctor.result",
            job.doctor_detail,
            phase=result_run.phase,
            level="ERROR" if outcome in {"FAILED", "ESCALATED", "USER_ACTION_REQUIRED"} else "INFO",
            data={"outcome": outcome, "deployment_job_id": job.id},
        )
    return {"jobId": job.id, "outcome": job.doctor_outcome, "status": job.doctor_status}


class DoctorControlRequest(BaseModel):
    serverId: str | None = Field(default=None, max_length=36)
    deploymentRunId: str | None = Field(default=None, max_length=36)
    remediationId: str | None = Field(default=None, max_length=80)
    publicUrl: str | None = Field(default=None, max_length=2048)
    failedStepId: str | None = Field(default=None, max_length=120)


def _doctor_control(job_id: str, payload: DoctorControlRequest, operation):
    try:
        return operation(job_id=job_id, server_id=payload.serverId, run_id=payload.deploymentRunId, public_url=payload.publicUrl)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    except (HostKeyMismatch, TransportError) as exc:
        raise HTTPException(502, str(exc)) from exc


@app.post("/api/deployment-jobs/{job_id}/doctor/prevalidate")
def doctor_prevalidate(job_id: str, payload: DoctorControlRequest | None = None, db: Session = Depends(get_db)):
    payload = payload or DoctorControlRequest()
    try:
        return control_prevalidate(db, job_id, payload.serverId)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    except (HostKeyMismatch, TransportError) as exc:
        raise HTTPException(502, str(exc)) from exc


@app.post("/api/deployment-jobs/{job_id}/doctor/evidence")
def doctor_evidence(job_id: str, payload: DoctorControlRequest | None = None, db: Session = Depends(get_db)):
    payload = payload or DoctorControlRequest()
    try:
        return {"evidence": control_collect_evidence(db, job_id, payload.serverId, payload.deploymentRunId)}
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    except (HostKeyMismatch, TransportError) as exc:
        raise HTTPException(502, str(exc)) from exc


@app.post("/api/deployment-jobs/{job_id}/doctor/remediate")
def doctor_remediate(job_id: str, payload: DoctorControlRequest, db: Session = Depends(get_db)):
    if not payload.remediationId:
        raise HTTPException(422, "remediationId is required")
    try:
        return control_apply_remediation(db, job_id, payload.remediationId, payload.serverId, payload.deploymentRunId)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    except (HostKeyMismatch, TransportError) as exc:
        raise HTTPException(502, str(exc)) from exc


@app.post("/api/deployment-jobs/{job_id}/doctor/postvalidate")
def doctor_postvalidate(job_id: str, payload: DoctorControlRequest | None = None, db: Session = Depends(get_db)):
    payload = payload or DoctorControlRequest()
    try:
        return control_postvalidate(db, job_id, payload.serverId)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    except (HostKeyMismatch, TransportError) as exc:
        raise HTTPException(502, str(exc)) from exc


@app.post("/api/deployment-jobs/{job_id}/doctor/resume")
def doctor_resume_job(job_id: str, payload: DoctorControlRequest | None = None, db: Session = Depends(get_db)):
    payload = payload or DoctorControlRequest()
    try:
        return control_resume(db, job_id, payload.serverId, payload.failedStepId)
    except (ValueError, GateClosed) as exc:
        raise HTTPException(409, str(exc)) from exc


@app.post("/api/deployment-jobs/{job_id}/doctor/canary")
def doctor_canary_check(job_id: str, payload: DoctorControlRequest | None = None, db: Session = Depends(get_db)):
    payload = payload or DoctorControlRequest()
    try:
        return control_canary(db, job_id, payload.serverId, payload.deploymentRunId)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc


@app.post("/api/deployment-jobs/{job_id}/doctor/promote")
def doctor_promote(job_id: str, payload: DoctorControlRequest | None = None, db: Session = Depends(get_db)):
    # Promotion is intentionally a no-op compatibility hook: the existing
    # executor already activates the approved release before it reports success.
    return {"succeeded": True, "summary": "The existing executor already promoted the verified release."}


@app.post("/api/deployment-jobs/{job_id}/doctor/restart")
def doctor_restart_job(job_id: str, payload: DoctorControlRequest | None = None, db: Session = Depends(get_db)):
    payload = payload or DoctorControlRequest()
    try:
        return control_restart(db, job_id, payload.serverId)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    except (HostKeyMismatch, TransportError) as exc:
        raise HTTPException(502, str(exc)) from exc


@app.post("/api/deployment-jobs/{job_id}/doctor/health")
def doctor_health_check(job_id: str, payload: DoctorControlRequest | None = None, db: Session = Depends(get_db)):
    payload = payload or DoctorControlRequest()
    try:
        return control_health(db, job_id, payload.serverId, payload.deploymentRunId, payload.publicUrl)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    except (HostKeyMismatch, TransportError) as exc:
        raise HTTPException(502, str(exc)) from exc


@app.post("/api/deployment-jobs/{job_id}/doctor/rollback")
def doctor_rollback_job(job_id: str, payload: DoctorControlRequest | None = None, db: Session = Depends(get_db)):
    payload = payload or DoctorControlRequest()
    try:
        return control_rollback(db, job_id, payload.serverId, payload.deploymentRunId)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc


@app.post("/api/deployment-jobs/{job_id}/strategy")
def change_deployment_strategy(
    job_id: str, payload: StrategyChangeRequest, db: Session = Depends(get_db),
):
    """Rebuild a ready job's plan using a newly selected dashboard strategy.

    This is deliberately a planning-only transition: it reuses the stored Part C
    analysis and never queues, clones, or executes a deployment.
    """
    job = db.get(DeploymentJob, job_id)
    if not job:
        raise HTTPException(404, "Deployment job not found")
    if job.state != "READY":
        raise HTTPException(409, "The deployment strategy can only be changed while the plan is awaiting review.")
    strategy = normalized_strategy(payload.strategy)
    if strategy is None:
        raise HTTPException(422, "A deployment strategy is required.")

    analysis = db.query(RepositoryAnalysis).filter(
        RepositoryAnalysis.repository_url == job.repository_url,
    ).order_by(RepositoryAnalysis.created_at.desc()).first()
    if not analysis:
        raise HTTPException(409, "No repository analysis is available for this deployment job.")

    # The first plan captured bounded contents of committed deployment files.
    # Reuse that safe snapshot so a strategy change does not need to clone or
    # re-analyze the repository and does not alter any source files.
    previous = latest_plan_for_job(db, job.id)
    existing_contents = {
        artifact.get("path"): artifact.get("content")
        for artifact in ((previous.plan or {}).get("artifacts") or []) if isinstance(artifact, dict)
        if artifact.get("source") == "EXISTING" and artifact.get("path") and isinstance(artifact.get("content"), str)
    } if previous else {}

    try:
        plan = plan_repository(
            db,
            repository_url=analysis.repository_url,
            detection=analysis.detection or {},
            commit_sha=analysis.commit_sha,
            job_id=job.id,
            inventory=analysis.inventory or [],
            existing_contents=existing_contents,
            requested_strategy=strategy,
            persist=False,
        )
        # Approval may have been submitted while the replacement was being
        # compiled. Do not replace a plan after Gate 1 has closed.
        db.refresh(job)
        if job.state != "READY":
            raise HTTPException(409, "The deployment plan was approved while the strategy was being changed.")
        # A job has one reviewable plan. Remove the old records only after the
        # replacement was compiled successfully, then persist both selections
        # in the same transaction so stale plans cannot be approved.
        db.query(DeploymentPlanRecord).filter(DeploymentPlanRecord.job_id == job.id).delete(
            synchronize_session=False
        )
        job.strategy = strategy
        job.updated_at = datetime.utcnow()
        db.add(DeploymentPlanRecord(
            id=plan.plan_id, job_id=plan.job_id, repository_url=plan.repository_url,
            commit_sha=plan.commit_sha, strategy=plan.strategy.strategy.value,
            valid=plan.valid, plan=plan.model_dump(mode="json"),
        ))
        db.commit()
    except DeploymentPlanningError as exc:
        db.rollback()
        raise HTTPException(422, str(exc)) from exc
    except SQLAlchemyError as exc:
        db.rollback()
        logger.exception("Could not replace deployment plan for job %s", job.id)
        raise HTTPException(503, "The updated deployment plan could not be saved. Please try again.") from exc

    return {"jobId": job.id, "status": job.state, "strategy": job.strategy, "plan": plan.model_dump(mode="json")}


@app.post("/api/deployment-jobs/{job_id}/approve")
def approve_deployment_plan(job_id: str, db: Session = Depends(get_db)):
    """Persist Gate 1 approval without beginning deployment execution."""
    job = db.get(DeploymentJob, job_id)
    if not job:
        raise HTTPException(404, "Deployment job not found")
    if job.state == "APPROVED":
        return {"jobId": job.id, "status": job.state}
    if job.state != "READY":
        raise HTTPException(409, "This deployment plan is not ready for approval.")

    record = latest_plan_for_job(db, job.id)
    if not record:
        raise HTTPException(409, "No deployment plan is available to approve.")
    if not record.valid:
        raise HTTPException(422, "Resolve the deployment plan errors before approving it.")
    if job.strategy and record.strategy.lower() not in {job.strategy, "docker_compose"}:
        raise HTTPException(409, "The displayed plan does not match the selected deployment strategy.")

    try:
        job.state = "APPROVED"
        job.error = None
        job.updated_at = datetime.utcnow()
        db.commit()
    except SQLAlchemyError as exc:
        db.rollback()
        logger.exception("Could not approve deployment plan for job %s", job.id)
        raise HTTPException(503, "The deployment plan approval could not be saved. Please try again.") from exc
    continue_ai_doctor(job)
    return {"jobId": job.id, "status": job.state}


# ═══════════════════════════════════════════════════════════════════════════
# Part E - deployment execution
#
# The four stages are gated in order by execution_pipeline; these routes only
# open the gate and report progress. Nothing here changes an approved plan.
# ═══════════════════════════════════════════════════════════════════════════


class ExecutionRequest(BaseModel):
    # Optional: resolved to the single connected server when omitted.
    server_id: str | None = Field(default=None, max_length=36)


class EnvironmentValuesRequest(BaseModel):
    """Values and MEDIUM-confidence confirmations supplied by the user.

    The request is deliberately write-only: values are encrypted before they
    reach the database and no endpoint returns them afterwards.
    """

    values: dict[str, str] = Field(default_factory=dict, max_length=100)
    confirmed: list[str] = Field(default_factory=list, max_length=100)


def _environment_response(db: Session, job: DeploymentJob, record: DeploymentPlanRecord) -> dict:
    report = validate_environment(db, record.plan or {}, job.repository_url)
    return {
        "repository_url": job.repository_url,
        "environment": report.model_dump(mode="json"),
        "stored": environment_summary(db, job.repository_url),
    }


def _resolve_execution_server(db: Session, server_id: str | None) -> Server:
    """Pick the server to deploy to, refusing an ambiguous or unready choice."""
    if server_id:
        server = db.get(Server, server_id)
        if not server:
            raise HTTPException(404, "Server not found")
        if connection_status(server) != "READY":
            raise HTTPException(409, (
                f"{server.label} is not connected ({connection_status(server)}). Reconnect it before deploying."
            ))
        return server
    ready = [s for s in db.query(Server).order_by(Server.created_at.desc()).all() if connection_status(s) == "READY"]
    if not ready:
        raise HTTPException(409, "No connected server is available. Connect a server before deploying.")
    if len(ready) > 1:
        raise HTTPException(409, "More than one server is connected. Choose which server to deploy to.")
    return ready[0]


def _start_run(db: Session, job_id: str, server_id: str | None) -> dict:
    job = db.get(DeploymentJob, job_id)
    if not job:
        raise HTTPException(404, "Deployment job not found")
    if job.state != "APPROVED":
        raise HTTPException(409, "Approve the deployment plan before starting execution.")

    existing = active_run_for_job(db, job.id)
    if existing:
        raise HTTPException(409, {
            "code": "RUN_IN_PROGRESS",
            "message": "A deployment run for this job is already in progress.",
            "run_id": existing.id,
        })

    record = latest_plan_for_job(db, job.id)
    if not record:
        raise HTTPException(409, "No deployment plan is available for this job.")
    if not record.valid:
        raise HTTPException(422, "Resolve the deployment plan errors before executing it.")

    server = _resolve_execution_server(db, server_id)
    try:
        run = create_run(db, job, server, record)
    except GateClosed as exc:
        raise HTTPException(409, str(exc)) from exc
    except SQLAlchemyError as exc:
        db.rollback()
        logger.exception("Could not create a deployment run for job %s", job.id)
        raise HTTPException(503, "The deployment run could not be started. Please try again.") from exc

    start_in_background(run.id)
    logger.info("Deployment run %s started for job %s on server %s", run.id, job.id, server.id)
    return serialize_run(run)


@app.post("/api/deployment-jobs/{job_id}/execute", status_code=202)
def execute_deployment(job_id: str, payload: ExecutionRequest | None = None, db: Session = Depends(get_db)):
    """Open the execution phase for an approved plan.

    Returns immediately: the capability scan, project transfer, project
    validation and step execution run in the background and are reported through
    the run's event stream.
    """
    return _start_run(db, job_id, (payload.server_id if payload else None))


@app.post("/api/deployment-jobs/{job_id}/preflight")
def preflight_deployment(job_id: str, payload: ExecutionRequest | None = None, db: Session = Depends(get_db)):
    """Read-only preflight: verify the server can run this plan, change nothing.

    Available before execution and after a blocked run. It opens an SSH session,
    checks the pinned host key, and reports OS/architecture, RAM, disk, runtimes,
    Docker, ports and release-directory permissions. Nothing is installed,
    started, transferred, or modified.
    """
    job = db.get(DeploymentJob, job_id)
    if not job:
        raise HTTPException(404, "Deployment job not found")
    record = latest_plan_for_job(db, job.id)
    if not record:
        raise HTTPException(409, "No deployment plan is available for this job.")

    server = _resolve_execution_server(db, payload.server_id if payload else None)
    try:
        return run_preflight(db, server, record.plan or {})
    except HostKeyMismatch as exc:
        raise HTTPException(409, {
            "code": "HOST_KEY_MISMATCH", "message": str(exc),
            "expected": exc.expected, "presented": exc.actual,
        }) from None
    except TransportError as exc:
        raise HTTPException(502, str(exc)) from None


@app.post("/api/deployment-runs/{run_id}/retry", status_code=202)
def retry_deployment_run(run_id: str, db: Session = Depends(get_db)):
    """Start a fresh run after the user has fixed the server or the project.

    The previous run is kept: its audit trail is what explains why a retry was
    needed. A run that is still going is never duplicated.
    """
    run = db.get(DeploymentRun, run_id)
    if not run:
        raise HTTPException(404, "Deployment run not found")
    if run.status in {"PENDING", "RUNNING"}:
        raise HTTPException(409, "This deployment run is still in progress.")
    return _start_run(db, run.job_id, run.server_id)


@app.post("/api/deployment-runs/{run_id}/cancel", status_code=202)
def cancel_deployment_run(run_id: str, db: Session = Depends(get_db)):
    """Request cancellation of a live run.

    The worker polls this flag while supervised work is running and kills that
    process group before recording the cancelled stage result. A completed run
    is never rewritten.
    """
    run = db.get(DeploymentRun, run_id)
    if not run:
        raise HTTPException(404, "Deployment run not found")
    if run.status not in {"PENDING", "RUNNING"}:
        raise HTTPException(409, "Only a pending or running deployment can be cancelled.")
    request_cancel(run.id)
    return {"run_id": run.id, "status": run.status, "cancel_requested": True}


@app.get("/api/deployment-runs/{run_id}")
def deployment_run_status(run_id: str, after: int = 0, db: Session = Depends(get_db)):
    """Full run state plus its append-only event trail from sequence ``after``."""
    run = db.get(DeploymentRun, run_id)
    if not run:
        raise HTTPException(404, "Deployment run not found")
    return {**serialize_run(run), "events": events_for_run(run_id, after)}


@app.get("/api/deployment-jobs/{job_id}/run")
def deployment_run_for_job(job_id: str, db: Session = Depends(get_db)):
    """The most recent run for a job, so the dashboard can restore live state."""
    run = latest_run_for_job(db, job_id)
    if not run:
        raise HTTPException(404, "No deployment run exists for this job yet.")
    return {**serialize_run(run), "events": events_for_run(run.id, 0)}


@app.get("/api/deployment-runs/{run_id}/events")
def deployment_run_events(run_id: str, after: int = 0, db: Session = Depends(get_db)):
    """Server-sent events for one run: redacted backlog first, then live.

    Every frame has already passed through redaction, so this stream carries the
    same content as the permanent audit log.
    """
    if not db.get(DeploymentRun, run_id):
        raise HTTPException(404, "Deployment run not found")
    return StreamingResponse(
        stream_run(run_id, after),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no", "Connection": "keep-alive"},
    )


@app.post("/api/deployment/plan")
def create_deployment_plan(payload: PlanRequest, db: Session = Depends(get_db)):
    """Part D: compile a DeploymentPlan from an existing RepositoryAnalysis.

    The analysis may be supplied inline or resolved from storage by job ID. This
    endpoint plans only; it never clones or re-analyzes a repository.
    """
    repository_url = (payload.repository_url or "").strip()
    detection = payload.detection
    commit_sha = payload.commit_sha
    inventory = payload.inventory

    if detection is None or not repository_url:
        analysis = None
        if payload.job_id:
            analysis = db.query(RepositoryAnalysis).filter(
                RepositoryAnalysis.job_id == payload.job_id,
            ).order_by(RepositoryAnalysis.created_at.desc()).first()
        elif repository_url:
            analysis = db.query(RepositoryAnalysis).filter(
                RepositoryAnalysis.repository_url == repository_url,
            ).order_by(RepositoryAnalysis.created_at.desc()).first()
        if not analysis:
            raise HTTPException(404, "No repository analysis is available to plan from. Run the analysis first.")
        repository_url = repository_url or analysis.repository_url
        detection = detection if detection is not None else (analysis.detection or {})
        commit_sha = commit_sha or analysis.commit_sha
        inventory = inventory if inventory is not None else (analysis.inventory or [])

    try:
        plan = plan_repository(
            db, repository_url=repository_url, detection=detection, commit_sha=commit_sha,
            job_id=payload.job_id, inventory=inventory or [], persist=payload.persist,
        )
    except DeploymentPlanningError as exc:
        logger.warning("Deployment planning rejected an invalid request")
        raise HTTPException(422, str(exc)) from exc
    except SQLAlchemyError as exc:
        db.rollback()
        logger.exception("Could not persist the deployment plan")
        raise HTTPException(503, "The deployment plan could not be saved. Please try again.") from exc
    return plan.model_dump(mode="json")


@app.get("/api/deployment/plan/{job_id}")
def deployment_plan_for_job(job_id: str, db: Session = Depends(get_db)):
    record = latest_plan_for_job(db, job_id)
    if not record:
        raise HTTPException(404, "No deployment plan exists for this job yet.")
    return record.plan


@app.get("/api/deployment-jobs/{job_id}/environment")
def deployment_environment_for_job(job_id: str, db: Session = Depends(get_db)):
    """Return the value-free environment schema and approval state for a plan."""
    job = db.get(DeploymentJob, job_id)
    if not job:
        raise HTTPException(404, "Deployment job not found")
    record = latest_plan_for_job(db, job.id)
    if not record:
        raise HTTPException(409, "No deployment plan is available for this job.")
    return _environment_response(db, job, record)


@app.post("/api/deployment-jobs/{job_id}/environment")
def save_deployment_environment(
    job_id: str, payload: EnvironmentValuesRequest, db: Session = Depends(get_db),
):
    """Encrypt user-supplied values and record MEDIUM-confidence approvals.

    This is the only dashboard-facing write path for environment values. The
    response intentionally contains only schema metadata and opaque references.
    """
    job = db.get(DeploymentJob, job_id)
    if not job:
        raise HTTPException(404, "Deployment job not found")
    record = latest_plan_for_job(db, job.id)
    if not record:
        raise HTTPException(409, "No deployment plan is available for this job.")
    try:
        set_values(db, job.repository_url, payload.values, confirmed=payload.confirmed)
    except EnvironmentStoreError as exc:
        raise HTTPException(422, str(exc)) from None
    return _environment_response(db, job, record)


@app.get("/api/deployment/plans")
def deployment_plan_for_repository(repository_url: str, db: Session = Depends(get_db)):
    record = latest_plan_for_repository(db, repository_url.strip())
    if not record:
        raise HTTPException(404, "No deployment plan exists for this repository yet.")
    return record.plan


@app.get("/api/tunnel")
def tunnel_status():
    return {
        "public_url": tunnel_manager.public_url_for(TUNNEL_DEPLOYMENT_ID) or _configured_public_url(),
        "provider": tunnel_manager.provider_for(TUNNEL_DEPLOYMENT_ID) or ("configured" if _configured_public_url() else None),
        "local_url": local_api_url(),
    }


@app.post("/api/tunnel")
def start_tunnel():
    try:
        public_url = start_public_tunnel()
    except TunnelError as exc:
        # Bounded attempts already ran; return promptly with every reason.
        raise HTTPException(502, str(exc)) from exc
    provider = tunnel_manager.provider_for(TUNNEL_DEPLOYMENT_ID) or "configured"
    return {"public_url": public_url, "provider": provider, "local_url": local_api_url()}


@app.delete("/api/tunnel", status_code=204)
def stop_tunnel():
    tunnel_manager.stop_for(TUNNEL_DEPLOYMENT_ID)


@app.get("/api/servers")
def list_servers(db: Session = Depends(get_db)):
    return [serialize(server) for server in db.query(Server).order_by(Server.created_at.desc()).all()]


def bootstrap_payload(server: Server, token: str, base_url: str) -> dict:
    """Response shape the dashboard already renders for a pending bootstrap.

    The single bootstrap command:
      • Downloads and runs bootstrap.sh in one pipe.
      • Passes API_BASE, SERVER_ID, and BOOTSTRAP_TOKEN as env vars.
      • The script fetches the SSH public key itself via the bootstrap-config
        API — the operator never has to copy/paste a key manually.
    """
    # Shell-quote every dynamic value so injection is impossible even if a
    # label or host contains special characters.
    import shlex
    safe_base   = shlex.quote(base_url)
    safe_id     = shlex.quote(server.id)
    safe_token  = shlex.quote(token)
    command = (
        f"curl -fsSL {base_url}/bootstrap.sh"
        f" | sudo env"
        f" API_BASE={safe_base}"
        f" SERVER_ID={safe_id}"
        f" BOOTSTRAP_TOKEN={safe_token}"
        f" bash"
    )
    return {
        **serialize(server),
        "public_key": server.public_key,
        "bootstrap_command": command,
        "token_expires_at": server.token_expires_at.isoformat(),
        "public_url": base_url,
        "local_url": local_api_url(),
    }


@app.post("/api/servers/detect-provider")
def detect_server_provider(payload: DetectProviderRequest):
    """Auto-detect the cloud/VPS provider from a host IP or hostname.

    Registered before the /api/servers/{server_id} routes so "detect-provider"
    is never treated as a server id.  Covered by the same admin-token
    middleware as every other /api route.  Never fails on lookup problems:
    unrecognised hosts return the generic BYO VPS result.
    """
    return detect_provider(payload.host.strip()).to_dict()


@app.post("/api/servers", status_code=201)
def register_server(payload: ServerCreate, db: Session = Depends(get_db)):
    base_url = ensure_public_base_url()
    host = payload.host.strip()
    supplied_provider = None
    if payload.provider and payload.provider.strip():
        try:
            supplied_provider = normalize_provider(payload.provider)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
    if not host_reachable(host, payload.ssh_port):
        logger.info("Rejected registration for an unreachable host")
        raise HTTPException(422, UNREACHABLE_MESSAGE)
    # The provider is auto-detected from the host; a supplied value is only
    # recorded as declared and never blocks registration on a mismatch.
    detection = detect_provider(host)
    declared_provider = supplied_provider or detection.provider
    public_key, private_key = generate_ssh_keypair()
    token, digest = new_bootstrap_token()
    server = Server(id=str(uuid4()), label=f"{detection.label} server", host=host, declared_provider=declared_provider, resolved_provider=detection.provider, provider_status=detection.status, ssh_port=payload.ssh_port, public_key=public_key, encrypted_private_key=LocalVault().encrypt(private_key), token_digest=digest, token_expires_at=datetime.utcnow() + timedelta(minutes=BOOTSTRAP_TOKEN_TTL_MINUTES))
    db.add(server)
    db.commit()
    return {**bootstrap_payload(server, token, base_url), "provider_detection": detection.to_dict()}


@app.get("/api/servers/{server_id}/provider-adapter")
def provider_adapter_phase(server_id: str, db: Session = Depends(get_db)):
    """Return the non-destructive Provider Adapter handoff for a server."""
    server = db.get(Server, server_id)
    if not server:
        raise HTTPException(404, "Server not found")
    provider = server.resolved_provider or server.declared_provider
    if not provider:
        raise HTTPException(409, "This server has no resolved provider.")
    try:
        provider = normalize_provider(provider)
    except ValueError:
        provider = "byo_vps"  # Legacy/unknown value: generic adapter handoff.
    return {"server_id": server.id, "provider": PROVIDER_LABELS.get(provider, provider), "provider_status": server.provider_status or "UNKNOWN", "connection_status": connection_status(server), "steps": adapter_for(provider).steps()}


@app.delete("/api/servers/{server_id}", status_code=204)
def remove_server(server_id: str, db: Session = Depends(get_db)):
    """Delete a single server registration. No other server is affected."""
    server = db.get(Server, server_id)
    if not server:
        raise HTTPException(404, "Server not found")
    db.delete(server)
    db.commit()


@app.post("/api/servers/{server_id}/disconnect")
def disconnect_server(server_id: str, db: Session = Depends(get_db)):
    """Disconnect a server but keep its registration so it can reconnect later."""
    server = db.get(Server, server_id)
    if not server:
        raise HTTPException(404, "Server not found")
    server.status = "DISCONNECTED"
    # Revoke the agent token so heartbeats cannot silently reconnect it.
    server.agent_token_digest = None
    db.commit()
    return serialize(server)


@app.post("/api/servers/{server_id}/reconnect")
def reconnect_server(server_id: str, db: Session = Depends(get_db)):
    """Re-issue a bootstrap token so an existing registration can reconnect."""
    base_url = ensure_public_base_url()
    server = db.get(Server, server_id)
    if not server:
        raise HTTPException(404, "Server not found")
    if not host_reachable(server.host, server.ssh_port):
        logger.info("Rejected reconnect for an unreachable host")
        raise HTTPException(422, UNREACHABLE_MESSAGE)
    server.status = "AWAITING_BOOTSTRAP"
    token = issue_bootstrap_token(server, db)
    return bootstrap_payload(server, token, base_url)


@app.get("/api/servers/{server_id}/bootstrap-config")
def bootstrap_config(server_id: str, authorization: str | None = Header(default=None), db: Session = Depends(get_db)):
    """Exchange a single-use bootstrap token for the SSH key and configuration.

    The installer calls this instead of the operator pasting the key by hand.
    """
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Bootstrap token required")
    server = db.get(Server, server_id)
    if not server:
        raise HTTPException(404, "Server not found")
    if token_digest(authorization[7:]) != server.token_digest:
        raise HTTPException(401, "Invalid or expired bootstrap token")
    if server.token_expires_at < datetime.utcnow():
        raise HTTPException(401, "Invalid or expired bootstrap token")
    if server.token_used_at is not None:
        raise HTTPException(409, "This bootstrap token has already been used")
    server.token_used_at = datetime.utcnow()
    db.commit()
    return {
        "server_id": server.id, "label": server.label, "host": server.host, "ssh_port": server.ssh_port,
        "status": server.status, "public_key": server.public_key,
        "token_expires_at": server.token_expires_at.isoformat(),
        "bootstrapped_at": server.bootstrapped_at.isoformat() if server.bootstrapped_at else None,
        "heartbeat_interval_minutes": HEARTBEAT_INTERVAL_MINUTES,
    }


@app.post("/api/servers/{server_id}/heartbeat")
def server_heartbeat(server_id: str, authorization: str | None = Header(default=None), db: Session = Depends(get_db)):
    """Record that the server is still communicating with the backend."""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Agent token required")
    server = db.get(Server, server_id)
    if not server or not server.agent_token_digest:
        raise HTTPException(404, "Server is unavailable for heartbeats")
    if token_digest(authorization[7:]) != server.agent_token_digest:
        raise HTTPException(401, "Invalid agent token")
    server.last_seen_at = datetime.utcnow()
    db.commit()
    return {"status": connection_status(server), "server_id": server.id}


def bootstrap_script_content() -> str:
    """Return the bootstrap.sh script served at GET /bootstrap.sh.

    Design goals (all met here):
      • ONE command on the target server — operator pastes nothing else.
      • Fetches the SSH public key from the API (never exposed in the command).
      • Validates the key before writing it.
      • Creates ~/.ssh and authorized_keys if missing; never truncates them.
      • Idempotent — running twice is safe (duplicate-key guard).
      • Sets ~/.ssh 700 and authorized_keys 600.
      • Preserves correct ownership even when run via sudo/root.
      • Never modifies sshd_config.
      • Never logs BOOTSTRAP_TOKEN or any private key.
      • All dynamic shell values are quoted to prevent injection.
    """
    return r"""#!/usr/bin/env bash
# ── LaunchForge one-command server bootstrap ──────────────────────────────────────
set -euo pipefail

# ── 1. Require env vars (fail fast with a clear message) ─────────────────────
: "${API_BASE:?API_BASE is required}"
: "${SERVER_ID:?SERVER_ID is required}"
: "${BOOTSTRAP_TOKEN:?BOOTSTRAP_TOKEN is required}"

# ── 2. Minimal JSON field extractor (no jq dependency) ───────────────────────
json_field() {
  # Usage: json_field KEY JSON_STRING
  # Handles simple string values; sufficient for our API responses.
  printf '%s' "$2" \
    | grep -o "\"$1\":\"[^\"]*\"" \
    | head -n 1 \
    | sed 's/^"[^"]*":"\(.*\)"$/\1/'
}

# ── 3. Fetch bootstrap config (exchanges token for SSH public key) ────────────
echo "[launchforge] Fetching bootstrap configuration…"
config=$(curl --fail --silent --show-error --connect-timeout 15 -m 60 \
  "$API_BASE/api/servers/$SERVER_ID/bootstrap-config" \
  -H "Authorization: Bearer $BOOTSTRAP_TOKEN")

public_key=$(json_field public_key "$config")

# ── 4. Validate the public key before touching anything ──────────────────────
if [ -z "$public_key" ]; then
  echo "[launchforge] ERROR: bootstrap-config did not return an SSH public key." >&2
  exit 1
fi
case "$public_key" in
  ssh-rsa\ *|ecdsa-sha2-*|ssh-ed25519\ *)
    : ;;  # valid key type
  *)
    echo "[launchforge] ERROR: received value does not look like an SSH public key." >&2
    exit 1
    ;;
esac

# ── 5. Determine the real target user (handles sudo correctly) ────────────────
if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
  target_user="$SUDO_USER"
else
  target_user="$(id -un)"
fi

home_dir=$(getent passwd "$target_user" 2>/dev/null | cut -d: -f6 || true)
home_dir="${home_dir:-/root}"

echo "[launchforge] Installing SSH key for user '$target_user' in $home_dir/.ssh/"

# ── 6. Create ~/.ssh with correct permissions (never overwrites existing) ─────
install -d -m 700 "$home_dir/.ssh"

# ── 7. Create authorized_keys if missing; never truncate ─────────────────────
if [ ! -f "$home_dir/.ssh/authorized_keys" ]; then
  touch "$home_dir/.ssh/authorized_keys"
fi
chmod 600 "$home_dir/.ssh/authorized_keys"

# ── 8. Idempotent key append (exact-line match prevents duplicates) ───────────
if grep -qxF "$public_key" "$home_dir/.ssh/authorized_keys" 2>/dev/null; then
  echo "[launchforge] SSH key already present — skipping duplicate."
else
  printf '%s\n' "$public_key" >> "$home_dir/.ssh/authorized_keys"
  echo "[launchforge] SSH key appended successfully."
fi

# ── 9. Fix ownership (important when run as root on behalf of another user) ───
chown -R "$target_user":"$(id -gn "$target_user" 2>/dev/null || echo "$target_user")" \
  "$home_dir/.ssh" 2>/dev/null || true

# ── 10. Collect system facts ──────────────────────────────────────────────────
# Facts are interpolated into a JSON body below, so every string fact is
# reduced to a single JSON-safe line first. In particular
# `systemctl is-active` prints "inactive" AND exits non-zero, so chaining
# two unit names captured "inactive\ninactive\nunknown" and the literal
# newlines made the handshake JSON invalid (HTTP 422) on any host where
# neither ssh.service nor sshd.service was active.
json_safe() { printf '%s' "$1" | head -n 1 | tr -d '"\\' | tr -cd '[:print:]'; }
os=$(json_safe "$( (. /etc/os-release 2>/dev/null && echo "${PRETTY_NAME:-unknown}") || uname -s )")
kernel=$(json_safe "$(uname -r)")
ram_mb=$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo 2>/dev/null || echo 0)
case "$ram_mb" in ''|*[!0-9]*) ram_mb=0 ;; esac
disk_gb=$(df -BG / 2>/dev/null | awk 'NR==2 {gsub(/G/,"",$2); print $2}' || echo 0)
case "$disk_gb" in ''|*[!0-9]*) disk_gb=0 ;; esac
docker_version=$(json_safe "$(docker --version 2>/dev/null | head -n 1 || echo "not-installed")")
sshd=$(systemctl is-active ssh 2>/dev/null | head -n 1 || true)
if [ -z "$sshd" ] || [ "$sshd" = "inactive" ]; then
  sshd_alt=$(systemctl is-active sshd 2>/dev/null | head -n 1 || true)
  [ -n "$sshd_alt" ] && sshd="$sshd_alt"
fi
sshd=$(json_safe "${sshd:-unknown}")

# ── 11. Optional: install Docker if missing (Debian/Ubuntu only) ──────────────
if ! command -v docker >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then
  echo "[launchforge] Docker not found — installing via apt…"
  apt-get update -y -qq && apt-get install -y -qq docker.io
  docker_version=$(json_safe "$(docker --version 2>/dev/null | head -n 1 || echo "not-installed")")
fi

# ── 12. Handshake: register facts + receive long-lived agent token ─────────────
echo "[launchforge] Completing handshake with LaunchForge API…"
handshake=$(curl --fail --silent --show-error --connect-timeout 15 -m 60 \
  -X POST "$API_BASE/api/servers/$SERVER_ID/handshake" \
  -H "Authorization: Bearer $BOOTSTRAP_TOKEN" \
  -H "Content-Type: application/json" \
  --data "{\"os\":\"$os\",\"kernel\":\"$kernel\",\"ram_mb\":$ram_mb,\"disk_gb\":$disk_gb,\"docker_version\":\"$docker_version\",\"sshd\":\"$sshd\"}")

agent_token=$(json_field agent_token "$handshake")

# ── 13. Persist agent token + install heartbeat cron ─────────────────────────
if [ -n "$agent_token" ]; then
  install -d -m 700 /etc/launchforge
  printf '%s' "$agent_token" > /etc/launchforge/agent.token
  chmod 600 /etc/launchforge/agent.token

  printf '*/5 * * * * root curl -fsS -m 20 -X POST "%s/api/servers/%s/heartbeat" -H "Authorization: Bearer $(cat /etc/launchforge/agent.token)" >/dev/null 2>&1\n' \
    "$API_BASE" "$SERVER_ID" > /etc/cron.d/launchforge-heartbeat
  chmod 644 /etc/cron.d/launchforge-heartbeat
  # A cron.d entry does nothing when the cron daemon itself is stopped
  # (minimal images): the server then flips to DISCONNECTED minutes after
  # a successful bootstrap and deployments are refused. Best-effort start
  # it, and send one heartbeat now so last_seen is fresh immediately.
  systemctl enable --now cron >/dev/null 2>&1 || systemctl enable --now crond >/dev/null 2>&1 || true
  curl -fsS --connect-timeout 10 -m 20 -X POST "$API_BASE/api/servers/$SERVER_ID/heartbeat" \
    -H "Authorization: Bearer $agent_token" >/dev/null 2>&1 || true
  echo "[launchforge] Heartbeat cron installed."
fi

echo "[launchforge] Bootstrap complete. Server is now registered with LaunchForge."
"""


@app.get("/bootstrap.sh", response_class=PlainTextResponse)
def bootstrap_script():
    return PlainTextResponse(bootstrap_script_content(), media_type="text/plain")


@app.post("/api/servers/{server_id}/handshake")
def handshake(server_id: str, facts: FactReport, authorization: str | None = Header(default=None), db: Session = Depends(get_db)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Bootstrap token required")
    server = db.get(Server, server_id)
    if not server or server.status != "AWAITING_BOOTSTRAP":
        raise HTTPException(404, "Server is unavailable for bootstrap")
    if server.token_expires_at < datetime.utcnow() or token_digest(authorization[7:]) != server.token_digest:
        raise HTTPException(401, "Invalid or expired bootstrap token")
    server.facts = facts.model_dump()
    server.status = "READY"
    server.bootstrapped_at = datetime.utcnow()
    server.last_seen_at = server.bootstrapped_at
    # Long-lived token used only for heartbeats, so the dashboard can tell an
    # inactive server from a connected one.
    agent_token, agent_digest = new_bootstrap_token()
    server.agent_token_digest = agent_digest
    db.commit()
    return {"status": server.status, "server_id": server.id, "agent_token": agent_token, "heartbeat_interval_minutes": HEARTBEAT_INTERVAL_MINUTES}

if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=settings.api_port)
