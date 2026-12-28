from contextlib import asynccontextmanager
import asyncio
import ipaddress
import logging
import re
import socket
import threading
import time

from datetime import datetime, timedelta, timezone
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
    from .logging_config import configure_logging
    from .database import Base, SessionLocal, engine, ensure_doctor_schema, ensure_environment_schema, ensure_part_c_schema, ensure_part_d_schema, ensure_part_e_schema, ensure_server_schema, get_db
    from .models import DeploymentEvent, DeploymentJob, DeploymentPlanRecord, DeploymentRun, RepositoryAnalysis, Server
    from .github import GitHubFetchError, GitHubRateLimitError, GitHubTimeoutError, BranchNotFound, RepositoryNotFound, RepositoryUrlError, fetch_branch, fetch_metadata, parse_repository_url
    from .deployment_queue import QueueUnavailable, enqueue_job
    from .deployment_planner import DeploymentPlanningError, latest_plan_for_job, latest_plan_for_repository, plan_repository
    from .security import LocalVault, generate_ssh_keypair, new_bootstrap_token, token_digest
    from .tunnels import PinggyTunnel, PublicUrlHealth, TunnelError, TunnelManager, build_fallback_tunnel, check_public_url_health_with_retries
    from .provider_adapter import PROVIDER_LABELS, adapter_for, normalize_provider
    from .provider_detection import detect_provider
    from .deployment_resources import build_live_urls
    from .execution_pipeline import GateClosed, active_run_for_job, create_run, latest_run_for_job, preflight as run_preflight, request_cancel, serialize_run, start_in_background
    from .execution_transport import HostKeyMismatch, TransportError, connect as transport_connect
    from .projects import find_project, list_projects, project_command
    from .environment_stage import validate_environment
    from .env_store import EnvironmentStoreError, set_values, summary as environment_summary
    from .transparency import emit, events_for_run, redact, stream_run
    from .ai_doctor_bridge import continue_ai_doctor, doctor_mode
    from .doctor_control import apply_remediation as control_apply_remediation, canary as control_canary, collect_evidence as control_collect_evidence, health as control_health, postvalidate as control_postvalidate, prevalidate as control_prevalidate, restart as control_restart, resume as control_resume, rollback as control_rollback
except ImportError:  # Supports the existing direct `python main.py` entrypoint.
    from config import get_settings
    from logging_config import configure_logging
    from database import Base, SessionLocal, engine, ensure_doctor_schema, ensure_environment_schema, ensure_part_c_schema, ensure_part_d_schema, ensure_part_e_schema, ensure_server_schema, get_db
    from models import DeploymentEvent, DeploymentJob, DeploymentPlanRecord, DeploymentRun, RepositoryAnalysis, Server
    from github import GitHubFetchError, GitHubRateLimitError, GitHubTimeoutError, BranchNotFound, RepositoryNotFound, RepositoryUrlError, fetch_branch, fetch_metadata, parse_repository_url
    from deployment_queue import QueueUnavailable, enqueue_job
    from deployment_planner import DeploymentPlanningError, latest_plan_for_job, latest_plan_for_repository, plan_repository
    from security import LocalVault, generate_ssh_keypair, new_bootstrap_token, token_digest
    from tunnels import PinggyTunnel, PublicUrlHealth, TunnelError, TunnelManager, build_fallback_tunnel, check_public_url_health_with_retries
    from provider_adapter import PROVIDER_LABELS, adapter_for, normalize_provider
    from provider_detection import detect_provider
    from deployment_resources import build_live_urls
    from execution_pipeline import GateClosed, active_run_for_job, create_run, latest_run_for_job, preflight as run_preflight, request_cancel, serialize_run, start_in_background
    from execution_transport import HostKeyMismatch, TransportError, connect as transport_connect
    from projects import find_project, list_projects, project_command
    from environment_stage import validate_environment
    from env_store import EnvironmentStoreError, set_values, summary as environment_summary
    from transparency import emit, events_for_run, redact, stream_run
    from ai_doctor_bridge import continue_ai_doctor, doctor_mode
    from doctor_control import apply_remediation as control_apply_remediation, canary as control_canary, collect_evidence as control_collect_evidence, health as control_health, postvalidate as control_postvalidate, prevalidate as control_prevalidate, restart as control_restart, resume as control_resume, rollback as control_rollback

settings = get_settings()
configure_logging(getattr(settings, 'log_level', 'info'))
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


# ── Tunnel health state ─────────────────────────────────────────────────────
# A printed tunnel URL is not proof it still serves the API: free tunnels
# rotate/die and answer 502/503 while SSH looks alive (the rebuilt-Linode
# bootstrap failure). The public base URL is therefore verified through
# /api/health before any bootstrap command is issued, monitored while a
# server is AWAITING_BOOTSTRAP, and tracked here so the dashboard can
# detect a change (version bump) and prompt regenerating the command —
# an already-pasted command's base URL cannot change retroactively.
_tunnel_state_lock = threading.Lock()
# Serializes verify/start/restart so the background monitor, POST
# /api/tunnel and server create/reconnect never race two tunnels.
_tunnel_operation_lock = threading.RLock()
_tunnel_state: dict = {
    "status": "unknown",  # unknown | healthy | dead | error | stopped
    "public_url": None,
    "previous_public_url": None,
    "provider": None,
    "checked_at": None,
    "http_status": None,
    "detail": None,
    "version": 0,
    "requires_regenerate": False,
}


def _tunnel_health_timeout() -> float:
    try:
        return max(0.5, min(float(getattr(settings, "tunnel_health_check_timeout_seconds", 5.0)), 15.0))
    except (TypeError, ValueError):
        return 5.0


def _tunnel_health_attempts() -> int:
    try:
        return max(1, min(int(getattr(settings, "tunnel_health_check_attempts", 3)), 5))
    except (TypeError, ValueError):
        return 3


def _has_awaiting_bootstrap() -> bool:
    """True while any server still needs its bootstrap command to work."""
    try:
        with SessionLocal() as db:
            return db.query(Server.id).filter(Server.status == "AWAITING_BOOTSTRAP").first() is not None
    except Exception:  # DB not ready etc.: assume yes, verification is cheap
        logger.warning("Could not check for servers awaiting bootstrap", exc_info=True)
        return True


def _record_tunnel_state(*, status: str, public_url: str | None,
                         provider: str | None, detail: str | None = None,
                         http_status: int | None = None,
                         checked_at: datetime | None = None,
                         awaiting_bootstrap: bool | None = None) -> dict:
    """Update tracked tunnel state; bump version on any visible change."""
    with _tunnel_state_lock:
        old_url = _tunnel_state["public_url"]
        changed = (
            _tunnel_state["status"] != status
            or old_url != public_url
            or _tunnel_state["provider"] != provider
        )
        if old_url and old_url != public_url:
            _tunnel_state["previous_public_url"] = old_url
            # A command already shown to the user points at old_url and
            # cannot be rewritten; if a server is still waiting on it the
            # dashboard must prompt regenerating. With nobody awaiting,
            # there is nothing to regenerate.
            if awaiting_bootstrap is None:
                awaiting_bootstrap = _has_awaiting_bootstrap()
            if awaiting_bootstrap:
                _tunnel_state["requires_regenerate"] = True
        if status in {"dead", "error", "stopped"} and old_url:
            if awaiting_bootstrap is None:
                awaiting_bootstrap = _has_awaiting_bootstrap()
            if awaiting_bootstrap:
                _tunnel_state["requires_regenerate"] = True
        _tunnel_state.update({
            "status": status,
            "public_url": public_url,
            "provider": provider,
            "detail": detail,
            "http_status": http_status,
            "checked_at": (checked_at or datetime.now(timezone.utc)).isoformat(),
        })
        if changed:
            _tunnel_state["version"] += 1
        return dict(_tunnel_state)


def _clear_regenerate_if_single_awaiting(db: Session) -> None:
    """Clear the regenerate prompt once a fresh command covers everyone.

    With several servers awaiting bootstrap, issuing one fresh command
    does not fix the others' dead-URL commands, so the flag stays until
    the monitor sees nobody awaiting.
    """
    try:
        awaiting = db.query(Server).filter(
            Server.status == "AWAITING_BOOTSTRAP").count()
    except Exception:
        return
    if awaiting <= 1:
        with _tunnel_state_lock:
            _tunnel_state["requires_regenerate"] = False


def tunnel_status_payload(public_url: str | None = None,
                          provider: str | None = None) -> dict:
    """Flat tunnel fields for /api/tunnel, server and bootstrap payloads.

    Never probes the network (the dashboard polls this); it reports the
    last verification. ``public_url``/``provider`` overrides pin the
    payload to a just-issued command's base URL.
    """
    with _tunnel_state_lock:
        state = dict(_tunnel_state)
    current_url = tunnel_manager.public_url_for(TUNNEL_DEPLOYMENT_ID) or _configured_public_url()
    url = public_url or current_url or state["public_url"]
    if not url and state["status"] in {"dead", "error"}:
        # Keep showing the dead URL that failed, not a blank, so the
        # dashboard can explain what died and prompt regeneration.
        url = state["previous_public_url"]
    resolved_provider = provider or tunnel_manager.provider_for(TUNNEL_DEPLOYMENT_ID)
    if not resolved_provider and url and url == _configured_public_url():
        resolved_provider = "configured"
    if not resolved_provider and url in {state["public_url"], state["previous_public_url"]}:
        resolved_provider = state["provider"]
    # If the live URL differs from the last verified one, the old verdict
    # does not apply to it — except a dead/error verdict, which must stay
    # visible (not resurrect the dead configured URL as "unknown").
    verdict_applies = (
        url == state["public_url"]
        or state["status"] in {"dead", "error"}
    )
    status = state["status"] if verdict_applies else "unknown"
    return {
        "public_url": url,
        "provider": resolved_provider,
        "status": status,
        "healthy": status == "healthy",
        "checked_at": state["checked_at"] if verdict_applies else None,
        "http_status": state["http_status"] if verdict_applies else None,
        "detail": state["detail"] if verdict_applies else None,
        "version": state["version"],
        "previous_public_url": state["previous_public_url"],
        "requires_regenerate": bool(state["requires_regenerate"]),
        "local_url": local_api_url(),
    }


class TunnelHealthMonitor:
    """Periodic tunnel verification while a server awaits bootstrap.

    Injectable callbacks/interval for tests; the thread is a daemon and
    ``stop()`` joins it (bounded), so app lifespan owns its lifetime and
    tests never leak it.
    """

    def __init__(self, *, interval_seconds: float, check_callback,
                 awaiting_callback, initial_delay_seconds: float | None = None):
        self.interval_seconds = float(interval_seconds)
        self._check = check_callback
        self._awaiting = awaiting_callback
        self._initial_delay = (
            min(5.0, self.interval_seconds)
            if initial_delay_seconds is None else float(initial_delay_seconds)
        )
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def tick(self) -> bool:
        """One synchronous monitor pass; True when a check ran."""
        if not self._awaiting():
            with _tunnel_state_lock:
                # Nobody is waiting on a command any more.
                _tunnel_state["requires_regenerate"] = False
            return False
        try:
            self._check()
        except Exception:
            logger.warning("Tunnel health monitor check failed", exc_info=True)
        return True

    def _run(self) -> None:
        if self._stop_event.wait(self._initial_delay):
            return
        while not self._stop_event.is_set():
            self.tick()
            if self._stop_event.wait(self.interval_seconds):
                return

    def start(self) -> None:
        if self.running or self.interval_seconds <= 0:
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run, name="tunnel-health-monitor", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        self._stop_event.set()
        thread, self._thread = self._thread, None
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=timeout)


tunnel_health_monitor: TunnelHealthMonitor | None = None


def _monitor_tunnel_once() -> bool:
    """Monitor pass: verify (and if dead, restart) the bootstrap tunnel."""
    if not _has_awaiting_bootstrap():
        with _tunnel_state_lock:
            _tunnel_state["requires_regenerate"] = False
        return False
    try:
        start_public_tunnel()
    except TunnelError as exc:
        # State already recorded by start_public_tunnel; next tick retries.
        logger.warning("Tunnel restart while awaiting bootstrap failed: %s", exc)
    return True


@asynccontextmanager
async def lifespan(_: FastAPI):
    global tunnel_health_monitor
    # Run tunnel start in a thread pool so Uvicorn can start listening immediately
    if settings.tunnel_auto_start:
        loop = asyncio.get_running_loop()
        loop.run_in_executor(None, _safe_start_tunnel)
    # Watch the tunnel while any server awaits bootstrap so a dead/rotated
    # URL is restarted (and flagged for command regeneration) before the
    # user pastes a command that would only get 502 on the VPS.
    if getattr(settings, "tunnel_health_monitor_enabled", True):
        try:
            interval = float(getattr(settings, "tunnel_health_check_interval_seconds", 20.0))
        except (TypeError, ValueError):
            interval = 20.0
        if interval > 0:
            tunnel_health_monitor = TunnelHealthMonitor(
                interval_seconds=max(1.0, interval),
                check_callback=_monitor_tunnel_once,
                awaiting_callback=_has_awaiting_bootstrap,
            )
            tunnel_health_monitor.start()
    try:
        yield
    except asyncio.CancelledError:
        # Ctrl+C: uvicorn cancels the lifespan task while shutting down.
        # That is a normal stop, not an error — clean up below and finish
        # quietly instead of dumping a CancelledError traceback.
        logger.info("LaunchForge shutting down...")
    finally:
        if tunnel_health_monitor is not None:
            tunnel_health_monitor.stop()
            tunnel_health_monitor = None
        try:
            tunnel_manager.stop_all()
        except Exception:
            logger.debug("Tunnel cleanup during shutdown failed", exc_info=True)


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
    try:
        return await _require_admin_token(request, call_next)
    except asyncio.CancelledError:
        # In-flight polling request cancelled by Ctrl+C shutdown: close
        # silently with 503 instead of a traceback + 500 in the terminal.
        return JSONResponse(status_code=503,
                            content={"detail": "LaunchForge is shutting down."})


async def _require_admin_token(request, call_next):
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
    # Strict explicit selection: a deployment job is created ONLY for the
    # repository + branch + target server the user selected and confirmed
    # in the wizard. Nothing is ever deployed from history automatically.
    branch: str | None = Field(default=None, max_length=200)
    server_id: str | None = Field(default=None, max_length=36)
    confirmed: bool = False
    redeploy_existing: bool = False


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


# A stale Doctor process (started before the unglue fixes) can still send
# detail text with a .env key glued onto the model name, e.g.
# "openai/gpt-oss-120bDOCTOR_URL=http://127.0.0.1:8010". Sanitize on
# receipt/display unconditionally so it can never be stored or shown,
# whatever process produced it. The transition must be a value character
# (lowercase/digit/./_/-//) directly followed by an underscored CAPS key,
# so a standalone "DOCTOR_URL=http://..." mention is left untouched.
_GLUED_DETAIL_KEY = re.compile(
    r"([A-Za-z0-9._/-]*[a-z0-9./-])"
    r"(?:DOCTOR_URL|DOCTOR_SHARED_TOKEN|GROQ_API_KEY|GROQ_API_KEY_FALLBACK|"
    r"GROQ_MODEL|LLM_API_KEY_2|LLM_BASE_URL_2|LLM_MODEL_2|ADMIN_TOKEN|"
    r"VAULT_MASTER_KEY|DATABASE_URL|REDIS_URL|[A-Z][A-Z0-9]*_[A-Z0-9_]+)"
    r"=\S+")


def sanitize_doctor_detail(detail: str | None) -> str | None:
    """Cut glued ``KEY=value`` tails out of Doctor detail text."""
    if not detail:
        return detail
    return _GLUED_DETAIL_KEY.sub(r"\1", str(detail))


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



def _live_for_run(db: Session, run) -> dict:
    server = db.get(Server, run.server_id) if run else None
    record = db.get(DeploymentPlanRecord, run.plan_id) if run and run.plan_id else None
    return serialize_run(run, server, record.plan if record else None)


def _live_for_server(db: Session, server: Server) -> dict | None:
    run = (db.query(DeploymentRun)
           .filter(DeploymentRun.server_id == server.id,
                   DeploymentRun.status == "SUCCEEDED")
           .order_by(DeploymentRun.created_at.desc()).first())
    if not run:
        return None
    record = db.get(DeploymentPlanRecord, run.plan_id) if run.plan_id else None
    live = build_live_urls(server.host, (record.plan or {}).get("resources") if record else None)
    return live if live.get("live_url") else None


def serialize(server: Server, live: dict | None = None) -> dict:
    tunnel = tunnel_status_payload()
    bootstrap = None
    if server.status == "AWAITING_BOOTSTRAP":
        expires_at = server.token_expires_at
        seconds_left = (
            max(0, int((expires_at - datetime.utcnow()).total_seconds()))
            if expires_at else 0
        )
        bootstrap = {
            "token_expires_at": expires_at.isoformat() if expires_at else None,
            "expires_at": expires_at.isoformat() if expires_at else None,
            "expires_in_seconds": seconds_left,
            "expired": seconds_left <= 0,
            "token_used": server.token_used_at is not None,
            # True when the tunnel died/changed after this server's
            # command was issued (or its token expired/was used): the
            # dashboard should prompt regenerating via reconnect.
            "requires_regenerate": bool(
                tunnel["requires_regenerate"] or seconds_left <= 0
                or server.token_used_at is not None
            ),
            "tunnel": tunnel,
        }
    live = live or {}
    return {"live_url": live.get("live_url"), "direct_url": live.get("direct_url"),
            "public_url": live.get("public_url"), "health_url": live.get("health_url"),
            "live_port": live.get("port"), "health_path": live.get("health_path"),
            "id": server.id, "label": server.label, "host": server.host, "ssh_port": server.ssh_port, "status": server.status, "connection_status": connection_status(server), "last_seen_at": server.last_seen_at.isoformat() if server.last_seen_at else None, "facts": server.facts, "declared_provider": server.declared_provider, "resolved_provider": server.resolved_provider, "provider_status": server.provider_status, "provider_label": PROVIDER_LABELS.get(server.resolved_provider or server.declared_provider or "", "Other / BYO VPS"), "created_at": server.created_at.isoformat(), "tunnel": tunnel, "bootstrap": bootstrap}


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


def refresh_server_contact(db: Session, server: Server) -> str:
    """Connection status, revived by a live SSH-port probe when stale.

    The heartbeat cron does nothing on minimal images without a cron
    daemon, so a perfectly reachable server flipped to DISCONNECTED
    30 minutes after bootstrap and deployments were refused (live
    2026-12-28). A successful TCP connect to the SSH port is direct
    evidence the server is up: refresh last_seen and allow the deploy.
    Only the timestamp changes; registration/status are untouched.
    """
    status = connection_status(server)
    if status != "DISCONNECTED":
        return status
    try:
        with socket.create_connection(
                (server.host, server.ssh_port or 22), timeout=3) as conn:
            conn.settimeout(3)
            if not conn.recv(4).startswith(b"SSH-"):
                return status
    except OSError:
        return status
    server.last_seen_at = datetime.utcnow()
    db.commit()
    return connection_status(server)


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
    """Current externally reachable API URL (last known, unverified).

    Issuing paths must use ensure_public_base_url(), which verifies the
    URL through the public health check before a token is created.
    """
    tunnel_url = tunnel_manager.public_url_for(TUNNEL_DEPLOYMENT_ID)
    if tunnel_url:
        return tunnel_url
    configured = _configured_public_url()
    if configured:
        return configured
    raise HTTPException(503, "No public tunnel is active and PUBLIC_API_BASE_URL is not an externally reachable HTTPS URL. Start the tunnel (POST /api/tunnel) or set PUBLIC_API_BASE_URL.")


def local_api_url() -> str:
    return f"http://127.0.0.1:{settings.api_port}"


def _is_local_bootstrap_url(url: str) -> bool:
    """The gated loopback test URL: exempt from public verification."""
    if not getattr(settings, "allow_local_bootstrap_base_url", False):
        return False
    parsed = urlparse(url or "")
    return parsed.scheme == "http" and (parsed.hostname or "").lower() in {
        "localhost", "127.0.0.1", "::1"}


def _probe_public_url(url: str) -> PublicUrlHealth:
    """Verify a candidate base URL serves /api/health from the public side."""
    if _is_local_bootstrap_url(url):
        return PublicUrlHealth(
            ok=True, url=url.rstrip("/"), http_status=200,
            detail="local bootstrap URL (public verification skipped by ALLOW_LOCAL_BOOTSTRAP_BASE_URL)",
        )
    return check_public_url_health_with_retries(
        url,
        health_path=getattr(settings, "pinggy_health_path", "/api/health") or "/api/health",
        timeout_seconds=_tunnel_health_timeout(),
        attempts=_tunnel_health_attempts(),
    )


_PROVIDER_CHAIN = ["pinggy", "localhost.run", "serveo", "cloudflare", "localtunnel"]


def _provider_order_after(dead_provider: str | None) -> list[str] | None:
    """Chain rotated so providers after the dead one are tried first."""
    if dead_provider not in _PROVIDER_CHAIN:
        return None
    index = _PROVIDER_CHAIN.index(dead_provider)
    return _PROVIDER_CHAIN[index + 1:] + _PROVIDER_CHAIN[:index + 1]


def _start_fresh_tunnel(dead_provider: str | None = None) -> str:
    """Start a new fallback tunnel; each candidate URL is health-verified."""
    tunnel = build_fallback_tunnel(
        settings.api_port,
        attempt_timeout_seconds=settings.tunnel_attempt_timeout_seconds,
        pinggy_ssh_host=settings.pinggy_ssh_host,
        pinggy_ssh_port=settings.pinggy_ssh_port,
        pinggy_token=settings.pinggy_token,
        pinggy_health_path=settings.pinggy_health_path,
        health_checker=_probe_public_url,
        health_timeout_seconds=_tunnel_health_timeout(),
        health_attempts=_tunnel_health_attempts(),
        provider_order=_provider_order_after(dead_provider),
        download_cloudflared=True,
    )
    url = tunnel_manager.start_for(TUNNEL_DEPLOYMENT_ID, tunnel)
    provider = tunnel_manager.provider_for(TUNNEL_DEPLOYMENT_ID) or getattr(tunnel, "provider_name", None)
    health = getattr(tunnel, "last_health", None)
    if health is not None and health.url.rstrip("/") == url.rstrip("/") and health.ok:
        _record_tunnel_state(
            status="healthy", public_url=url, provider=provider,
            detail=health.detail, http_status=health.http_status,
            checked_at=health.checked_at,
        )
    else:
        # A tunnel object without verification evidence (should not happen
        # via build_fallback_tunnel): verify before trusting it.
        health = _probe_public_url(url)
        _record_tunnel_state(
            status="healthy" if health.ok else "dead", public_url=url,
            provider=provider, detail=health.detail,
            http_status=health.http_status, checked_at=health.checked_at,
        )
        if not health.ok:
            tunnel_manager.stop_for(TUNNEL_DEPLOYMENT_ID)
            raise TunnelError(
                f"New tunnel URL {url} failed public verification ({health.detail}).")
    return url


def start_public_tunnel() -> str:
    """Return a *verified-live* public base URL, restarting if dead.

    - Existing tunnel: probed through /api/health; if dead (502/503/
      unreachable/screening) it is stopped and a fresh tunnel is started
      trying the next providers first.
    - Configured PUBLIC_API_BASE_URL: probed too; if dead, falls back to
      a tunnel, and only fails (clearly) if no tunnel works either.
    - The gated local test URL is exempt from public verification.
    A bootstrap command is therefore only ever issued with a live URL.
    """
    with _tunnel_operation_lock:
        existing_url = tunnel_manager.public_url_for(TUNNEL_DEPLOYMENT_ID)
        if existing_url:
            provider = tunnel_manager.provider_for(TUNNEL_DEPLOYMENT_ID)
            health = _probe_public_url(existing_url)
            if not health.ok:
                # Transient probe failure (DNS blip/screening) must not
                # flap a healthy tunnel: confirm death with a second probe.
                time.sleep(2)
                health = _probe_public_url(existing_url)
            if health.ok:
                _record_tunnel_state(
                    status="healthy", public_url=existing_url, provider=provider,
                    detail=health.detail, http_status=health.http_status,
                    checked_at=health.checked_at,
                )
                return existing_url
            logger.warning(
                "Public tunnel %s (%s) is dead: %s; restarting",
                existing_url, provider, health.detail)
            _record_tunnel_state(
                status="dead", public_url=existing_url, provider=provider,
                detail=health.detail, http_status=health.http_status,
                checked_at=health.checked_at,
            )
            tunnel_manager.stop_for(TUNNEL_DEPLOYMENT_ID)
            try:
                return _start_fresh_tunnel(dead_provider=provider)
            except TunnelError as exc:
                _record_tunnel_state(
                    status="error", public_url=None, provider=None,
                    detail=f"previous tunnel {existing_url} died ({health.detail}); restart failed: {exc}",
                    http_status=health.http_status,
                )
                raise TunnelError(
                    f"Public tunnel {existing_url} stopped serving the API "
                    f"({health.detail}) and restarting it failed: {exc}") from exc
        configured = _configured_public_url()
        if configured:
            health = _probe_public_url(configured)
            if health.ok:
                _record_tunnel_state(
                    status="healthy", public_url=configured, provider="configured",
                    detail=health.detail, http_status=health.http_status,
                    checked_at=health.checked_at,
                )
                return configured
            logger.warning(
                "Configured PUBLIC_API_BASE_URL %s is dead: %s; falling back to a tunnel",
                configured, health.detail)
            _record_tunnel_state(
                status="dead", public_url=configured, provider="configured",
                detail=health.detail, http_status=health.http_status,
                checked_at=health.checked_at,
            )
            try:
                url = _start_fresh_tunnel()
            except TunnelError as exc:
                _record_tunnel_state(
                    status="error", public_url=None, provider=None,
                    detail=f"configured PUBLIC_API_BASE_URL {configured} is dead ({health.detail}); tunnel fallback failed: {exc}",
                    http_status=health.http_status,
                )
                raise TunnelError(
                    f"Configured PUBLIC_API_BASE_URL {configured} does not serve "
                    f"the API ({health.detail}) and starting a fallback tunnel "
                    f"failed: {exc} Fix PUBLIC_API_BASE_URL or your internet/"
                    "firewall, then retry.") from exc
            with _tunnel_state_lock:
                _tunnel_state["detail"] = (
                    f"configured PUBLIC_API_BASE_URL {configured} is dead "
                    f"({health.detail}); using verified tunnel instead")
            return url
        try:
            return _start_fresh_tunnel()
        except TunnelError as exc:
            _record_tunnel_state(
                status="error", public_url=None, provider=None, detail=str(exc))
            raise


# Backwards-compatible alias (older code/tests may import this name).
start_pinggy_tunnel = start_public_tunnel


def ensure_public_base_url() -> str:
    """Verified-live public URL for a bootstrap command.

    Server creation/reconnect call this *before* issuing a token, so a
    dead tunnel is restarted (next providers first) and the command is
    only generated with a URL proven to serve /api/health publicly.
    Failure is a prompt 502 listing every provider tried.
    """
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
        raise HTTPException(429, str(exc), headers={"Retry-After": str(getattr(exc, "retry_after_seconds", 60))}) from exc
    except GitHubTimeoutError as exc:
        logger.warning("GitHub metadata request timed out")
        raise HTTPException(504, str(exc)) from exc
    except GitHubFetchError as exc:
        logger.warning("GitHub metadata fetch failed")
        raise HTTPException(502, str(exc)) from exc


@app.post("/api/deployment-jobs", status_code=202)
def create_deployment_job(payload: DeploymentRequest, db: Session = Depends(get_db)):
    """Create a job ONLY from an explicit, confirmed user selection.

    Strict selection contract: the user must have selected this exact
    repository, branch and target server and confirmed the summary.
    Metadata and branch existence are re-verified server-side (client
    metadata is never trusted), the server must be READY, and an
    existing project for the same repo+server requires an explicit
    redeploy choice. Nothing from history is ever deployed automatically.
    """
    try:
        repository = parse_repository_url(payload.repository_url)
    except RepositoryUrlError as exc:
        logger.warning("Rejected invalid GitHub repository URL for deployment")
        raise HTTPException(422, str(exc)) from exc
    if not payload.confirmed:
        raise HTTPException(422, "Confirm the deployment summary (repository, branch and target server) before deploying.")
    if not payload.server_id:
        raise HTTPException(422, "Select the target server for this deployment.")
    server = db.get(Server, payload.server_id)
    if not server:
        raise HTTPException(404, "Selected server not found.")
    if refresh_server_contact(db, server) != "READY":
        raise HTTPException(409, f"{server.label} ({server.host}) is not connected ({connection_status(server)}). Reconnect it before deploying.")
    try:
        metadata = fetch_metadata(repository)
    except RepositoryNotFound as exc:
        raise HTTPException(404, str(exc)) from exc
    except GitHubRateLimitError as exc:
        raise HTTPException(429, str(exc), headers={"Retry-After": str(getattr(exc, "retry_after_seconds", 60))}) from exc
    except GitHubTimeoutError as exc:
        raise HTTPException(504, str(exc)) from exc
    except GitHubFetchError as exc:
        raise HTTPException(502, str(exc)) from exc
    if metadata.get("empty_repo"):
        raise HTTPException(422, "This repository is empty; there is nothing to deploy.")
    if metadata.get("archived"):
        raise HTTPException(422, "This repository is archived on GitHub and cannot be deployed.")
    branch = (payload.branch or metadata.get("default_branch") or "").strip()
    if not branch:
        raise HTTPException(422, "Select a branch to deploy.")
    try:
        branch_info = fetch_branch(repository, branch)
    except BranchNotFound as exc:
        raise HTTPException(422, str(exc)) from exc
    except GitHubRateLimitError as exc:
        raise HTTPException(429, str(exc), headers={"Retry-After": str(getattr(exc, "retry_after_seconds", 60))}) from exc
    except GitHubFetchError as exc:
        raise HTTPException(502, str(exc)) from exc
    # Duplicate project on the same server: explicit redeploy choice only.
    existing = None
    for group in list_projects(db, verify=False).values():
        for project in group:
            if (project["repository_url"] == repository.normalized_url
                    and project["server_id"] == server.id):
                existing = project
                break
    if existing and not payload.redeploy_existing:
        raise HTTPException(409, {
            "code": "DUPLICATE_PROJECT",
            "message": (f"{repository.owner}/{repository.repo} already has a project "
                        f"on {server.host} (port {existing.get('port')}, status "
                        f"{existing.get('status')}). Confirm redeploying the existing "
                        "project, or cancel."),
            "project": {k: existing.get(k) for k in
                        ("id", "name", "port", "status", "server_host")},
        })
    metadata = {**metadata,
                "selected_branch": branch_info["branch"],
                "branch_commit_sha": branch_info["commit_sha"],
                "target_server_id": server.id,
                "target_server_host": server.host,
                "selection_confirmed": True}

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
    return {"jobId": job.id, "status": "QUEUED", "selection": {
        "repository": f"{repository.owner}/{repository.repo}",
        "branch": branch_info["branch"],
        "commit_sha": branch_info["commit_sha"],
        "server_id": server.id, "server_host": server.host,
        "existing_port": existing.get("port") if existing else None,
    }}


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
            "detail": sanitize_doctor_detail(job.doctor_detail),
            "mode": ((job.doctor_report or {}).get("mode")
                     if isinstance(job.doctor_report, dict) else None) or doctor_mode(settings),
            "updated_at": job.doctor_updated_at.isoformat() if job.doctor_updated_at else None,
            "outcome": job.doctor_outcome,
            "report": job.doctor_report,
        },
        # The doctor can create the execution run after Gate 1 approval. Return
        # its identity here so a browser that did not click the manual execute
        # button can still attach to the live event stream.
        "run": _live_for_run(db, latest_run) if latest_run else None,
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
    payload.detail = sanitize_doctor_detail(payload.detail)
    _latest = latest_run_for_job(db, job.id)
    if _latest and _latest.status == "SUCCEEDED" and payload.status in {"ESCALATED", "FAILED", "USER_ACTION_REQUIRED"}:
        payload.status = "COMPLETED"
        payload.detail = "Deployment verified live; earlier Doctor escalation was resolved in the same run."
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
    _latest = latest_run_for_job(db, job.id)
    if _latest and _latest.status == "SUCCEEDED" and outcome in {"ESCALATED", "FAILED", "USER_ACTION_REQUIRED"}:
        outcome = "SUCCESS"
        payload = {**payload, "outcome": "SUCCESS", "status": "COMPLETED",
                   "error": "Deployment verified live; earlier Doctor escalation was resolved in the same run."}
    job.doctor_report = redact(payload)
    job.doctor_outcome = outcome
    job.doctor_status = str(payload.get("status") or ("COMPLETED" if outcome == "SUCCESS" else "ESCALATED"))[:32]
    job.doctor_detail = sanitize_doctor_detail(str(((payload.get("report") or {}).get("nextAction") or payload.get("error") or "AI Doctor completed."))[:4000])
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
        if refresh_server_contact(db, server) != "READY":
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

    # The target server was explicitly selected at job creation; execution
    # may not silently retarget to a different server.
    selected_server_id = (job.repository_metadata or {}).get("target_server_id")
    if selected_server_id and server_id and server_id != selected_server_id:
        raise HTTPException(409, "This deployment was confirmed for a different target server. Start a new deployment to change servers.")
    server = _resolve_execution_server(db, server_id or selected_server_id)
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
    return _live_for_run(db, run)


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
    return {**_live_for_run(db, run), "events": events_for_run(run_id, after)}


@app.get("/api/deployment-jobs/{job_id}/run")
def deployment_run_for_job(job_id: str, db: Session = Depends(get_db)):
    """The most recent run for a job, so the dashboard can restore live state."""
    run = latest_run_for_job(db, job_id)
    if not run:
        raise HTTPException(404, "No deployment run exists for this job yet.")
    return {**_live_for_run(db, run), "events": events_for_run(run.id, 0)}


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
    """Last verified tunnel state (no network probe; safe to poll).

    Fields: public_url, provider, status (unknown|healthy|dead|error|
    stopped), healthy, checked_at, http_status, detail, version
    (bumps on any url/provider/status change), previous_public_url,
    requires_regenerate (a shown bootstrap command points at a dead/
    changed URL), local_url.
    """
    return tunnel_status_payload()


@app.post("/api/tunnel")
def start_tunnel():
    """Verify the current public URL; restart (next providers) if dead."""
    try:
        public_url = start_public_tunnel()
    except TunnelError as exc:
        # Bounded attempts already ran; return promptly with every reason.
        raise HTTPException(502, str(exc)) from exc
    return tunnel_status_payload(public_url=public_url)


@app.delete("/api/tunnel", status_code=204)
def stop_tunnel():
    with _tunnel_operation_lock:
        tunnel_manager.stop_for(TUNNEL_DEPLOYMENT_ID)
        _record_tunnel_state(
            status="stopped", public_url=None, provider=None,
            detail="tunnel stopped")


@app.get("/api/servers")
def list_servers(db: Session = Depends(get_db)):
    return [serialize(server, _live_for_server(db, server)) for server in db.query(Server).order_by(Server.created_at.desc()).all()]


@app.get("/api/projects")
def api_list_projects(verify: bool = True, db: Session = Depends(get_db)):
    """Deployed (verified live) projects + separate deployment history.

    Failed/stale attempts are history only and never carry a live link.
    ``verify`` probes each candidate live URL right now so the status
    pill reflects current health, not the last run's outcome.
    """
    return list_projects(db, verify=verify)


@app.post("/api/projects/history/clear-failed")
def api_clear_failed_history(payload: dict | None = None,
                             db: Session = Depends(get_db)):
    """Delete failed/blocked/cancelled history entries (confirmed only).

    Active/succeeded deployments are never touched by this cleanup.
    """
    if not (payload or {}).get("confirm"):
        raise HTTPException(400, "Clearing failed history requires confirmation.")
    runs = (db.query(DeploymentRun)
            .filter(DeploymentRun.status.in_(["FAILED", "BLOCKED", "CANCELLED"]))
            .all())
    run_ids = [run.id for run in runs]
    if run_ids:
        db.query(DeploymentEvent).filter(
            DeploymentEvent.run_id.in_(run_ids)).delete(synchronize_session=False)
        for run in runs:
            db.delete(run)
        db.commit()
    return {"deleted": len(run_ids)}


@app.post("/api/projects/history/{run_id}/delete")
def api_delete_history_entry(run_id: str, payload: dict | None = None,
                             db: Session = Depends(get_db)):
    """Delete one history entry (confirmed). Succeeded runs are refused:
    an active project is deleted only via its project Delete control."""
    if not (payload or {}).get("confirm"):
        raise HTTPException(400, "Deleting a history entry requires confirmation.")
    run = db.get(DeploymentRun, run_id)
    if not run:
        raise HTTPException(404, "History entry not found.")
    if run.status == "SUCCEEDED":
        raise HTTPException(409, "This is a successful deployment. Delete the project itself from Deployed projects.")
    if run.status in {"PENDING", "RUNNING"}:
        raise HTTPException(409, "This deployment is still in progress.")
    db.query(DeploymentEvent).filter(
        DeploymentEvent.run_id == run.id).delete(synchronize_session=False)
    db.delete(run)
    db.commit()
    return {"deleted": run_id}


@app.post("/api/projects/{project_id}/{action}")
def api_project_action(project_id: str, action: str, payload: dict | None = None,
                       db: Session = Depends(get_db)):
    """Start/stop/restart/logs/health/delete exactly one project."""
    if action not in {"start", "stop", "restart", "logs", "health", "delete"}:
        raise HTTPException(404, "Unknown project action.")
    found = find_project(db, project_id)
    if not found:
        raise HTTPException(404, "Project not found.")
    project, server = found
    if action == "delete" and not (payload or {}).get("confirm"):
        raise HTTPException(400, "Deleting a project requires confirmation.")
    if action == "health":
        import urllib.request
        url = project.get("live_url")
        if not url:
            return {"project": project, "healthy": False, "detail": "No live URL yet."}
        try:
            with urllib.request.urlopen(url, timeout=8) as resp:
                return {"project": project, "healthy": 200 <= resp.status < 400,
                        "http_status": resp.status, "url": url}
        except Exception as exc:  # noqa: BLE001 - report, never crash dashboard
            return {"project": project, "healthy": False, "detail": str(exc), "url": url}
    resources = {"service_name": project["service_name"], "app_slug": project["name"],
                 "deployment_path": project["deployment_path"]}
    try:
        command = project_command(action, resources)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    if server is None:
        raise HTTPException(404, "Server for this project no longer exists.")
    session = transport_connect(server)
    try:
        result = session.run(command, timeout=120)
    finally:
        session.close()
    return {"project": project, "action": action,
            "exit_code": result.exit_code,
            "output": (result.stdout or "")[-8000:]}


def bootstrap_payload(server: Server, token: str, base_url: str, *, reused: bool = False) -> dict:
    """Response shape the dashboard already renders for a pending bootstrap.

    The single bootstrap command downloads bootstrap.sh (with retries and
    a clear tunnel/API-unreachable message instead of a bare curl 502),
    then runs it with API_BASE, SERVER_ID and BOOTSTRAP_TOKEN as env
    vars; the script fetches the SSH public key itself via the
    bootstrap-config API — the operator never copies a key manually.
    ``base_url`` must already be verified live (ensure_public_base_url).
    """
    # Shell-quote every dynamic value so injection is impossible even if a
    # label or host contains special characters.
    import shlex
    safe_base = shlex.quote(base_url)
    safe_id = shlex.quote(server.id)
    safe_token = shlex.quote(token)
    safe_script_url = shlex.quote(base_url.rstrip("/") + "/bootstrap.sh")
    command = (
        "( tmp=$(mktemp); trap 'rm -f \"$tmp\"' EXIT; "
        "code=$(curl -sSL -H 'X-Pinggy-No-Screening: true' -H 'bypass-tunnel-reminder: true' --retry 3 --retry-delay 2 --connect-timeout 10 -m 60 "
        f"-o \"$tmp\" -w '%{{http_code}}' {safe_script_url}) || code=000; "
        "if [ \"$code\" != \"200\" ]; then "
        "echo \"[launchforge] ERROR: could not download bootstrap.sh (HTTP $code). "
        "502/503/000 means the tunnel/API is unreachable from this server - "
        "the bootstrap token was NOT used. Regenerate the command in the "
        "LaunchForge dashboard and run the new command.\" >&2; exit 1; fi; "
        f"sudo env API_BASE={safe_base} SERVER_ID={safe_id} "
        f"BOOTSTRAP_TOKEN={safe_token} bash \"$tmp\" )"
    )
    tunnel = tunnel_status_payload(public_url=base_url)
    # This command was just issued against the verified URL, so it never
    # itself requires regeneration; a later tunnel change bumps
    # tunnel.version / sets requires_regenerate on /api/tunnel + servers.
    tunnel = {**tunnel, "requires_regenerate": False}
    expires_at = server.token_expires_at
    expires_in = (
        max(0, int((expires_at - datetime.utcnow()).total_seconds()))
        if expires_at else 0
    )
    return {
        **serialize(server),
        "public_key": server.public_key,
        "bootstrap_command": command,
        "token_expires_at": expires_at.isoformat() if expires_at else None,
        "bootstrap_expires_at": expires_at.isoformat() if expires_at else None,
        "expires_at": expires_at.isoformat() if expires_at else None,
        "bootstrap_expires_in_seconds": expires_in,
        "expires_in_seconds": expires_in,
        "public_url": base_url,
        "local_url": local_api_url(),
        "tunnel": tunnel,
        "tunnel_provider": tunnel["provider"],
        "tunnel_url": tunnel["public_url"],
        "tunnel_status": tunnel["status"],
        "tunnel_checked_at": tunnel["checked_at"],
        "tunnel_version": tunnel["version"],
        "requires_regenerate": False,
        # True when POST /api/servers matched an existing host+port entry
        # and reused it (fresh token/command) instead of creating a
        # duplicate card.
        "reused": reused,
        "deduped": reused,
        "bootstrap": {
            "token_expires_at": expires_at.isoformat() if expires_at else None,
            "expires_at": expires_at.isoformat() if expires_at else None,
            "expires_in_seconds": expires_in,
            "expired": expires_in <= 0,
            "token_used": False,
            "requires_regenerate": False,
            "tunnel": tunnel,
        },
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


def normalize_server_host(host: str) -> str:
    """Canonical host for duplicate detection: case/trailing-dot/IP form."""
    normalized = (host or "").strip().rstrip(".").lower()
    if normalized.startswith("[") and normalized.endswith("]"):
        normalized = normalized[1:-1]
    try:
        return ipaddress.ip_address(normalized).compressed
    except ValueError:
        return normalized


# Serializes lookup+insert so concurrent creates for the same host+port
# cannot both miss the existing row and create duplicates. (No DB unique
# constraint: pre-existing duplicate rows must keep working and are never
# silently deleted.)
_server_registration_lock = threading.Lock()


def _existing_server_for(db: Session, host: str, ssh_port: int) -> Server | None:
    """Existing registration for normalized host+port, if any.

    When legacy duplicates already exist, the most recently active one is
    reused; the others are left untouched for the user to remove.
    """
    normalized = normalize_server_host(host)
    candidates = [
        server for server in db.query(Server).filter(Server.ssh_port == ssh_port).all()
        if normalize_server_host(server.host) == normalized
    ]
    if not candidates:
        return None
    return max(candidates, key=lambda server: (
        server.last_seen_at or server.bootstrapped_at or server.created_at
        or datetime.min))


@app.post("/api/servers", status_code=201)
def register_server(payload: ServerCreate, db: Session = Depends(get_db)):
    # Verified-live tunnel/configured URL first: no token is issued
    # against a dead public URL.
    base_url = ensure_public_base_url()
    host = normalize_server_host(payload.host)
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
    with _server_registration_lock:
        existing = _existing_server_for(db, host, payload.ssh_port)
        if existing is not None:
            # Same host+port already registered (e.g. re-adding the
            # rebuilt Linode): reuse that entry with a fresh bootstrap
            # token/command on the verified URL instead of creating a
            # duplicate card. Existing duplicates are never deleted.
            existing.host = host
            existing.declared_provider = declared_provider
            existing.resolved_provider = detection.provider
            existing.provider_status = detection.status
            existing.status = "AWAITING_BOOTSTRAP"
            token = issue_bootstrap_token(existing, db)
            _clear_regenerate_if_single_awaiting(db)
            return {
                **bootstrap_payload(existing, token, base_url, reused=True),
                "provider_detection": detection.to_dict(),
            }
        public_key, private_key = generate_ssh_keypair()
        token, digest = new_bootstrap_token()
        server = Server(id=str(uuid4()), label=f"{detection.label} server", host=host, declared_provider=declared_provider, resolved_provider=detection.provider, provider_status=detection.status, ssh_port=payload.ssh_port, public_key=public_key, encrypted_private_key=LocalVault().encrypt(private_key), token_digest=digest, token_expires_at=datetime.utcnow() + timedelta(minutes=BOOTSTRAP_TOKEN_TTL_MINUTES))
        db.add(server)
        db.commit()
        _clear_regenerate_if_single_awaiting(db)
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
    """Always generate a NEW bootstrap command for this registration.

    The public URL is verified live (dead tunnel restarted) before the
    token is rotated, so the returned command never points at a dead
    tunnel and never reuses a previous token.
    """
    base_url = ensure_public_base_url()
    server = db.get(Server, server_id)
    if not server:
        raise HTTPException(404, "Server not found")
    if not host_reachable(server.host, server.ssh_port):
        logger.info("Rejected reconnect for an unreachable host")
        raise HTTPException(422, UNREACHABLE_MESSAGE)
    server.status = "AWAITING_BOOTSTRAP"
    token = issue_bootstrap_token(server, db)
    _clear_regenerate_if_single_awaiting(db)
    return {**bootstrap_payload(server, token, base_url), "reconnected": True}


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

# ── 2b. Resilient API fetch with failure classification ───────────────────────
# Retries only tunnel/API-unreachable failures (502/503/504/000: dead or
# rotated tunnel, API down). Token failures (401 invalid/expired, 409
# already used) are never retried and never print the token. The body is
# written to a temp file so the HTTP status can be classified exactly.
BOOTSTRAP_RETRY_DELAY_SECONDS="${BOOTSTRAP_RETRY_DELAY_SECONDS:-2}"
api_fetch() {
  # Usage: api_fetch LABEL OUTFILE [curl args...]; returns non-zero on failure.
  label="$1"; outfile="$2"; shift 2
  attempt=1
  while [ "$attempt" -le 4 ]; do
    code=$(curl --silent --show-error --connect-timeout 10 -m 60 \
      -H 'X-Pinggy-No-Screening: true' -H 'bypass-tunnel-reminder: true' \
      -o "$outfile" -w '%{http_code}' "$@" 2>/dev/null) || code=000
    [ -n "$code" ] || code=000
    [ "$code" = "0" ] && code=000
    case "$code" in
      200)
        return 0
        ;;
      401)
        echo "[launchforge] ERROR: $label rejected the bootstrap token (HTTP 401): token is invalid or expired. Regenerate the bootstrap command in the LaunchForge dashboard and run the new command." >&2
        return 1
        ;;
      409)
        echo "[launchforge] ERROR: $label reports this bootstrap token was already used (HTTP 409). Regenerate the bootstrap command in the LaunchForge dashboard and run the new command." >&2
        return 1
        ;;
      502|503|504|000)
        if [ "$attempt" -lt 4 ]; then
          echo "[launchforge] $label unreachable (HTTP $code, attempt $attempt/4): the tunnel/API may be restarting - retrying..." >&2
          sleep "$BOOTSTRAP_RETRY_DELAY_SECONDS"
        else
          echo "[launchforge] ERROR: $label unreachable (HTTP $code) after 4 attempts: the tunnel/API is unreachable from this server (dead or rotated tunnel). Regenerate the bootstrap command in the LaunchForge dashboard and run the new command." >&2
          return 1
        fi
        ;;
      5*)
        if [ "$attempt" -lt 4 ]; then
          echo "[launchforge] $label returned a server error (HTTP $code, attempt $attempt/4) - retrying..." >&2
          sleep "$BOOTSTRAP_RETRY_DELAY_SECONDS"
        else
          echo "[launchforge] ERROR: $label returned a server error (HTTP $code) after 4 attempts. Check the LaunchForge API logs, then regenerate the bootstrap command and retry." >&2
          return 1
        fi
        ;;
      *)
        echo "[launchforge] ERROR: $label failed with unexpected HTTP $code. If this server was already bootstrapped, check the dashboard; otherwise regenerate the bootstrap command and retry." >&2
        return 1
        ;;
    esac
    attempt=$((attempt + 1))
  done
  return 1
}

# Preflight BEFORE exchanging the single-use token: if the tunnel/API is
# unreachable from here, fail without consuming the token.
health_file=$(mktemp)
if ! api_fetch "LaunchForge API health check" "$health_file" "$API_BASE/api/health"; then
  rm -f "$health_file"
  echo "[launchforge] Bootstrap token was not used." >&2
  exit 1
fi
rm -f "$health_file"

# ── 3. Fetch bootstrap config (exchanges token for SSH public key) ───────────
echo "[launchforge] Fetching bootstrap configuration…"
config_file=$(mktemp)
if ! api_fetch "bootstrap-config" "$config_file" \
  "$API_BASE/api/servers/$SERVER_ID/bootstrap-config" \
  -H "Authorization: Bearer $BOOTSTRAP_TOKEN"; then
  rm -f "$config_file"
  exit 1
fi
config=$(cat "$config_file")
rm -f "$config_file"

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
handshake_file=$(mktemp)
if ! api_fetch "handshake" "$handshake_file" \
  -X POST "$API_BASE/api/servers/$SERVER_ID/handshake" \
  -H "Authorization: Bearer $BOOTSTRAP_TOKEN" \
  -H "Content-Type: application/json" \
  --data "{\"os\":\"$os\",\"kernel\":\"$kernel\",\"ram_mb\":$ram_mb,\"disk_gb\":$disk_gb,\"docker_version\":\"$docker_version\",\"sshd\":\"$sshd\"}"; then
  rm -f "$handshake_file"
  exit 1
fi
handshake=$(cat "$handshake_file")
rm -f "$handshake_file"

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
    uvicorn.run("main:app", host="0.0.0.0", port=settings.api_port,
                log_level=configure_logging(getattr(settings, "log_level", "info")),
                timeout_graceful_shutdown=5)
