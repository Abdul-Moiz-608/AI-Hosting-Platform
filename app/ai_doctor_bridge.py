"""HTTP bridge to the optional TypeScript AI Deployment Doctor."""
from __future__ import annotations

import json
import logging
import time
from urllib.error import HTTPError, URLError
from datetime import datetime
from urllib.request import Request, urlopen

try:
    from .config import get_settings
    from .models import DeploymentJob, DeploymentPlanRecord, RepositoryAnalysis
    from .doctor_evidence import failure_context
except ImportError:
    from config import get_settings
    from models import DeploymentJob, DeploymentPlanRecord, RepositoryAnalysis
    from doctor_evidence import failure_context

logger = logging.getLogger(__name__)

_START_HINT = (
    "Start LaunchForge with start.ps1 (Windows) or ./start.sh (Linux/macOS) "
    "so the Doctor starts with the API"
)


def doctor_unavailable_detail(exc: Exception, doctor_url: str) -> str:
    """Precise, actionable reason the Doctor could not be reached.

    Shown verbatim in the dashboard (doctor_detail), so it must name the URL
    that was tried and the one step that fixes it. Never includes the token.
    """
    url = (doctor_url or "").rstrip("/") or "http://127.0.0.1:8010"
    tail = " Deployment continues without the Doctor."
    if isinstance(exc, HTTPError):
        if exc.code in {401, 403}:
            return (
                f"AI Doctor at {url} rejected the request (HTTP {exc.code}): the "
                "DOCTOR_SHARED_TOKEN in .env does not match the Doctor's token. "
                f"Restart via the start script so both use the same .env token.{tail}"
            )
        return f"AI Doctor at {url} answered HTTP {exc.code}. Check data/doctor.log, then restart via the start script.{tail}"
    reason = exc.reason if isinstance(exc, URLError) else exc
    if isinstance(reason, ConnectionRefusedError) or getattr(reason, "errno", None) in {61, 111, 10061} \
            or "connection refused" in str(reason).lower() or "actively refused" in str(reason).lower():
        return (
            f"AI Doctor is not running at {url} (connection refused). {_START_HINT}, "
            f"or check DOCTOR_URL in .env if the Doctor should run elsewhere.{tail}"
        )
    if isinstance(exc, (TimeoutError,)) or isinstance(reason, TimeoutError) \
            or "timed out" in str(reason).lower():
        return (
            f"AI Doctor at {url} did not respond in time. Check data/doctor.log "
            f"and that nothing else is using that port, then restart via the start script.{tail}"
        )
    if isinstance(exc, URLError):
        return (
            f"AI Doctor could not be reached at {url} ({reason}). {_START_HINT}, "
            f"or check DOCTOR_URL in .env.{tail}"
        )
    return f"AI Doctor unavailable at {url}: {type(exc).__name__}: {exc}.{tail}"



def doctor_mode(settings=None) -> dict:
    """Honest Doctor mode + provider pool (names/models only, never keys).

    No LLM key is ever required: with none configured the Doctor runs
    fully deterministic. With several APIs configured (Groq main +
    fallback, a generic OpenAI-compatible provider-2, Kimi) the Doctor
    distributes diagnosis load across all of them round-robin with
    automatic failover, so no single API carries all the pressure.
    """
    settings = settings or get_settings()
    try:
        from .config import _unglue_env_value as _unglue
    except ImportError:
        from config import _unglue_env_value as _unglue  # type: ignore
    provider = str(getattr(settings, "doctor_llm_provider", "auto") or "auto").strip().lower()
    if provider in {"deterministic", "none", "off"}:
        return {"mode": "deterministic", "provider": "none", "model": "",
                "llm_configured": False, "providers": []}
    pool: list[dict] = []
    def add(name, kind, key, model):
        if str(key or "").strip() and str(_unglue(model) or "").strip():
            pool.append({"name": name, "provider": kind,
                         "model": str(_unglue(model)).strip(), "healthy": True})
    if provider in {"auto", "", "groq"}:
        add("groq", "groq", getattr(settings, "groq_api_key", ""),
            getattr(settings, "groq_model", "openai/gpt-oss-120b"))
        add("groq-fallback", "groq", getattr(settings, "groq_api_key_fallback", ""),
            getattr(settings, "groq_model", "openai/gpt-oss-120b"))
    if provider in {"auto", "", "llm2", "openai-compatible"}:
        if str(getattr(settings, "llm_base_url_2", "") or "").strip():
            add(str(getattr(settings, "llm_provider_name_2", "") or "provider-2"),
                "openai-compatible", getattr(settings, "llm_api_key_2", ""),
                getattr(settings, "llm_model_2", ""))
    if provider in {"auto", "", "kimi"}:
        add("kimi", "kimi", getattr(settings, "kimi_api_key", ""),
            getattr(settings, "kimi_model", "kimi-k3"))
    if not pool:
        return {"mode": "deterministic", "provider": "none", "model": "",
                "llm_configured": False, "providers": []}
    return {"mode": "llm", "provider": pool[0]["name"],
            "model": pool[0]["model"], "llm_configured": True,
            "providers": pool}


def doctor_mode_detail() -> str:
    mode = doctor_mode()
    if mode["mode"] == "deterministic":
        return ("AI Doctor started in deterministic mode (no LLM key configured; "
                "known-signature diagnosis and approved fixes still apply)")
    names = ", ".join(f"{p['name']} ({p['model']})" for p in mode["providers"])
    return (f"AI Doctor started in LLM mode via {names}; diagnosis load is "
            "distributed across all configured APIs with automatic failover")



def _post_json(url: str, payload: dict, timeout: float = 8.0, attempts: int = 3) -> dict:
    """Bounded, retryable bridge call; never blocks forever on the optional Doctor."""
    last: Exception | None = None
    for attempt in range(1, max(1, attempts) + 1):
        try:
            request = Request(url, data=json.dumps(payload).encode("utf-8"), headers={"Content-Type": "application/json", "Accept": "application/json", **({"X-Doctor-Token": get_settings().doctor_shared_token} if get_settings().doctor_shared_token else {})}, method="POST")
            with urlopen(request, timeout=timeout) as response:
                raw = response.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except HTTPError as exc:
            last = exc
            if exc.code not in {408, 425, 429, 500, 502, 503, 504} or attempt >= attempts:
                raise
        except (URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            last = exc
            if attempt >= attempts:
                raise
        time.sleep(min(2.0, 0.25 * (2 ** (attempt - 1))))
    raise last or RuntimeError("AI Doctor bridge failed")


def _safe_repository_metadata(metadata: dict | None) -> dict:
    metadata = metadata or {}
    allowed = ("url", "owner", "repo", "default_branch", "visibility", "language", "framework", "description", "last_commit")
    return {key: metadata.get(key) for key in allowed if metadata.get(key) is not None}


def _environment_presence(detection: dict) -> dict:
    """Carry variable names and presence flags only; never values/default text."""
    schema = detection.get("env_schema") or []
    names = [str(item.get("name")) for item in schema if isinstance(item, dict) and item.get("name")]
    required = [str(item.get("name")) for item in schema if isinstance(item, dict) and item.get("name") and item.get("required")]
    secret = [str(item.get("name")) for item in schema if isinstance(item, dict) and item.get("name") and item.get("is_secret")]
    return {
        "declaredNames": names[:100], "requiredNames": required[:100], "secretNames": secret[:100],
        "dotenvPresent": bool((detection.get("env_discovery") or {}).get("dotenv_present")),
        "valuesIncluded": False,
    }


def _safe_detection(detection: dict) -> dict:
    allowed = ("runtime", "runtime_version", "runtimeVersion", "framework", "language", "package_manager", "build_cmd", "start_cmd", "port", "services")
    result = {key: detection.get(key) for key in allowed if detection.get(key) is not None}
    result["requiredEnvironmentNames"] = list(dict.fromkeys(
        [str(name) for name in detection.get("env_vars_required") or []]
        + _environment_presence(detection)["requiredNames"]
    ))[:100]
    result["environmentPresence"] = _environment_presence(detection)
    return result


def doctor_payload(job: DeploymentJob, analysis: RepositoryAnalysis, plan_record: DeploymentPlanRecord) -> dict:
    plan = plan_record.plan or {}
    detection = analysis.detection or {}
    resources = plan.get("resources") or {}
    artifacts = plan.get("artifacts") or []
    unit = next((a.get("content") for a in artifacts if "SYSTEMD" in str(a.get("kind", ""))), None)
    settings = get_settings()
    callback_base = settings.doctor_callback_base_url.strip().rstrip("/") or f"http://127.0.0.1:{settings.api_port}"
    return {
        "deploymentJobId": job.id,
        "serverId": None,
        "repository": _safe_repository_metadata(job.repository_metadata),
        "detectedStack": _safe_detection(detection),
        "runtimeVersion": detection.get("runtime_version") or detection.get("runtimeVersion"),
        "strategy": job.strategy or (plan.get("strategy") or {}).get("strategy"),
        "currentDeploymentStep": "PRE_DEPLOYMENT_AUDIT",
        "startCommand": detection.get("start_cmd"),
        "workingDirectory": resources.get("release_directory") or resources.get("deployment_path"),
        "generatedServiceUnit": unit,
        "environmentPresence": _environment_presence(detection),
        "transferManifest": analysis.inventory or [],
        "relevantLogs": [], "recentEvents": [],
        "currentFailure": (plan.get("errors") or [None])[0],
        "previousAttempts": [], "previousRemediations": [],
        "plan": plan, "state": job.state,
        "statusCallbackUrl": f"{callback_base}/api/deployment-jobs/{job.id}/doctor-status",
        "resultCallbackUrl": f"{callback_base}/api/deployment-jobs/{job.id}/doctor-result",
        "executorBaseUrl": callback_base,
        # Deterministic vs LLM mode (provider/model only, never a key), so
        # status reporting is honest even before the Doctor replies.
        "doctorMode": doctor_mode(settings),
        "approved": False,
    }


def start_ai_doctor(db, job: DeploymentJob, analysis: RepositoryAnalysis, plan_record: DeploymentPlanRecord) -> None:
    """Submit the plan to TypeScript without making the optional service a hard dependency."""
    settings = get_settings()
    try:
        job.doctor_status = "STARTED"
        job.doctor_detail = doctor_mode_detail()
        job.doctor_updated_at = datetime.utcnow()
        db.commit()
        _post_json(f"{settings.doctor_url.rstrip('/')}/doctor/jobs", doctor_payload(job, analysis, plan_record))
    except Exception as exc:
        db.rollback()
        job.doctor_status = "UNAVAILABLE"
        job.doctor_detail = doctor_unavailable_detail(exc, settings.doctor_url)
        job.doctor_updated_at = datetime.utcnow()
        try:
            db.commit()
        except Exception:
            db.rollback()
        logger.warning("AI Doctor unavailable for deployment job %s: %s", job.id, exc)


def continue_ai_doctor(job: DeploymentJob) -> None:
    """Close the doctor gate after Gate 1 approval.

    The TypeScript service then calls the Python control adapter, which resumes
    the same approved plan through the existing execution pipeline.
    """
    settings = get_settings()
    try:
        _post_json(f"{settings.doctor_url.rstrip('/')}/doctor/jobs/{job.id}/continue", {"approved": True})
    except Exception as exc:
        logger.warning("Could not continue AI Doctor for deployment job %s: %s", job.id,
                       doctor_unavailable_detail(exc, settings.doctor_url))


def start_failure_ai_doctor(db, run, message: str) -> None:
    """Start one bounded recovery case for a failed existing execution run."""
    try:
        from .models import RepositoryAnalysis
    except ImportError:
        from models import RepositoryAnalysis
    try:
        job = db.get(DeploymentJob, run.job_id)
        plan_record = db.get(DeploymentPlanRecord, run.plan_id) if run.plan_id else None
        analysis = db.query(RepositoryAnalysis).filter(RepositoryAnalysis.repository_url == job.repository_url).order_by(RepositoryAnalysis.created_at.desc()).first() if job else None
        if not job or not plan_record or not analysis:
            return
        payload = doctor_payload(job, analysis, plan_record)
        payload.update({
            "approved": True, "serverId": run.server_id, "deploymentRunId": run.id,
            # Preserve the structured step contract. Sending only run.error used
            # to discard the real command/output and accidentally matched the
            # generic rollback phrase "release the reserved port".
            "currentFailure": {"kind": "deployment_step_failure", "message": message, **failure_context(run, message)},
            "currentDeploymentStep": "POST_DEPLOYMENT_RECOVERY",
        })
        _post_json(f"{get_settings().doctor_url.rstrip('/')}/doctor/jobs", payload)
    except Exception as exc:
        logger.warning("Could not start bounded recovery doctor for deployment run %s: %s", getattr(run, "id", "unknown"),
                       doctor_unavailable_detail(exc, get_settings().doctor_url))
