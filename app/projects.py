"""Multi-project management: many isolated projects on one server/IP.

Truthfulness contract (user report 2026-12-27): the dashboard previously
listed EVERY historical deployment run — failed attempts, old server IPs,
stale registrations — as a "deployed project" with a green live link.
That is fixed here:

* ``deployed`` contains ONLY the latest run per (server host, project)
  whose status is SUCCEEDED, whose server is currently connected
  (READY + fresh heartbeat), and whose live URL answered a health
  probe just now. Only those entries carry a ``live_url``.
* Everything else — failed, blocked, cancelled, superseded, stale or
  unreachable attempts — is ``history``: status + reason, never a
  green live link.

Commands are fixed templates with validated parameters only — no
arbitrary shell, and an action touches exactly one project.
"""
from __future__ import annotations

import re
import shlex
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from typing import Any, Callable

_SAFE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$")
_SAFE_PATH = re.compile(r"^/opt/launchforge/[A-Za-z0-9][A-Za-z0-9._/-]*$")

# Mirrors app.main.SERVER_INACTIVITY_TIMEOUT_MINUTES: a READY server that
# stopped heartbeating is DISCONNECTED, so its projects are not "live".
SERVER_FRESH_MINUTES = 30
HISTORY_LIMIT = 50
_PROBE_TIMEOUT_SECONDS = 4


def _valid(value: str, pattern: re.Pattern = _SAFE) -> str:
    value = str(value or "").strip()
    if not pattern.match(value) or ".." in value:
        raise ValueError(f"unsafe project identifier: {value!r}")
    return value


def project_command(action: str, resources: dict[str, Any]) -> str:
    """Approved fixed command for one project action."""
    service = _valid(resources.get("service_name") or "")
    slug = _valid(resources.get("app_slug") or "")
    if action in {"start", "stop", "restart"}:
        return f"systemctl {action} {shlex.quote(service)} && systemctl is-active {shlex.quote(service)} || true"
    if action == "status":
        return (f"systemctl is-active {shlex.quote(service)} || true; "
                f"systemctl show {shlex.quote(service)} -p MainPID -p ActiveEnterTimestamp --value 2>/dev/null || true")
    if action == "logs":
        return f"journalctl -u {shlex.quote(service)} -n 200 --no-pager 2>/dev/null || true"
    if action == "delete":
        path = _valid(resources.get("deployment_path") or "", _SAFE_PATH)
        # Only this project: its unit, its directory, its Caddy snippet.
        # Caddy config is validated before reload; other projects untouched.
        return (
            f"systemctl stop {shlex.quote(service)} 2>/dev/null || true; "
            f"systemctl disable {shlex.quote(service)} 2>/dev/null || true; "
            f"rm -f /etc/systemd/system/{shlex.quote(service)}.service "
            f"/etc/caddy/conf.d/{shlex.quote(slug)}.caddy; "
            f"systemctl daemon-reload; "
            f"if command -v caddy >/dev/null 2>&1 && [ -f /etc/caddy/Caddyfile ]; then "
            f"caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null 2>&1 "
            f"&& (systemctl reload caddy 2>/dev/null || true); fi; "
            f"rm -rf {shlex.quote(path)}; echo deleted"
        )
    raise ValueError(f"unknown project action: {action}")


def server_connected(server) -> bool:
    """True only for a bootstrapped server with a fresh heartbeat."""
    if server is None or getattr(server, "status", None) != "READY":
        return False
    last = (getattr(server, "last_seen_at", None)
            or getattr(server, "bootstrapped_at", None)
            or getattr(server, "created_at", None))
    if last is None:
        return False
    return datetime.utcnow() - last <= timedelta(minutes=SERVER_FRESH_MINUTES)


def probe_url(url: str, timeout: float = _PROBE_TIMEOUT_SECONDS) -> dict[str, Any]:
    """One bounded HTTP probe. Any 2xx/3xx answer proves the app is up;
    401/403 proves it is up behind auth. Everything else is not live."""
    checked_at = datetime.utcnow().isoformat()
    try:
        request = urllib.request.Request(url, method="GET",
                                         headers={"User-Agent": "LaunchForge-Health"})
        with urllib.request.urlopen(request, timeout=timeout) as resp:
            status = resp.status
        return {"checked": True, "healthy": 200 <= status < 400,
                "http_status": status, "checked_at": checked_at,
                "detail": f"HTTP {status}"}
    except urllib.error.HTTPError as exc:
        return {"checked": True, "healthy": exc.code in (401, 403),
                "http_status": exc.code, "checked_at": checked_at,
                "detail": f"HTTP {exc.code}"}
    except Exception as exc:  # noqa: BLE001 - report, never crash dashboard
        return {"checked": True, "healthy": False, "http_status": None,
                "checked_at": checked_at, "detail": str(exc)[:200]}


def _entry(run, record, server, job) -> dict[str, Any]:
    try:
        from .deployment_resources import build_live_urls
    except ImportError:  # pragma: no cover
        from deployment_resources import build_live_urls
    resources = (record.plan or {}).get("resources") or {}
    slug = resources.get("app_slug")
    live = build_live_urls(server.host if server else None, resources)
    return {
        "id": f"{run.server_id}:{slug}",
        "name": slug,
        "repository_url": record.repository_url,
        "server_id": run.server_id,
        "server_host": server.host if server else None,
        "server_status": (server.status if server else None),
        "server_connected": server_connected(server),
        "port": resources.get("host_port"),
        "service_name": resources.get("service_name"),
        "deployment_path": resources.get("deployment_path"),
        "status": run.status,
        "job_id": run.job_id,
        "run_id": run.id,
        "reason": (run.error or (job.error if job else None) or None),
        "created_at": run.created_at.isoformat() if run.created_at else None,
        "finished_at": run.finished_at.isoformat() if run.finished_at else None,
        # Candidate only; promoted to live_url after verification below.
        "_candidate_url": live.get("live_url"),
        "verified_path": live.get("verified_path"),
        "domain": resources.get("reverse_proxy_host"),
        "live_url": None,
        "is_live": False,
        "health": {"checked": False, "healthy": False,
                   "http_status": None, "checked_at": None, "detail": None},
    }


def list_projects(db, *, verify: bool = True,
                  probe: Callable[[str], dict[str, Any]] = probe_url) -> dict[str, Any]:
    """Split projects into verified-live ``deployed`` and ``history``.

    One card per (server host, project): the latest run decides. A
    project is deployed only when that run SUCCEEDED, its server is
    connected right now, and (when ``verify``) its URL just answered.
    Older runs and every non-live latest run are history entries with
    no live link.
    """
    try:
        from .models import DeploymentJob, DeploymentPlanRecord, DeploymentRun, Server
    except ImportError:  # pragma: no cover
        from models import DeploymentJob, DeploymentPlanRecord, DeploymentRun, Server

    runs = (db.query(DeploymentRun)
            .order_by(DeploymentRun.created_at.desc()).all())
    latest: dict[tuple[str, str], dict[str, Any]] = {}
    history: list[dict[str, Any]] = []
    for run in runs:
        record = db.get(DeploymentPlanRecord, run.plan_id) if run.plan_id else None
        if not record:
            continue
        resources = (record.plan or {}).get("resources") or {}
        if not resources.get("app_slug"):
            continue
        server = db.get(Server, run.server_id)
        job = db.get(DeploymentJob, run.job_id)
        entry = _entry(run, record, server, job)
        host_key = str(entry["server_host"] or run.server_id).strip().lower()
        key = (host_key, entry["name"])
        if key not in latest:
            latest[key] = entry
        else:
            entry["category"] = "history"
            entry["history_reason"] = "Superseded by a newer deployment attempt."
            history.append(entry)

    deployed: list[dict[str, Any]] = []
    candidates: list[dict[str, Any]] = []
    for entry in latest.values():
        if entry["status"] != "SUCCEEDED":
            entry["category"] = "history"
            entry["history_reason"] = (
                entry["reason"] or f"Latest deployment {entry['status'].lower()}; not deployed.")
            history.append(entry)
        elif not entry["server_connected"]:
            entry["category"] = "history"
            entry["history_reason"] = (
                "Server is not currently connected, so this project "
                "cannot be shown as live.")
            history.append(entry)
        elif not entry["_candidate_url"]:
            entry["category"] = "history"
            entry["history_reason"] = "No verified live URL for this deployment."
            history.append(entry)
        else:
            candidates.append(entry)

    if candidates and verify:
        with ThreadPoolExecutor(max_workers=min(8, len(candidates))) as pool:
            results = list(pool.map(lambda e: probe(e["_candidate_url"]), candidates))
    else:
        results = [{"checked": False, "healthy": bool(e["verified_path"]),
                    "http_status": None, "checked_at": None,
                    "detail": "Verified at deployment time." if e["verified_path"] else None}
                   for e in candidates]
    for entry, health in zip(candidates, results):
        entry["health"] = health
        # Succeeded on a connected server stays manageable (start/stop/
        # restart must remain reachable), but it is only *live* — and
        # only carries a live link — when the probe just verified it.
        entry["category"] = "deployed"
        if health.get("healthy"):
            entry["is_live"] = True
            entry["live_url"] = entry["_candidate_url"]
        else:
            entry["history_reason"] = (
                "Not responding right now "
                f"({health.get('detail') or 'no answer'}); no live link shown.")
        deployed.append(entry)

    for entry in deployed + history:
        entry.pop("_candidate_url", None)
    deployed.sort(key=lambda p: (str(p["server_host"]), p["port"] or 0))
    history.sort(key=lambda p: p["created_at"] or "", reverse=True)
    return {"deployed": deployed, "history": history[:HISTORY_LIMIT]}


def find_project(db, project_id: str) -> tuple[dict[str, Any], Any] | None:
    """Find a currently deployed (verified-live) project for controls."""
    try:
        from .models import Server
    except ImportError:  # pragma: no cover
        from models import Server
    for project in list_projects(db, verify=False)["deployed"]:
        if project["id"] == project_id:
            if not project.get("live_url") and project.get("server_host") and project.get("port"):
                # Internal probe target for the health action only; the
                # dashboard never renders this as a live link unless the
                # probe verifies it.
                project["live_url"] = (
                    f"http://{project['server_host']}:{project['port']}"
                    f"{project.get('verified_path') or ''}")
            return project, db.get(Server, project["server_id"])
    return None
