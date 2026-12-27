"""Multi-project management: many isolated projects on one server/IP.

Each project already gets a unique slug directory (/opt/launchforge/<slug>),
unique host port (never reassigned while another repository owns it),
unique systemd service/user, per-project env file and per-project Caddy
snippet (/etc/caddy/conf.d/<slug>.caddy, validated before reload).
This module adds the dashboard-facing listing and per-project controls.
Commands are fixed templates with validated parameters only — no
arbitrary shell, and an action touches exactly one project.
"""
from __future__ import annotations

import re
import shlex
from typing import Any

_SAFE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$")
_SAFE_PATH = re.compile(r"^/opt/launchforge/[A-Za-z0-9][A-Za-z0-9._/-]*$")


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


def list_projects(db) -> list[dict[str, Any]]:
    """Latest deployment per (server, repository) = one isolated project."""
    try:
        from .deployment_resources import build_live_urls
        from .models import DeploymentJob, DeploymentPlanRecord, DeploymentRun, Server
    except ImportError:  # pragma: no cover
        from deployment_resources import build_live_urls
        from models import DeploymentJob, DeploymentPlanRecord, DeploymentRun, Server
    projects: dict[tuple[str, str], dict[str, Any]] = {}
    runs = (db.query(DeploymentRun)
            .order_by(DeploymentRun.created_at.desc()).all())
    for run in runs:
        record = db.get(DeploymentPlanRecord, run.plan_id) if run.plan_id else None
        if not record:
            continue
        resources = (record.plan or {}).get("resources") or {}
        slug = resources.get("app_slug")
        if not slug:
            continue
        key = (run.server_id, slug)
        if key in projects:
            continue
        server = db.get(Server, run.server_id)
        job = db.get(DeploymentJob, run.job_id)
        live = build_live_urls(server.host if server else None, resources)
        projects[key] = {
            "id": f"{run.server_id}:{slug}",
            "name": slug,
            "repository_url": record.repository_url,
            "server_id": run.server_id,
            "server_host": server.host if server else None,
            "port": resources.get("host_port"),
            "service_name": resources.get("service_name"),
            "deployment_path": resources.get("deployment_path"),
            "status": run.status,
            "job_id": run.job_id,
            "run_id": run.id,
            "live_url": live.get("live_url"),
            "verified": live.get("verified"),
            "domain": resources.get("reverse_proxy_host"),
        }
    return sorted(projects.values(), key=lambda p: (str(p["server_host"]), p["port"] or 0))


def find_project(db, project_id: str) -> tuple[dict[str, Any], Any] | None:
    try:
        from .models import Server
    except ImportError:  # pragma: no cover
        from models import Server
    for project in list_projects(db):
        if project["id"] == project_id:
            return project, db.get(Server, project["server_id"])
    return None
