"""Part D.4 - deterministic resource assignment.

Ports, names, paths, volumes and networks are derived from the repository
identity so replanning the same repository yields the same allocation.  Any
allocation already recorded for another repository is skipped, so two projects
never claim the same published port or container name.
"""
from __future__ import annotations

import hashlib
import logging
import re
from typing import Any, Iterable
from urllib.parse import urlparse

try:
    from .config import get_settings
    from .deployment_models import DeploymentStrategy, ResourceAssignment, VolumeMount
except ImportError:  # Supports the existing direct `python main.py` entrypoint.
    from config import get_settings
    from deployment_models import DeploymentStrategy, ResourceAssignment, VolumeMount

logger = logging.getLogger(__name__)

DEFAULT_PORTS: dict[str, int] = {
    "node.js": 3000, "python": 8000, "go": 8080, "java": 8080,
    "php": 8000, "ruby": 3000, ".net": 5000, "rust": 8080, "static": 8080,
}

SERVICE_VOLUMES: dict[str, str] = {
    "postgres": "/var/lib/postgresql/data",
    "mysql": "/var/lib/mysql",
    "mongodb": "/data/db",
    "redis": "/data",
}

HEALTH_PATHS: dict[str, str] = {
    "fastapi": "/docs", "django": "/", "flask": "/", "express": "/",
    "nestjs": "/", "next.js": "/", "spring boot": "/actuator/health",
}


def repository_slug(repository_url: str) -> str:
    """Return a stable DNS-safe slug such as ``owner-repo``."""
    path = urlparse(repository_url).path if "://" in repository_url else repository_url
    path = path.split(":")[-1].strip("/")
    if path.endswith(".git"):
        path = path[:-4]
    parts = [p for p in re.split(r"[/\\]", path) if p]
    slug = "-".join(parts[-2:]) if parts else "application"
    slug = re.sub(r"[^a-z0-9-]+", "-", slug.lower()).strip("-")
    slug = re.sub(r"-{2,}", "-", slug)
    return (slug or "application")[:48]


def system_identity(service_name: str) -> str:
    """Linux system user/group name for a service, at most 32 characters.

    ``service_name`` (``launchforge-{owner}-{repo}``) routinely exceeds the
    32-character username limit for long repository names; passing it to
    groupadd/useradd fails (useradd exit 6, "group does not exist", after
    the group name is rejected/truncated). The identity is therefore the
    service name itself when it fits, otherwise a deterministic truncation
    with a hash suffix so distinct long names never collide.
    """
    clean = re.sub(r"[^a-z0-9_-]+", "-", str(service_name or "").lower()).strip("-_")
    clean = clean or "launchforge-app"
    if len(clean) <= 32:
        return clean
    suffix = hashlib.sha256(clean.encode("utf-8")).hexdigest()[:8]
    return f"{clean[:23].rstrip('-_')}-{suffix}"


def _deterministic_port(repository_url: str, start: int, end: int) -> int:
    span = max(1, end - start + 1)
    digest = hashlib.sha256(repository_url.encode("utf-8")).digest()
    return start + (int.from_bytes(digest[:4], "big") % span)


def _allocate_host_port(repository_url: str, taken: Iterable[int]) -> int:
    settings = get_settings()
    start = min(settings.deployment_port_range_start, settings.deployment_port_range_end)
    end = max(settings.deployment_port_range_start, settings.deployment_port_range_end)
    start = max(1, min(start, 65535))
    end = max(start, min(end, 65535))
    reserved = {int(p) for p in taken if isinstance(p, int) or str(p).isdigit()}
    candidate = _deterministic_port(repository_url, start, end)
    span = end - start + 1
    for offset in range(span):
        port = start + ((candidate - start + offset) % span)
        if port not in reserved:
            return port
    logger.warning("Deployment port pool %s-%s is exhausted; reusing %s", start, end, candidate)
    return candidate


def _application_port(detection: dict[str, Any]) -> int:
    port = detection.get("port")
    if isinstance(port, int) and 1 <= port <= 65535:
        return port
    runtime = str(detection.get("runtime") or "").strip().lower()
    return DEFAULT_PORTS.get(runtime, 8080)


COMMON_HEALTH_CANDIDATES: tuple[str, ...] = (
    "/health", "/api/health", "/healthz", "/ready", "/docs",
    "/openapi.json", "/index.html", "/",
)

_SAFE_HEALTH_PATH = re.compile(r"^/[A-Za-z0-9._/-]*$")


def _safe_health_path(value: Any) -> str:
    path = str(value or "").strip()
    if path and not path.startswith("/"):
        path = f"/{path}"
    return path if _SAFE_HEALTH_PATH.match(path) else ""


def _health_candidates(detection: dict[str, Any],
                       existing_allocation: dict[str, Any] | None = None) -> list[str]:
    """Ordered health-probe candidates for VERIFY_HEALTH auto-discovery.

    A previously discovered/persisted path (existing allocation) wins,
    then the route detected in the repository, then the framework
    default, then the common list. The user never configures this.
    """
    framework = str(detection.get("framework") or "").strip().lower()
    ordered = [
        _safe_health_path((existing_allocation or {}).get("health_check_path")),
        _safe_health_path(detection.get("health_path")),
        HEALTH_PATHS.get(framework, ""),
        _safe_health_path(get_settings().deployment_health_path),
        *[_safe_health_path(r) for r in (detection.get("routes") or [])],
        *COMMON_HEALTH_CANDIDATES,
    ]
    candidates: list[str] = []
    for path in ordered:
        if path and path not in candidates:
            candidates.append(path)
    return candidates or ["/"]


def _health_path(detection: dict[str, Any],
                 existing_allocation: dict[str, Any] | None = None) -> str:
    return _health_candidates(detection, existing_allocation)[0]


def build_live_urls(host: str | None, resources: dict[str, Any] | None) -> dict[str, Any]:
    """Public live URLs for a successful deployment.

    Direct IP/host:port is always the reliable link. A reverse-proxy
    domain is primary only when it is a real public domain (the default
    ``*.apps.local`` name does not resolve publicly, so it is never
    shown as the live link). Localhost/tunnel hosts are never used.
    """
    resources = resources or {}
    host = str(host or "").strip().strip("[]")
    port = resources.get("host_port")
    if not host or host in {"localhost", "127.0.0.1", "::1"} or not isinstance(port, int) or not 1 <= port <= 65535:
        return {"live_url": None, "direct_url": None, "public_url": None,
                "health_url": None, "host": host or None, "port": port if isinstance(port,int) else None,
                "health_path": _safe_health_path(resources.get("health_check_path")) or "/"}
    display_host = f"[{host}]" if ":" in host else host
    direct = f"http://{display_host}" + ("" if port == 80 else f":{port}")
    proxy_host = str(resources.get("reverse_proxy_host") or "").strip().strip(".")
    public = None
    if proxy_host and "." in proxy_host and not proxy_host.endswith((".local", ".localhost", ".internal")):
        public = f"https://{proxy_host}"
    health_path = _safe_health_path(resources.get("health_check_path")) or "/"
    verified_path = _safe_health_path(resources.get("verified_path"))
    base_primary = public or direct
    suffix = verified_path if verified_path and verified_path != "/" else ""
    primary = base_primary + suffix
    health_url = base_primary + health_path if health_path != "/" else None
    return {"live_url": primary, "direct_url": direct + suffix, "public_url": (public + suffix) if public else None,
            "health_url": health_url, "host": host, "port": port,
            "health_path": health_path, "verified_path": verified_path or None,
            "verified": bool(verified_path)}


def assign_resources(
    repository_url: str,
    detection: dict[str, Any],
    strategy: DeploymentStrategy,
    commit_sha: str | None = None,
    taken_ports: Iterable[int] = (),
    existing_allocation: dict[str, Any] | None = None,
) -> ResourceAssignment:
    """Resolve every runtime allocation for one repository.

    ``existing_allocation`` is the resource block of the previous plan for the
    same repository; reusing it keeps ports and paths stable across replans.
    """
    settings = get_settings()
    slug = repository_slug(repository_url)
    # Deterministic, collision-safe project identifier used for systemd service
    # names, container names, log identifiers, and all per-project isolation.
    project_id = f"launchforge-{slug}"
    app_port = _application_port(detection)
    reused = False

    if existing_allocation and isinstance(existing_allocation.get("host_port"), int):
        host_port = int(existing_allocation["host_port"])
        reused = True
    else:
        host_port = _allocate_host_port(repository_url, taken_ports)

    base_path = (settings.deployment_base_path or "/opt/launchforge").rstrip("/") or "/opt/launchforge"
    deployment_path = f"{base_path}/{slug}"
    release_id = (commit_sha or "initial")[:12]
    release_root = (settings.deployment_release_root or "releases").strip("/")
    release_directory = f"{deployment_path}/{release_root}/{release_id}"

    network_prefix = (settings.deployment_network_prefix or "launchforge").strip("-") or "launchforge"
    networks = [f"{network_prefix}-edge"]
    volumes = [VolumeMount(name=f"{slug}-data", target=f"{deployment_path}/data")]
    if strategy in (DeploymentStrategy.DOCKER, DeploymentStrategy.DOCKER_COMPOSE):
        networks.append(f"{network_prefix}-{slug}")
        for service in detection.get("services") or []:
            target = SERVICE_VOLUMES.get(str(service).strip().lower())
            if target:
                volumes.append(VolumeMount(name=f"{slug}-{str(service).strip().lower()}", target=target))

    domain = (settings.deployment_proxy_domain or "apps.local").strip(". ")
    assignment = ResourceAssignment(
        app_slug=slug,
        # Deterministic service name: launchforge-<project-id>.service.
        # Installing/updating one project's service affects only that project.
        service_name=project_id,
        service_user=system_identity(project_id),
        # Container name is per-project so Docker projects never collide.
        container_name=f"{project_id}-app",
        image_name=f"{project_id}:{release_id}",
        app_port=app_port,
        host_port=host_port,
        deployment_path=deployment_path,
        release_directory=release_directory,
        current_symlink=f"{deployment_path}/current",
        env_file_path=f"{deployment_path}/shared/.env",
        volumes=volumes,
        networks=networks,
        reverse_proxy_host=f"{slug}.{domain}",
        health_check_path=_health_path(detection, existing_allocation),
        health_candidates=_health_candidates(detection, existing_allocation),
        verified_path=_safe_health_path((existing_allocation or {}).get("verified_path")),
        candidate_paths=[p for p in (_safe_health_path(r) for r in (detection.get("routes") or [])) if p],
        static_output_dir=str(detection.get("static_output_dir") or ""),
        reused_allocation=reused,
    )
    logger.info("Assigned host port %s and path %s for %s (service %s)", host_port, deployment_path, slug, project_id)
    return assignment
