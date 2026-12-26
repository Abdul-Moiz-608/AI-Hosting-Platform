"""Part D.1 - deterministic deployment strategy selection.

The rule chain below is fully deterministic: identical inputs always produce
an identical strategy.  No AI model is consulted here, ever.
"""
from __future__ import annotations

import logging
from pathlib import PurePosixPath
from typing import Any, Iterable

try:
    from .deployment_models import ArtifactKind, DeploymentStrategy, StrategySelection
    from .runtime_matrix import is_false_static, normalize_runtimes
except ImportError:  # Supports the existing direct `python main.py` entrypoint.
    from deployment_models import ArtifactKind, DeploymentStrategy, StrategySelection
    from runtime_matrix import is_false_static, normalize_runtimes

logger = logging.getLogger(__name__)

# Canonical repository-relative path written for each artifact kind.
ARTIFACT_PATHS: dict[ArtifactKind, str] = {
    ArtifactKind.DOCKERFILE: "Dockerfile",
    ArtifactKind.DOCKER_COMPOSE: "docker-compose.yml",
    ArtifactKind.CADDYFILE: "deploy/Caddyfile",
    ArtifactKind.NGINX_CONF: "deploy/nginx.conf",
    ArtifactKind.SYSTEMD_SERVICE: "deploy/app.service",
    ArtifactKind.PROCFILE: "Procfile",
}

# File names that mark an artifact kind as already present in the repository.
ARTIFACT_FILENAMES: dict[ArtifactKind, tuple[str, ...]] = {
    ArtifactKind.DOCKERFILE: ("dockerfile",),
    ArtifactKind.DOCKER_COMPOSE: (
        "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml",
    ),
    ArtifactKind.CADDYFILE: ("caddyfile",),
    ArtifactKind.NGINX_CONF: ("nginx.conf", "default.conf"),
    ArtifactKind.SYSTEMD_SERVICE: (),  # matched by suffix below
    ArtifactKind.PROCFILE: ("procfile",),
}

ARTIFACT_LABELS: dict[ArtifactKind, str] = {
    ArtifactKind.DOCKERFILE: "Dockerfile",
    ArtifactKind.DOCKER_COMPOSE: "Docker Compose file",
    ArtifactKind.CADDYFILE: "Caddyfile",
    ArtifactKind.NGINX_CONF: "nginx site config",
    ArtifactKind.SYSTEMD_SERVICE: "systemd unit",
    ArtifactKind.PROCFILE: "Procfile",
}

# Runtimes/languages that Part C can describe well enough to run without a
# container image.
NATIVE_RUNTIMES = {"python", "node.js", "nodejs", "node", "go", "golang", "java"}


def _normalize(value: Any) -> str:
    return str(value or "").strip().lower()


def _basename(path: str) -> str:
    return PurePosixPath(path.replace("\\", "/")).name.lower()


def find_existing_artifacts(inventory: Iterable[str]) -> dict[ArtifactKind, str]:
    """Map each artifact kind to the first repository path that provides it."""
    found: dict[ArtifactKind, str] = {}
    for raw_path in inventory:
        path = str(raw_path).replace("\\", "/").lstrip("./")
        if not path:
            continue
        name = _basename(path)
        for kind, names in ARTIFACT_FILENAMES.items():
            if name in names and kind not in found:
                found[kind] = path
        if name.endswith(".service") and ArtifactKind.SYSTEMD_SERVICE not in found:
            found[ArtifactKind.SYSTEMD_SERVICE] = path
    return found


def _is_native(detection: dict[str, Any]) -> bool:
    runtime = _normalize(detection.get("runtime"))
    language = _normalize(detection.get("language"))
    if runtime in NATIVE_RUNTIMES or language in NATIVE_RUNTIMES:
        return True
    # A composite detection ("java 21, node.js") is not one identifier, so it never
    # matched the set above and fell through to the generic fallback rule.
    if any(r.id in NATIVE_RUNTIMES for r in normalize_runtimes(detection).runtimes):
        return True
    # A project incorrectly classified as static (Django + HTML templates, React
    # with a build step) is still a native deployment.
    if is_false_static(detection):
        return True
    return language in {"typescript", "javascript"} and runtime not in {"static", "unknown", ""}


def _required_for(strategy: DeploymentStrategy, detection: dict[str, Any]) -> list[ArtifactKind]:
    services = [_normalize(s) for s in detection.get("services") or []]
    if strategy is DeploymentStrategy.DOCKER:
        required = [ArtifactKind.DOCKERFILE, ArtifactKind.CADDYFILE]
        if services:
            required.insert(1, ArtifactKind.DOCKER_COMPOSE)
        return required
    if strategy is DeploymentStrategy.DOCKER_COMPOSE:
        return [ArtifactKind.DOCKER_COMPOSE, ArtifactKind.DOCKERFILE, ArtifactKind.CADDYFILE]
    return [ArtifactKind.SYSTEMD_SERVICE, ArtifactKind.CADDYFILE, ArtifactKind.NGINX_CONF, ArtifactKind.PROCFILE]


def select_strategy(detection: dict[str, Any], inventory: Iterable[str], requested: str | None = None) -> StrategySelection:
    """Pick the deployment strategy from the Part C analysis and file inventory.

    ``requested`` is the strategy chosen in the dashboard and always wins. When
    it is absent the deterministic rule chain below decides, applied top to
    bottom:
      1. A committed Dockerfile          -> DOCKER
      2. A committed compose file        -> DOCKER_COMPOSE
      3. Python / Node / Go / Java stack -> NATIVE
    """
    inventory = list(inventory or [])
    existing = find_existing_artifacts(inventory)
    framework = detection.get("framework") or "unknown"
    runtime = detection.get("runtime") or "unknown"
    choice = _normalize(requested)

    if choice == "native":
        strategy = DeploymentStrategy.NATIVE
        rule_id = "RULE_USER_SELECTED_NATIVE"
        reason = (
            f"Native deployment was selected for this {runtime} / {framework} project, so it runs "
            "directly under a supervised system service."
        )
    elif choice == "docker":
        if ArtifactKind.DOCKER_COMPOSE in existing:
            strategy = DeploymentStrategy.DOCKER_COMPOSE
            reason = (
                f"Docker deployment was selected and the repository defines "
                f"{existing[ArtifactKind.DOCKER_COMPOSE]}, so the compose topology is orchestrated as a unit."
            )
        else:
            strategy = DeploymentStrategy.DOCKER
            reason = (
                f"Docker deployment was selected for this {runtime} / {framework} project, so it ships as a "
                "container image."
            )
        rule_id = "RULE_USER_SELECTED_DOCKER"
    elif ArtifactKind.DOCKERFILE in existing:
        strategy = DeploymentStrategy.DOCKER
        rule_id = "RULE_DOCKERFILE_PRESENT"
        reason = (
            f"The repository already ships {existing[ArtifactKind.DOCKERFILE]}, so the committed "
            "container build is authoritative and is reused as-is."
        )
    elif ArtifactKind.DOCKER_COMPOSE in existing:
        strategy = DeploymentStrategy.DOCKER_COMPOSE
        rule_id = "RULE_COMPOSE_PRESENT"
        reason = (
            f"The repository defines {existing[ArtifactKind.DOCKER_COMPOSE]}, so the multi-service "
            "compose topology is reused and orchestrated as a unit."
        )
    elif _is_native(detection):
        strategy = DeploymentStrategy.NATIVE
        rule_id = "RULE_NATIVE_RUNTIME"
        reason = (
            f"No container definition exists, but Part C identified a {runtime} / {framework} "
            "project that runs directly under a supervised system service."
        )
    else:
        strategy = DeploymentStrategy.NATIVE
        rule_id = "RULE_NATIVE_FALLBACK"
        reason = (
            f"No container definition exists. The detected stack ({runtime} / {framework}) will be "
            "deployed as a native service with runtime-specific defaults."
        )

    required = _required_for(strategy, detection)
    missing = [kind for kind in required if kind not in existing]
    selection = StrategySelection(
        strategy=strategy,
        rule_id=rule_id,
        reason=reason,
        required_artifacts=required,
        missing_artifacts=missing,
        existing_artifacts=sorted(existing, key=lambda kind: kind.value),
        detected_files=sorted(existing.values()),
    )
    logger.info("Strategy %s selected by %s", strategy.value, rule_id)
    return selection
