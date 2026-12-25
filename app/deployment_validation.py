"""Part D.3 - artifact validation.

Every artifact is validated before it becomes part of a plan, whether it was
generated from a template, produced by the LLM fallback, or reused from the
repository.  Validation is static text analysis only - nothing is executed.
"""
from __future__ import annotations

import logging
import re
from typing import Any

try:
    import yaml
except ImportError:  # pragma: no cover - PyYAML is optional at runtime.
    yaml = None

try:
    from .deployment_models import ArtifactKind, ArtifactValidation
except ImportError:  # Supports the existing direct `python main.py` entrypoint.
    from deployment_models import ArtifactKind, ArtifactValidation

logger = logging.getLogger(__name__)

MAX_ARTIFACT_BYTES = 128 * 1024

# Patterns that must never reach a production host.
DANGEROUS_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"rm\s+-[a-z]*[rf][a-z]*\s+(/|/\*|\$\{?HOME|~)(\s|$)", "recursive delete of a root or home path"),
    (r":\s*\(\s*\)\s*\{\s*:\s*\|\s*:", "fork bomb"),
    (r"\bmkfs(\.[a-z0-9]+)?\b", "filesystem format command"),
    (r"\bdd\s+if=/dev/(zero|random|urandom)\s+of=/dev/", "raw block device write"),
    (r">\s*/dev/(sd|nvme|hd)[a-z0-9]", "raw block device redirect"),
    (r"(curl|wget)[^\n|]*\|\s*(sudo\s+)?(ba)?sh", "pipe-to-shell remote execution"),
    (r"\bchmod\s+(-R\s+)?777\s+/(\s|$)", "world-writable root filesystem"),
    (r"\b(shutdown|reboot|halt|poweroff)\b", "host power state change"),
    (r"\bsudo\b", "privilege escalation inside a build artifact"),
    (r"--privileged", "privileged container"),
    (r"\bnc\s+-[a-z]*e", "netcat reverse shell"),
    (r"/etc/(shadow|sudoers)", "sensitive system file access"),
)

SECRET_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"(?i)\b(aws_secret_access_key|api[_-]?key|private[_-]?key|password|passwd|token)\s*[:=]\s*[\"']?[A-Za-z0-9/+_\-]{12,}", "a literal credential"),
    (r"-----BEGIN [A-Z ]*PRIVATE KEY-----", "an embedded private key"),
)

_DOCKER_INSTRUCTIONS = {
    "FROM", "RUN", "CMD", "LABEL", "EXPOSE", "ENV", "ADD", "COPY", "ENTRYPOINT",
    "VOLUME", "USER", "WORKDIR", "ARG", "ONBUILD", "STOPSIGNAL", "HEALTHCHECK", "SHELL",
}


def _scan_dangerous(content: str, issues: list[str]) -> None:
    for pattern, label in DANGEROUS_PATTERNS:
        if re.search(pattern, content, re.IGNORECASE | re.MULTILINE):
            issues.append(f"Dangerous shell construct detected: {label}.")


def _scan_secrets(content: str, warnings: list[str]) -> None:
    for pattern, label in SECRET_PATTERNS:
        if re.search(pattern, content):
            warnings.append(f"The artifact appears to contain {label}; move it to the environment file.")
            return


def _valid_port(value: Any) -> bool:
    try:
        return 1 <= int(value) <= 65535
    except (TypeError, ValueError):
        return False


def _validate_dockerfile(content: str, errors: list[str], warnings: list[str]) -> None:
    lines: list[str] = []
    buffer = ""
    for raw in content.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        buffer += stripped[:-1] + " " if stripped.endswith("\\") else stripped
        if not stripped.endswith("\\"):
            lines.append(buffer)
            buffer = ""
    if buffer:
        lines.append(buffer)
    if not lines:
        errors.append("The Dockerfile is empty.")
        return

    instructions = []
    for line in lines:
        keyword = line.split(None, 1)[0].upper()
        if keyword not in _DOCKER_INSTRUCTIONS:
            errors.append(f"Unknown Dockerfile instruction '{keyword}'.")
            continue
        instructions.append((keyword, line[len(keyword):].strip()))

    keywords = [k for k, _ in instructions]
    if not keywords:
        errors.append("The Dockerfile contains no valid instructions.")
        return
    if "FROM" not in keywords:
        errors.append("The Dockerfile has no FROM instruction.")
    elif keywords[0] not in {"FROM", "ARG"}:
        errors.append("The Dockerfile must begin with FROM (an ARG block may precede it).")
    if "CMD" not in keywords and "ENTRYPOINT" not in keywords:
        errors.append("The Dockerfile defines neither CMD nor ENTRYPOINT, so the container has no start command.")

    exposed = [value for keyword, value in instructions if keyword == "EXPOSE"]
    if not exposed:
        warnings.append("No EXPOSE instruction is present; the published port cannot be inferred from the image.")
    for value in exposed:
        for token in value.split():
            port = token.split("/", 1)[0]
            if not _valid_port(port):
                errors.append(f"EXPOSE declares an invalid port '{token}'.")
    if not any(keyword == "HEALTHCHECK" for keyword, _ in instructions):
        warnings.append("No HEALTHCHECK is defined; deployment verification will rely on the external probe only.")
    if not any(keyword == "USER" for keyword, _ in instructions):
        warnings.append("The image runs as root; add a USER instruction to drop privileges.")
    if any(keyword == "FROM" and value.strip().endswith(":latest") for keyword, value in instructions):
        warnings.append("A base image is pinned to ':latest', which makes builds non-reproducible.")


def _validate_compose(content: str, errors: list[str], warnings: list[str]) -> None:
    document: Any = None
    if yaml is not None:
        try:
            document = yaml.safe_load(content)
        except yaml.YAMLError as exc:  # type: ignore[union-attr]
            errors.append(f"Compose YAML syntax error: {str(exc).splitlines()[0]}")
            return
    if document is None:
        if "services:" not in content:
            errors.append("The compose file declares no 'services' block.")
        if "restart:" not in content:
            warnings.append("No restart policy was found in the compose file.")
        if "healthcheck:" not in content:
            warnings.append("No healthcheck was found in the compose file.")
        return
    if not isinstance(document, dict):
        errors.append("The compose file must be a YAML mapping.")
        return
    services = document.get("services")
    if not isinstance(services, dict) or not services:
        errors.append("The compose file declares no services.")
        return
    for name, service in services.items():
        if not isinstance(service, dict):
            errors.append(f"Service '{name}' is not a mapping.")
            continue
        if not service.get("image") and not service.get("build"):
            errors.append(f"Service '{name}' has neither 'image' nor 'build'.")
        if not service.get("restart"):
            warnings.append(f"Service '{name}' has no restart policy; it will not survive a host reboot.")
        if not service.get("healthcheck"):
            warnings.append(f"Service '{name}' has no healthcheck; readiness cannot be confirmed.")
        for mapping in service.get("ports") or []:
            parts = str(mapping).split(":")
            if not all(_valid_port(part.split("/", 1)[0]) for part in parts if part):
                errors.append(f"Service '{name}' declares an invalid port mapping '{mapping}'.")
        if service.get("privileged"):
            errors.append(f"Service '{name}' requests privileged mode.")


def _validate_braced_config(content: str, errors: list[str], warnings: list[str], label: str) -> None:
    depth = 0
    for index, char in enumerate(content):
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth < 0:
                errors.append(f"The {label} has an unmatched closing brace at offset {index}.")
                return
    if depth != 0:
        errors.append(f"The {label} has {depth} unclosed block(s).")


def _validate_nginx(content: str, errors: list[str], warnings: list[str]) -> None:
    _validate_braced_config(content, errors, warnings, "nginx config")
    if "server" not in content:
        errors.append("The nginx config declares no server block.")
    if not re.search(r"(?m)^\s*listen\s+\S+", content):
        errors.append("The nginx server block has no listen directive.")
    for match in re.finditer(r"(?m)^\s*listen\s+(?:[\d.]+:)?(\d+)", content):
        if not _valid_port(match.group(1)):
            errors.append(f"The nginx config listens on an invalid port '{match.group(1)}'.")
    if "proxy_pass" not in content and "root " not in content:
        warnings.append("The nginx config neither proxies nor serves a root directory.")
    for match in re.finditer(r"proxy_pass\s+https?://[^:;\s]+:(\d+)", content):
        if not _valid_port(match.group(1)):
            errors.append(f"proxy_pass targets an invalid port '{match.group(1)}'.")


def _validate_caddyfile(content: str, errors: list[str], warnings: list[str]) -> None:
    _validate_braced_config(content, errors, warnings, "Caddyfile")
    if not content.strip():
        errors.append("The Caddyfile is empty.")
        return
    if "reverse_proxy" not in content and "root " not in content and "respond" not in content:
        errors.append("The Caddyfile defines no reverse_proxy, root, or respond directive.")
    for match in re.finditer(r"reverse_proxy\s+\S*?:(\d+)", content):
        if not _valid_port(match.group(1)):
            errors.append(f"reverse_proxy targets an invalid port '{match.group(1)}'.")
    if "health_uri" not in content:
        warnings.append("No health_uri is configured on the proxy upstream.")


def _validate_systemd(content: str, errors: list[str], warnings: list[str]) -> None:
    sections = set(re.findall(r"(?m)^\s*\[([A-Za-z]+)\]\s*$", content))
    for required in ("Unit", "Service", "Install"):
        if required not in sections:
            errors.append(f"The systemd unit is missing its [{required}] section.")
    if not re.search(r"(?m)^\s*ExecStart\s*=", content):
        errors.append("The systemd unit has no ExecStart directive.")
    if not re.search(r"(?m)^\s*Restart\s*=\s*(always|on-failure|on-abnormal)", content):
        warnings.append("The systemd unit has no resilient Restart policy (always/on-failure).")
    if not re.search(r"(?m)^\s*WantedBy\s*=", content):
        warnings.append("The systemd unit has no WantedBy target, so it will not start at boot.")
    if not re.search(r"(?m)^\s*(User|DynamicUser)\s*=", content):
        warnings.append("The systemd unit runs as root; set User= to drop privileges.")
    for line in content.splitlines():
        if line.strip().startswith("ExecStart") and "=" in line and not line.split("=", 1)[1].strip():
            errors.append("ExecStart is defined but empty.")


def _validate_procfile(content: str, errors: list[str], warnings: list[str]) -> None:
    entries = [line for line in content.splitlines() if line.strip() and not line.strip().startswith("#")]
    if not entries:
        errors.append("The Procfile is empty.")
        return
    names = []
    for line in entries:
        if ":" not in line:
            errors.append(f"Procfile line '{line.strip()[:60]}' is not in 'process: command' form.")
            continue
        name, command = line.split(":", 1)
        if not re.fullmatch(r"[a-zA-Z0-9_-]+", name.strip()):
            errors.append(f"Procfile declares an invalid process name '{name.strip()}'.")
        if not command.strip():
            errors.append(f"Procfile process '{name.strip()}' has an empty command.")
        names.append(name.strip())
    if "web" not in names:
        warnings.append("The Procfile declares no 'web' process, so no HTTP traffic will be routed.")


_VALIDATORS = {
    ArtifactKind.DOCKERFILE: _validate_dockerfile,
    ArtifactKind.DOCKER_COMPOSE: _validate_compose,
    ArtifactKind.CADDYFILE: _validate_caddyfile,
    ArtifactKind.NGINX_CONF: _validate_nginx,
    ArtifactKind.SYSTEMD_SERVICE: _validate_systemd,
    ArtifactKind.PROCFILE: _validate_procfile,
}


def validate_artifact(kind: ArtifactKind, path: str, content: str | None) -> ArtifactValidation:
    """Statically validate one artifact and report errors and warnings."""
    errors: list[str] = []
    warnings: list[str] = []

    if content is None:
        return ArtifactValidation(
            kind=kind, path=path, valid=False,
            errors=["The artifact has no content to validate."],
        )
    if not content.strip():
        return ArtifactValidation(kind=kind, path=path, valid=False, errors=["The artifact is empty."])
    if len(content.encode("utf-8", errors="ignore")) > MAX_ARTIFACT_BYTES:
        errors.append(f"The artifact exceeds the {MAX_ARTIFACT_BYTES // 1024} KB planning limit.")
    if "\x00" in content:
        errors.append("The artifact contains NUL bytes and is not a text file.")

    _scan_dangerous(content, errors)
    _scan_secrets(content, warnings)

    validator = _VALIDATORS.get(kind)
    if validator is None:
        warnings.append(f"No structural validator is registered for {kind.value}.")
    else:
        try:
            validator(content, errors, warnings)
        except Exception:  # A malformed artifact must never crash planning.
            logger.exception("Artifact validator failed for %s", path)
            errors.append("The artifact could not be parsed by the validator.")

    return ArtifactValidation(
        kind=kind, path=path, valid=not errors,
        warnings=sorted(set(warnings)), errors=sorted(set(errors)),
    )
