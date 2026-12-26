"""Strict command policy for AI Doctor remediation.

The AI (LLM or deterministic classifier) may only *select* an approved
remediation ID and supply typed parameters.  It can never supply shell text:
every command that reaches a server is rendered here from a fixed template in
:data:`REMEDIATIONS`, after schema validation and a policy gate
(ownership + confidence).  Anything else - an unknown ID, a ``command``
field, shell metacharacters in a parameter, a user-code failure, a
low-confidence guess - is rejected before anything runs.

Every approved execution produces an audit entry (remediation ID, redacted
parameters, classification, confidence, result) that the pipeline records in
the transparency log.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Callable

try:
    from .execution_transport import quote
    from .runtime_provisioning import SHELL_HELPERS
except ImportError:  # direct `python main.py` entrypoint
    from execution_transport import quote
    from runtime_provisioning import SHELL_HELPERS

# ── Known system tools: executable -> capability-check key ──────────────────
# A start command naming one of these is an infrastructure requirement the
# Doctor can satisfy by installing the distribution package.  Anything else
# missing is the project's own binary/script and is reported as such.
KNOWN_SYSTEM_TOOLS: dict[str, str] = {
    "caddy": "tool_caddy",
    "nginx": "tool_nginx",
    "git": "tool_git",
    "curl": "tool_curl",
    "tar": "tool_tar",
    "node": "runtime_node",
    "npm": "pkgmgr_npm",
    "python3": "pkgmgr_python3",
    "python": "pkgmgr_python3",
    "pip3": "pkgmgr_pip3",
    "pip": "pkgmgr_pip3",
    "java": "runtime_java",
    "go": "runtime_go",
    "php": "tool_php",
    "ruby": "tool_ruby",
    "bundle": "tool_ruby",
    "dotnet": "tool_dotnet",
    "cargo": "tool_cargo",
    "mvn": "tool_maven",
    "gradle": "tool_gradle",
    "composer": "tool_composer",
    "systemctl": "systemd",
    "uvicorn": "tool_uvicorn",
    "gunicorn": "tool_gunicorn",
}

# Tools that live in the project venv, never in a system package named after
# them (there is no `pip install caddy` equivalent for these either: they are
# repaired by reinstalling project dependencies into the release venv).
VENV_TOOLS = frozenset({"uvicorn", "gunicorn"})

_FORBIDDEN_KEYS = frozenset({
    "command", "shell", "script", "cmd", "exec", "run", "bash", "sh",
    "commandline", "command_line", "shell_command", "raw_command",
})
_METACHARS = re.compile(r"[;&|`$<>\n\r\\'\"*?~#(){}[\]!]")
_SAFE_TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/@:+-]*$")
_SAFE_PATH = re.compile(r"^/[A-Za-z0-9._/-]+$")
_SAFE_SERVICE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]*$")


class PolicyViolation(ValueError):
    """A remediation request the strict policy refuses to execute."""


@dataclass(frozen=True)
class RemediationSpec:
    id: str
    description: str
    mutating: bool
    # param name -> validator kind: tool | path | service | port | none
    params: dict[str, str] = field(default_factory=dict)
    builder: Callable[[dict[str, Any], dict[str, Any]], str] | None = None


def _install_tool_command(params: dict[str, Any], plan: dict[str, Any]) -> str:
    # Deferred import: capability_remediation owns the fixed package sets.
    try:
        from .capability_remediation import install_capability_command
    except ImportError:
        from capability_remediation import install_capability_command
    tool = params["tool"]
    return install_capability_command([KNOWN_SYSTEM_TOOLS[tool]], plan)


def _repair_permissions(params: dict[str, Any], plan: dict[str, Any]) -> str:
    target = params["path"]
    return (
        f"install -d -m 755 {quote(target)} && chmod 755 {quote(target)} && "
        f"echo '[launchforge] AI Doctor: deployment directory {target} repaired'"
    )


def _clean_disk(params: dict[str, Any], plan: dict[str, Any]) -> str:
    target = params["path"]
    # Only LaunchForge-owned scratch: incoming archives, apt cache, journal.
    return (
        f"rm -f {quote(target)}/*.incoming.tar.gz 2>/dev/null || true; "
        "apt-get clean >/dev/null 2>&1 || true; "
        "journalctl --vacuum-size=100M >/dev/null 2>&1 || true; "
        "echo '[launchforge] AI Doctor: freed disk space from caches and scratch files'"
    )


def _add_swap(params: dict[str, Any], plan: dict[str, Any]) -> str:
    return (
        "if [ ! -f /swapfile.launchforge ]; then "
        "fallocate -l 2G /swapfile.launchforge 2>/dev/null || "
        "dd if=/dev/zero of=/swapfile.launchforge bs=1M count=2048 status=none; "
        "chmod 600 /swapfile.launchforge && mkswap /swapfile.launchforge >/dev/null && "
        "swapon /swapfile.launchforge; fi; "
        "echo '[launchforge] AI Doctor: swap space ensured'"
    )


def _restart_service(params: dict[str, Any], plan: dict[str, Any]) -> str:
    return f"systemctl restart {quote(params['service'])} && systemctl is-active {quote(params['service'])}"


def _reload_proxy(params: dict[str, Any], plan: dict[str, Any]) -> str:
    return (
        "(command -v caddy >/dev/null 2>&1 && systemctl reload caddy) || "
        "(command -v nginx >/dev/null 2>&1 && nginx -t && systemctl reload nginx) || "
        "echo '[launchforge] AI Doctor: no managed proxy to reload'"
    )


def _repair_pointer(params: dict[str, Any], plan: dict[str, Any]) -> str:
    release, current = params["release"], params["current"]
    return (
        f"ln -sfn {quote(release)} {quote(current + '.new')} && "
        f"mv -Tf {quote(current + '.new')} {quote(current)} && "
        "echo '[launchforge] AI Doctor: current release pointer repaired'"
    )


def _wait_and_retry(params: dict[str, Any], plan: dict[str, Any]) -> str:
    return "sleep 10; echo '[launchforge] AI Doctor: waited for transient condition to clear'"


def _reinstall_venv_tool(params: dict[str, Any], plan: dict[str, Any]) -> str:
    # uvicorn/gunicorn missing from the release venv: reinstall declared
    # dependencies into that venv only (never system pip, never PEP 668).
    release = params["release"]
    return (
        f"cd {quote(release)} && "
        "if [ -x .venv/bin/pip ]; then "
        "if [ -f requirements.txt ]; then .venv/bin/pip install -q -r requirements.txt; "
        f"else .venv/bin/pip install -q {quote(params['tool'])}; fi; "
        "else echo 'release virtualenv missing' >&2; exit 1; fi && "
        "echo '[launchforge] AI Doctor: project dependencies reinstalled into the release venv'"
    )


REMEDIATIONS: dict[str, RemediationSpec] = {
    spec.id: spec
    for spec in (
        RemediationSpec("INSTALL_SYSTEM_TOOL", "Install a known system tool from distribution packages",
                        True, {"tool": "tool"}, _install_tool_command),
        RemediationSpec("REINSTALL_VENV_TOOL", "Reinstall declared dependencies into the release venv",
                        True, {"tool": "tool", "release": "path"}, _reinstall_venv_tool),
        RemediationSpec("REPAIR_PERMISSIONS", "Create/repair the deployment directory",
                        True, {"path": "path"}, _repair_permissions),
        RemediationSpec("CLEAN_DISK", "Free space from LaunchForge scratch, apt cache, journal",
                        True, {"path": "path"}, _clean_disk),
        RemediationSpec("ADD_SWAP", "Ensure a 2 GB swap file for memory pressure",
                        True, {}, _add_swap),
        RemediationSpec("RESTART_OWNED_SERVICE", "Restart the plan's own systemd service",
                        True, {"service": "service"}, _restart_service),
        RemediationSpec("RELOAD_PROXY", "Reload the managed reverse proxy",
                        True, {}, _reload_proxy),
        RemediationSpec("REPAIR_RELEASE_POINTER", "Repair the current-release symlink",
                        True, {"release": "path", "current": "path"}, _repair_pointer),
        RemediationSpec("WAIT_AND_RETRY", "Wait out a transient lock/network condition",
                        False, {}, _wait_and_retry),
    )
}

# Legacy doctor IDs (TypeScript registry) that map onto the allowlist above.
# Evidence-only IDs never mutate and need no command template.
EVIDENCE_ONLY_IDS = frozenset({
    "VERIFY_RUNTIME_REQUIREMENT", "VERIFY_RUNTIME_VERSION", "VERIFY_PACKAGE_MANAGER",
    "REVIEW_GENERATED_UNIT", "REVIEW_EXEC_START", "REVIEW_WORKING_DIRECTORY",
    "COLLECT_EXECUTABLE_EVIDENCE", "COLLECT_STARTUP_EVIDENCE",
    "COLLECT_PORT_HEALTH_EVIDENCE", "COLLECT_DEPENDENCY_EVIDENCE",
    "REVIEW_ENVIRONMENT_PRESENCE",
})


def _validate_param(kind: str, name: str, value: Any) -> Any:
    if kind == "tool":
        if not isinstance(value, str) or value not in KNOWN_SYSTEM_TOOLS:
            raise PolicyViolation(f"parameter '{name}' is not a known system tool: {value!r}")
        return value
    if kind == "path":
        if not isinstance(value, str) or not _SAFE_PATH.match(value) or ".." in value:
            raise PolicyViolation(f"parameter '{name}' is not a safe absolute path: {value!r}")
        return value
    if kind == "service":
        if not isinstance(value, str) or not _SAFE_SERVICE.match(value):
            raise PolicyViolation(f"parameter '{name}' is not a safe service name: {value!r}")
        return value
    if kind == "port":
        if not isinstance(value, int) or not (1 <= value <= 65535):
            raise PolicyViolation(f"parameter '{name}' is not a valid port: {value!r}")
        return value
    raise PolicyViolation(f"unknown parameter kind '{kind}'")


def validate_request(payload: Any) -> tuple[RemediationSpec, dict[str, Any]]:
    """Validate an AI-proposed remediation. Raises PolicyViolation on any breach.

    Accepted shape: ``{"remediationId": <allowlisted id>, "params": {...},
    "owner": "INFRA"|"LAUNCHFORGE", "confidence": 0..1}``.  A ``command`` (or
    any shell-shaped field) anywhere in the payload is an automatic reject.
    """
    if not isinstance(payload, dict):
        raise PolicyViolation("remediation request must be an object")
    for key in payload:
        if str(key).lower().replace("-", "_") in _FORBIDDEN_KEYS:
            raise PolicyViolation(
                f"field '{key}' is forbidden: the AI selects a remediation ID, "
                "it never supplies shell text")
    remediation_id = payload.get("remediationId") or payload.get("remediation_id") or payload.get("id")
    if remediation_id in EVIDENCE_ONLY_IDS:
        raise PolicyViolation(f"'{remediation_id}' is evidence-only and executes no command")
    spec = REMEDIATIONS.get(str(remediation_id or ""))
    if spec is None:
        raise PolicyViolation(f"remediation ID is not in the allowlist: {remediation_id!r}")
    owner = str(payload.get("owner") or "INFRA").upper()
    if owner == "USER":
        raise PolicyViolation("user-owned failures are never auto-remediated")
    if owner not in {"INFRA", "LAUNCHFORGE"}:
        raise PolicyViolation(f"unknown failure owner: {owner!r}")
    confidence = payload.get("confidence", 1.0)
    if not isinstance(confidence, (int, float)) or not (0.0 <= float(confidence) <= 1.0):
        raise PolicyViolation(f"confidence must be a number in [0, 1]: {confidence!r}")
    if spec.mutating and float(confidence) < 0.80:
        raise PolicyViolation(
            f"confidence {confidence} is below the 0.80 gate for a mutating remediation")
    raw_params = payload.get("params") or {}
    if not isinstance(raw_params, dict):
        raise PolicyViolation("params must be an object")
    for key in raw_params:
        if str(key).lower().replace("-", "_") in _FORBIDDEN_KEYS:
            raise PolicyViolation(f"parameter '{key}' is forbidden")
    unexpected = set(raw_params) - set(spec.params)
    if unexpected:
        raise PolicyViolation(f"unexpected parameters for {spec.id}: {sorted(unexpected)}")
    params: dict[str, Any] = {}
    for name, kind in spec.params.items():
        if name not in raw_params:
            raise PolicyViolation(f"missing required parameter '{name}' for {spec.id}")
        value = raw_params[name]
        if isinstance(value, str) and _METACHARS.search(value):
            raise PolicyViolation(f"parameter '{name}' contains shell metacharacters")
        params[name] = _validate_param(kind, name, value)
    return spec, params


def render_command(spec: RemediationSpec, params: dict[str, Any], plan: dict[str, Any]) -> str:
    """Render the fixed template for an approved remediation. The only way a
    remediation command is produced."""
    assert spec.builder is not None
    return spec.builder(params, plan)


def audit_entry(spec: RemediationSpec, params: dict[str, Any], *,
                classification: str, confidence: float, result: str) -> dict[str, Any]:
    return {
        "remediation_id": spec.id,
        "params": dict(params),
        "classification": classification,
        "confidence": confidence,
        "mutating": spec.mutating,
        "result": result,
    }


# ── Deterministic failure classification (the Doctor's known taxonomy) ──────

@dataclass(frozen=True)
class Diagnosis:
    classification: str
    owner: str  # INFRA | LAUNCHFORGE | USER
    confidence: float
    remediation_id: str | None
    params: dict[str, Any] = field(default_factory=dict)
    user_action: str = ""

    def request(self) -> dict[str, Any]:
        return {
            "remediationId": self.remediation_id,
            "params": dict(self.params),
            "owner": self.owner,
            "confidence": self.confidence,
        }


_EXEC_MISSING = re.compile(
    r"LAUNCHFORGE_EXEC_MISSING:[^\n]*?'([^']+)'|Missing executable:\s*(\S+)|"
    r"(?:^|\s)([A-Za-z0-9._+-]+): command not found", re.M)


def classify_failure(step_id: str, output: str, plan: dict[str, Any]) -> Diagnosis | None:
    """Map a step failure to an approved remediation, or a precise user action.

    Returns None when nothing is recognised (caller reports the raw reason).
    Infrastructure causes get a remediation; user-code causes get owner=USER
    and no remediation, so the policy gate refuses to touch them.
    """
    text = output or ""
    low = text.lower()
    resources = plan.get("resources") or {}
    release = str(resources.get("release_directory") or "")
    deployment_path = str(resources.get("deployment_path") or "/opt/launchforge")
    service = str(resources.get("service_name") or "")

    match = _EXEC_MISSING.search(text)
    if match or "launchforge_exec_missing" in low:
        tool = next((g for g in (match.groups() if match else ()) if g), "")
        tool = tool.rsplit("/", 1)[-1].strip()
        if tool in VENV_TOOLS and _SAFE_PATH.match(release or ""):
            return Diagnosis("RUNTIME", "INFRA", 0.95, "REINSTALL_VENV_TOOL",
                             {"tool": tool, "release": release})
        if tool in KNOWN_SYSTEM_TOOLS:
            return Diagnosis("RUNTIME", "INFRA", 0.95, "INSTALL_SYSTEM_TOOL", {"tool": tool})
        return Diagnosis(
            "USER_CODE", "USER", 0.9, None,
            user_action=(
                f"The start command needs '{tool or 'an executable'}', which is not a known "
                "system tool and is not in the release. Add it to the project (dependency or "
                "committed binary) or correct the start command, then retry."))

    if "no space left on device" in low or "disk quota exceeded" in low:
        return Diagnosis("FILESYSTEM", "INFRA", 0.9, "CLEAN_DISK", {"path": deployment_path})
    if any(m in low for m in ("out of memory", "oom-killed", "cannot allocate memory", "killed process")):
        return Diagnosis("SERVER", "INFRA", 0.85, "ADD_SWAP", {})
    if any(m in low for m in ("could not get lock", "unable to acquire the dpkg",
                               "another app is currently holding", "resource temporarily unavailable")):
        return Diagnosis("ENVIRONMENT", "INFRA", 0.9, "WAIT_AND_RETRY", {})
    if any(m in low for m in ("temporary failure in name resolution", "could not resolve host",
                               "connection reset by peer", "network is unreachable",
                               "tls handshake timeout", "503 service unavailable")):
        return Diagnosis("NETWORK", "INFRA", 0.85, "WAIT_AND_RETRY", {})
    if "permission denied" in low or "operation not permitted" in low:
        return Diagnosis("PERMISSION", "INFRA", 0.85, "REPAIR_PERMISSIONS",
                         {"path": deployment_path})
    if "launchforge_workdir_missing" in low and release:
        current = str(resources.get("current_symlink") or "")
        if current and _SAFE_PATH.match(current):
            return Diagnosis("SYSTEMD", "LAUNCHFORGE", 0.95, "REPAIR_RELEASE_POINTER",
                             {"release": release, "current": current})
    if any(m in low for m in ("address already in use", "already bound by another process",
                               "port is already allocated")):
        return Diagnosis(
            "PORT_CONFLICT", "USER", 0.9, None,
            user_action=(
                "The assigned host port is bound by another process. LaunchForge never kills "
                "unknown processes: stop that process or re-plan for a different port, then retry."))
    if any(m in low for m in ("resolutionimpossible", "no matching distribution",
                               "could not find a version that satisfies",
                               "eresolve unable to resolve", "lockfile does not match",
                               "err_pnpm_outdated_lockfile")):
        return Diagnosis(
            "DEPENDENCY", "USER", 0.95, None,
            user_action=(
                "The declared dependencies cannot be resolved as committed. Fix the manifest/"
                "lockfile in the project and commit it, then retry."))
    if any(m in low for m in ("syntaxerror", "modulenotfounderror", "cannot find module",
                               "importerror")):
        return Diagnosis(
            "USER_CODE", "USER", 0.9, None,
            user_action="The project's own code failed. Fix the reported file and line, then retry.")
    if "missing required environment" in low or "environment variable" in low and "required" in low:
        return Diagnosis(
            "USER_CONFIG", "USER", 0.9, None,
            user_action="A required environment variable is not set. Provide it in the dashboard, then retry.")
    if step_id in {"START_SERVICE", "VERIFY_HEALTH"} and service and _SAFE_SERVICE.match(service):
        if any(m in low for m in ("failed to start", "entered failed state", "main process exited")):
            return Diagnosis("SYSTEMD", "INFRA", 0.8, "RESTART_OWNED_SERVICE",
                             {"service": service})
    return None
