"""Part E.1 - capability scanning.

Runs after Gate 1 approval.  The requirements are derived from the approved
plan only, so a native Python project is never asked for Docker and a project
with no GPU need is never asked for one.

The scan itself is strictly read-only: one bounded probe collects facts, and
every requirement is then evaluated in Python.  Failures that are missing
installable tools are marked ``auto_fixable``; the AI Doctor
(:mod:`app.capability_remediation`) installs them deterministically, re-scans,
and the deployment continues in the same run.  Failures no installer can fix
(RAM, disk, architecture, GPU, an occupied port) still block the run and
report exactly what has to change.
"""
from __future__ import annotations

import logging
import re
from datetime import datetime
from typing import Any

try:
    from .config import get_settings
    from .execution_models import CapabilityCheck, CapabilityReport, CheckOutcome
    from .execution_transport import Session, quote
    from .runtime_matrix import ResolvedRuntime, normalize_runtimes
except ImportError:  # Supports the existing direct `python main.py` entrypoint.
    from config import get_settings
    from execution_models import CapabilityCheck, CapabilityReport, CheckOutcome
    from execution_transport import Session, quote
    from runtime_matrix import ResolvedRuntime, normalize_runtimes

logger = logging.getLogger(__name__)

# Read-only probe. Every line is `key=value`; a missing tool yields an empty
# value rather than a non-zero exit, so one absent binary cannot abort the scan.
_PROBE = r"""
# The release directory does not exist before the first deployment, so measure
# free space on the deepest ancestor that does.
probe_target=__TARGET__
while [ -n "$probe_target" ] && [ "$probe_target" != "/" ] && [ ! -d "$probe_target" ]; do
  probe_target=$(dirname "$probe_target")
done
[ -d "$probe_target" ] || probe_target=/
echo "arch=$(uname -m 2>/dev/null)"
echo "kernel=$(uname -r 2>/dev/null)"
echo "os=$( (. /etc/os-release 2>/dev/null && echo "${PRETTY_NAME:-}") || uname -s )"
echo "ram_mb=$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo 2>/dev/null)"
echo "disk_target=$probe_target"
echo "disk_free_mb=$(df -Pm "$probe_target" 2>/dev/null | awk 'NR==2 {print $4}')"
echo "release_writable=$( ([ -w "$probe_target" ] && echo yes) || echo no )"
echo "cpu_cores=$(nproc 2>/dev/null)"
echo "docker=$(docker --version 2>/dev/null | head -n1)"
echo "docker_running=$(docker info --format '{{.ServerVersion}}' 2>/dev/null | head -n1)"
echo "compose=$(docker compose version --short 2>/dev/null || docker-compose --version 2>/dev/null | head -n1)"
echo "python3=$(python3 --version 2>&1 | head -n1 | grep -o '[0-9][0-9.]*' | head -n1)"
echo "pip3=$(python3 -m pip --version 2>/dev/null | grep -o '^pip [0-9.]*' | head -n1)"
echo "venv=$(python3 -c 'import venv, ensurepip' >/dev/null 2>&1 && echo present || echo '')"
echo "ca_certs=$( ([ -f /etc/ssl/certs/ca-certificates.crt ] || [ -f /etc/pki/tls/certs/ca-bundle.crt ]) && echo present || echo '')"
echo "node=$(node --version 2>/dev/null | tr -d v)"
echo "npm=$(npm --version 2>/dev/null)"
echo "pnpm=$(pnpm --version 2>/dev/null)"
echo "yarn=$(yarn --version 2>/dev/null)"
echo "bun=$(bun --version 2>/dev/null)"
echo "corepack=$(corepack --version 2>/dev/null)"
echo "poetry=$(poetry --version 2>/dev/null | head -n1)"
echo "pipenv=$(pipenv --version 2>/dev/null | head -n1)"
echo "uv=$(uv --version 2>/dev/null | head -n1)"
echo "go=$(go version 2>/dev/null | grep -o 'go[0-9.]*' | head -n1 | tr -d 'go')"
echo "java=$(java -version 2>&1 | head -n1 | grep -o '[0-9][0-9._]*' | head -n1)"
echo "mvn=$(mvn --version 2>/dev/null | head -n1 | grep -o '[0-9][0-9.]*' | head -n1)"
echo "gradle=$(gradle --version 2>/dev/null | grep -i '^Gradle' | grep -o '[0-9][0-9.]*' | head -n1)"
echo "php=$(php --version 2>/dev/null | head -n1 | grep -o '[0-9][0-9.]*' | head -n1)"
echo "composer=$(composer --version 2>/dev/null | grep -o '[0-9][0-9.]*' | head -n1)"
echo "ruby=$(ruby --version 2>/dev/null | grep -o '[0-9][0-9.]*' | head -n1)"
echo "cargo=$(cargo --version 2>/dev/null | grep -o '[0-9][0-9.]*' | head -n1)"
echo "dotnet=$(dotnet --version 2>/dev/null | head -n1)"
echo "git=$(git --version 2>/dev/null | grep -o '[0-9][0-9.]*' | head -n1)"
echo "systemd=$( (command -v systemctl >/dev/null 2>&1 && echo present) || echo '')"
echo "curl=$( (command -v curl >/dev/null 2>&1 && echo present) || echo '')"
echo "caddy=$( (command -v caddy >/dev/null 2>&1 && echo present) || echo '')"
echo "nginx=$( (command -v nginx >/dev/null 2>&1 && echo present) || echo '')"
echo "git_tool=$( (command -v git >/dev/null 2>&1 && echo present) || echo '')"
echo "tar=$( (command -v tar >/dev/null 2>&1 && echo present) || echo '')"
echo "gpu=$(nvidia-smi --query-gpu=name --format=csv,noheader 2>/dev/null | head -n1)"
echo "pkg=$( (command -v apt-get >/dev/null 2>&1 && echo apt) || (command -v dnf >/dev/null 2>&1 && echo dnf) || (command -v yum >/dev/null 2>&1 && echo yum) || (command -v apk >/dev/null 2>&1 && echo apk) || echo '')"
# Listening TCP ports: take the local-address column and keep the port only.
echo "service_active=$(systemctl is-active __SERVICE__ 2>/dev/null)"
echo "listening=$( (ss -H -ltn 2>/dev/null || netstat -ltn 2>/dev/null) | awk '{print $4}' | sed 's/.*[:.]//' | grep -E '^[0-9]+$' | sort -un | tr '\n' ',' )"
echo "selinux=$(getenforce 2>/dev/null)"
"""

# Runtime requirements are derived from app/runtime_matrix.py, so a composite
# detection such as "java 21, node.js" is checked as two independent runtimes
# instead of one identifier that matches nothing.

_PACKAGE_MANAGER_PROBE: dict[str, tuple[str, str]] = {
    "npm": ("npm", "npm"),
    "yarn": ("yarn", "yarn (corepack/npm fallback)"),
    "pnpm": ("pnpm", "pnpm (corepack/npm fallback)"),
    "bun": ("bun", "bun (npm fallback)"),
    "corepack": ("corepack", "corepack"),
    "pip": ("pip3", "pip"),
    "poetry": ("poetry", "poetry (pip fallback)"),
    "pipenv": ("pipenv", "pipenv (pip fallback)"),
    "uv": ("uv", "uv (pip fallback)"),
    "composer": ("composer", "composer"),
    "bundler": ("ruby", "bundler"),
    "cargo": ("cargo", "cargo"),
    "go": ("go", "go"),
    "maven": ("mvn", "maven"),
    "gradle": ("gradle", "gradle"),
    "dotnet": ("dotnet", ".NET SDK"),
}

_GPU_HINTS = ("cuda", "gpu", "nvidia", "torch", "tensorflow", "pytorch", "onnxruntime-gpu")
_SUPPORTED_ARCH = {"x86_64", "amd64", "aarch64", "arm64"}


def _parse_probe(text: str) -> dict[str, str]:
    facts: dict[str, str] = {}
    for line in text.splitlines():
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        facts[key.strip()] = value.strip()
    return facts


def _listening_ports(value: str) -> set[int]:
    return {int(part) for part in re.findall(r"\d+", value or "") if part.isdigit()}


def _version_tuple(value: str) -> tuple[int, ...]:
    parts = re.findall(r"\d+", value or "")
    return tuple(int(p) for p in parts[:3]) or (0,)


def _check(
    key: str, label: str, required: str, detected: str, ok: bool,
    remedy: str = "", blocking: bool = True,
    auto_fixable: bool = False, remediation: str = "",
) -> CapabilityCheck:
    return CapabilityCheck(
        key=key, label=label, required=required, detected=detected or "not reported",
        outcome=CheckOutcome.PASS if ok else (CheckOutcome.FAIL if blocking else CheckOutcome.WARN),
        remedy="" if ok else remedy, blocking=blocking,
        auto_fixable=bool(auto_fixable and not ok),
        remediation="" if ok else remediation,
    )


# Check keys whose failure is simply "a tool is not installed yet".  The
# Doctor installs these from the distribution's own packages; the package
# sets live in app.capability_remediation.  A host package manager must exist
# for the fix to be possible at all.
AUTO_FIXABLE_KEYS = frozenset({
    "pkgmgr_pip3", "pkgmgr_npm", "pkgmgr_python3", "python_venv",
    "pkgmgr_pnpm", "pkgmgr_yarn", "pkgmgr_bun", "pkgmgr_corepack",
    "pkgmgr_poetry", "pkgmgr_pipenv", "pkgmgr_uv",
    "tar", "curl", "ca_certificates", "systemd", "release_permissions",
    "tool_caddy", "tool_nginx", "tool_git", "tool_curl", "tool_tar",
    "tool_php", "tool_ruby", "tool_dotnet", "tool_cargo", "tool_maven",
    "tool_gradle", "tool_composer",
})
# Runtime checks the provisioning step can bring up to the declared version
# (or install outright, for bun/deno whose registry entry has no packages).
AUTO_FIXABLE_RUNTIMES = frozenset({"python", "node.js", "java", "kotlin", "scala", "go", "bun", "deno"})


def _fixable(key: str, facts: dict[str, str]) -> bool:
    if key in {"pkgmgr_pnpm", "pkgmgr_yarn", "pkgmgr_bun", "pkgmgr_corepack",
               "pkgmgr_poetry", "pkgmgr_pipenv", "pkgmgr_uv"}:
        return True  # corepack/npm-global/pip strategy chain
    return key in AUTO_FIXABLE_KEYS and bool(facts.get("pkg"))


def _needs_gpu(detection: dict[str, Any]) -> bool:
    haystack = " ".join(str(detection.get(field) or "") for field in
                        ("framework", "language", "runtime", "build_cmd", "start_cmd", "notes")).lower()
    services = " ".join(str(s) for s in (detection.get("services") or [])).lower()
    deps = " ".join(str(d) for d in (detection.get("dependencies") or [])).lower()
    return any(hint in f"{haystack} {services} {deps}" for hint in _GPU_HINTS)


def required_ram_mb(strategy: str) -> int:
    settings = get_settings()
    base = settings.execution_min_ram_mb
    # A container build holds layers plus the build context in memory pressure;
    # a native install does not.
    return base + settings.execution_docker_extra_ram_mb if "DOCKER" in strategy else base


def _runtime_check(runtime: ResolvedRuntime, facts: dict[str, str]) -> CapabilityCheck | None:
    """Evaluate one runtime the project needs, independently of the others.

    Three outcomes, and only the last one blocks:
      * present on the server                      -> PASS
      * absent, but a package set is registered    -> PASS, the runtime step installs it
      * absent, and no package set is registered   -> FAIL before anything is written

    A version floor is applied only when the detection named one ("java 21"),
    because a project compiled for 21 cannot run on 17.
    """
    spec = runtime.spec
    if not spec.needs_provisioning:
        return None  # A static site needs no toolchain on the host.

    # Every probe key must report a value: Node.js is not usable without npm.
    missing_keys = [key for key in spec.probe_keys if not facts.get(key)]
    detected = ", ".join(f"{key} {facts[key]}" for key in spec.probe_keys if facts.get(key))
    key = f"runtime_{spec.probe_keys[0]}" if spec.probe_keys else f"runtime_{spec.id}"
    required = f"{spec.label} {runtime.version}".strip() if runtime.version else spec.label

    if missing_keys:
        if spec.packages:
            # Installable, so this is not a blocker: the runtime step provisions it
            # and verifies it before the build runs.
            return _check(
                key, f"{spec.label} runtime", required,
                "not installed (provisioned by the runtime step)", True,
            )
        return _check(
            key, f"{spec.label} runtime", required, "not installed", False,
            f"This project needs {spec.label}, but no {spec.label} installer is registered for this "
            f"platform and the server does not provide it. {spec.install_hint.capitalize()} on the "
            "server and retry, or deploy this project with the Docker strategy instead.",
            auto_fixable=spec.id in AUTO_FIXABLE_RUNTIMES and bool(facts.get("pkg")),
            remediation=f"install {spec.label}",
        )

    if runtime.version:
        # Use the comparable function to extract the meaningful parts of the
        # version, then compare against the declared floor.  For Python this is
        # major.minor (3.11), for Java it is the feature release (21), and for
        # Node.js it is the major (20).
        probe_value = facts.get(spec.probe_keys[0], "")
        have_comparable = _version_tuple(probe_value)
        # Build the expected comparable from the declared version string.
        parts = [p for p in runtime.version.split(".") if p.isdigit()]
        if parts:
            expected = tuple(int(p) for p in parts[:len(have_comparable)])
            if have_comparable < expected:
                return _check(
                    key, f"{spec.label} runtime", f"{spec.label} >= {runtime.version}",
                    detected, False,
                    f"This project targets {spec.label} {runtime.version}, but the server reports "
                    f"{detected}. LaunchForge will try to provision {spec.label} {runtime.version} "
                    "automatically; if the distribution cannot supply it, install it manually.",
                    auto_fixable=spec.id in AUTO_FIXABLE_RUNTIMES and bool(facts.get("pkg")),
                    remediation=f"provision {spec.label} {runtime.version}",
                )
    elif runtime.major:
        have = _version_tuple(facts.get(spec.probe_keys[0], ""))[0]
        if have and have < runtime.major:
            return _check(
                key, f"{spec.label} runtime", f"{spec.label} >= {runtime.major}", detected, False,
                f"This project targets {spec.label} {runtime.version}, but the server reports "
                f"{detected}. Install {spec.label} {runtime.major} or newer, then retry.",
            )
    return _check(key, f"{spec.label} runtime", required, detected, True)



def _required_system_tools(plan: dict[str, Any], detection: dict[str, Any]) -> list[str]:
    """Executables the approved plan's start command needs on the host.

    A static site's generated start command is `caddy file-server ...`, so
    caddy is a host requirement even though a static runtime needs no
    toolchain.  Checking it here - where the Doctor installs it - prevents
    the INSTALL_SERVICE_UNIT step from discovering it missing at the end.
    """
    try:
        from .command_policy import KNOWN_SYSTEM_TOOLS, VENV_TOOLS
    except ImportError:
        from command_policy import KNOWN_SYSTEM_TOOLS, VENV_TOOLS
    import shlex as _shlex
    candidates: list[str] = []
    start = str(detection.get("start_cmd") or "").strip()
    if start:
        try:
            candidates.append(_shlex.split(start)[0])
        except (ValueError, IndexError):
            pass
    runtime = str(detection.get("runtime") or "").strip().lower()
    if runtime in {"static", "static html", "html", "none"} and not start:
        candidates.append("caddy")
    for artifact in plan.get("artifacts") or []:
        if not isinstance(artifact, dict):
            continue
        content = str(artifact.get("content") or "")
        for line in content.splitlines():
            if line.startswith("ExecStart="):
                tokens = line[len("ExecStart="):].split()
                if tokens:
                    first = tokens[0].rsplit("/", 1)[-1]
                    if first in {"env", "sh", "bash"} and len(tokens) > 1:
                        candidates.append(tokens[1])
                    else:
                        candidates.append(tokens[0])
    tools: list[str] = []
    for candidate in candidates:
        tool = candidate.rsplit("/", 1)[-1].strip()
        if tool in KNOWN_SYSTEM_TOOLS and tool not in VENV_TOOLS and tool not in tools:
            tools.append(tool)
    return tools


def build_checks(plan: dict[str, Any], facts: dict[str, str]) -> list[CapabilityCheck]:
    """Evaluate only the requirements this approved plan actually places."""
    settings = get_settings()
    strategy = str(((plan.get("strategy") or {}).get("strategy")) or "NATIVE").upper()
    detection = plan.get("detection") or {}
    resources = plan.get("resources") or {}
    checks: list[CapabilityCheck] = []

    # ── CPU architecture ──────────────────────────────────────────────────
    arch = (facts.get("arch") or "").lower()
    checks.append(_check(
        "cpu_arch", "CPU architecture", "x86_64 or arm64", facts.get("arch", ""),
        arch in _SUPPORTED_ARCH,
        "This platform builds for x86_64 and arm64 only. Use a server on one of those architectures.",
    ))
    cores = _version_tuple(facts.get("cpu_cores", ""))[0]
    checks.append(_check(
        "cpu_cores", "CPU cores", f">= {settings.execution_min_cpu_cores}", facts.get("cpu_cores", ""),
        cores >= settings.execution_min_cpu_cores,
        f"Resize the server to at least {settings.execution_min_cpu_cores} vCPU.",
        blocking=False,
    ))

    # ── Memory ────────────────────────────────────────────────────────────
    need_ram = required_ram_mb(strategy)
    have_ram = _version_tuple(facts.get("ram_mb", ""))[0]
    checks.append(_check(
        "ram", "Usable RAM", f">= {need_ram} MB", f"{have_ram} MB" if have_ram else "",
        have_ram >= need_ram,
        f"Resize the server to at least {need_ram} MB RAM, or add swap, then retry.",
    ))

    # ── Disk ──────────────────────────────────────────────────────────────
    need_disk = settings.execution_min_free_disk_mb
    have_disk = _version_tuple(facts.get("disk_free_mb", ""))[0]
    checks.append(_check(
        "disk", "Free disk space", f">= {need_disk} MB free", f"{have_disk} MB free" if have_disk else "",
        have_disk >= need_disk,
        f"Free at least {need_disk} MB on the deployment filesystem "
        f"({resources.get('deployment_path') or '/opt'}), then retry.",
    ))

    # ── Release directory permissions ────────────────────────────────────
    # Measured on the deepest existing ancestor of the release path, because the
    # release directory itself is only created during execution.
    target = facts.get("disk_target") or (resources.get("deployment_path") or "/")
    checks.append(_check(
        "release_permissions", "Release directory permissions", f"writable at {target}",
        "writable" if facts.get("release_writable") == "yes" else "not writable",
        facts.get("release_writable") == "yes",
        f"The deploying account cannot write to {target}, so the release directory "
        f"{resources.get('release_directory') or ''} cannot be created. LaunchForge will try to "
        "create and open up the deployment directory automatically; if the filesystem is "
        "read-only, grant write access or re-bootstrap the server so the deployment account has root.",
        auto_fixable=True, remediation="create the deployment directory with write access",
    ))

    # ── Container runtime, only when the plan needs one ───────────────────
    if "DOCKER" in strategy:
        docker = facts.get("docker", "")
        running = facts.get("docker_running", "")
        checks.append(_check(
            "docker", "Docker engine", "installed", docker,
            bool(docker),
            "Install Docker Engine (for example: curl -fsSL https://get.docker.com | sh), then retry.",
        ))
        checks.append(_check(
            "docker_daemon", "Docker daemon", "running and reachable", running,
            bool(running),
            "Start the Docker daemon (systemctl enable --now docker) and confirm this account can reach it.",
        ))
        if strategy == "DOCKER_COMPOSE":
            checks.append(_check(
                "compose", "Docker Compose", "installed", facts.get("compose", ""),
                bool(facts.get("compose")),
                "Install the Docker Compose plugin (docker-compose-plugin), then retry.",
            ))
    else:
        # ── Native runtime + package manager ─────────────────────────────
        # Every runtime the project needs is checked on its own. A composite
        # detection used to collapse into a single unmatched identifier, which
        # passed this gate while the toolchain was absent and only surfaced as
        # exit 127 once the build ran.
        runtime_set = normalize_runtimes(detection)
        for runtime in runtime_set.runtimes:
            check = _runtime_check(runtime, facts)
            if check is not None:
                checks.append(check)
        for unknown in runtime_set.unsupported:
            checks.append(_check(
                f"runtime_unsupported_{re.sub(r'[^a-z0-9]+', '_', unknown)}",
                f"Runtime '{unknown}'", "a supported runtime", unknown, False,
                f"This platform has no installer and no verification for '{unknown}', so it cannot be "
                "deployed natively. Add a Dockerfile and deploy with the Docker strategy, or correct the "
                "detected runtime.",
            ))
        if not runtime_set.runtimes and not runtime_set.unsupported:
            checks.append(_check(
                "runtime", "Application runtime",
                str(detection.get("runtime") or "unknown"), facts.get("pkg", ""),
                bool(facts.get("pkg")),
                "No package manager was found, so the runtime step cannot install the detected runtime. "
                "Use a server image with apt, dnf, yum, or apk.",
            ))
        manager = str(detection.get("package_manager") or "").strip().lower()
        if manager in {"", "unknown", "missing"}:
            try:
                from .package_managers import default_manager_for_runtime
            except ImportError:
                from package_managers import default_manager_for_runtime
            manager = default_manager_for_runtime(str(detection.get("runtime") or ""))
        pkg_probe = _PACKAGE_MANAGER_PROBE.get(manager)
        if pkg_probe:
            probe_key, display = pkg_probe
            check_key = f"pkgmgr_{manager}" if manager in {
                "pnpm", "yarn", "bun", "corepack", "poetry", "pipenv", "uv"} else f"pkgmgr_{probe_key}"
            checks.append(_check(
                check_key, f"{display} available", "installed", facts.get(probe_key, ""),
                bool(facts.get(probe_key)),
                f"{display} is not installed yet. LaunchForge installs it automatically so the "
                "dependency step can install from the committed lockfile.",
                # Preferred managers with a fallback chain never block:
                # Doctor ensures them, install falls back to npm/pip.
                blocking=manager not in {"pnpm", "yarn", "bun", "poetry", "pipenv", "uv"},
                auto_fixable=_fixable(check_key, facts),
                remediation=f"install {display}",
            ))
        # A Python deployment builds a virtualenv before anything else; on a
        # fresh Ubuntu image python3 exists but venv/ensurepip do not, which
        # used to surface only as a failed dependency step.  Check it here,
        # where the Doctor can install python3-venv up front.  (PEP 668's
        # externally-managed-environment never applies inside that venv.)
        if runtime_set.has("python") or manager in {"pip", "poetry"}:
            checks.append(_check(
                "python_venv", "Python virtualenv support", "venv + ensurepip present",
                facts.get("venv", ""), facts.get("venv") == "present",
                "python3-venv is not installed yet. LaunchForge installs it automatically so the "
                "release virtualenv can be created.",
                auto_fixable=_fixable("python_venv", facts),
                remediation="install python3-venv",
            ))
        checks.append(_check(
            "systemd", "Service manager", "systemd present", facts.get("systemd", ""),
            facts.get("systemd") == "present",
            "The native strategy installs a systemd unit. LaunchForge will try to install systemd "
            "automatically; if this image cannot run it, use a systemd-based image instead.",
            auto_fixable=_fixable("systemd", facts), remediation="install systemd",
        ))

    # ── System tools the start command needs (e.g. caddy for static) ────
    if "DOCKER" not in strategy:
        try:
            from .command_policy import KNOWN_SYSTEM_TOOLS as _TOOLS
        except ImportError:
            from command_policy import KNOWN_SYSTEM_TOOLS as _TOOLS
        _probe_for = {"caddy": "caddy", "nginx": "nginx", "git": "git_tool",
                      "curl": "curl", "tar": "tar", "php": "php", "ruby": "ruby",
                      "bundle": "ruby", "dotnet": "dotnet", "cargo": "cargo",
                      "mvn": "mvn", "gradle": "gradle", "composer": "composer",
                      "node": "node", "npm": "npm", "python3": "python3",
                      "python": "python3", "pip3": "pip3", "pip": "pip3",
                      "java": "java", "go": "go", "systemctl": "systemd",
                      "pnpm": "pnpm", "yarn": "yarn", "bun": "bun",
                      "corepack": "corepack", "poetry": "poetry",
                      "pipenv": "pipenv", "uv": "uv"}
        for tool in _required_system_tools(plan, detection):
            key = _TOOLS[tool]
            if any(c.key == key for c in checks):
                continue
            probe_key = _probe_for.get(tool, tool)
            present = bool(facts.get(probe_key))
            checks.append(_check(
                key, f"{tool} executable", "installed",
                facts.get(probe_key, ""), present,
                f"The start command needs '{tool}', which is not installed yet. "
                "LaunchForge installs it automatically from the distribution packages.",
                auto_fixable=_fixable(key, facts),
                remediation=f"install {tool}",
            ))

    # ── Ports the plan publishes ──────────────────────────────────────────
    listening = _listening_ports(facts.get("listening", ""))
    host_port = resources.get("host_port")
    if isinstance(host_port, int):
        occupied = host_port in listening
        # A redeploy of this same application legitimately finds its own
        # running service on the assigned port; the start step restarts
        # that service. Only a foreign listener blocks deployment.
        own_service = occupied and facts.get("service_active") == "active"
        checks.append(_check(
            "port_app", f"Published port {host_port}", "free",
            "in use by this application's running service" if own_service
            else "in use" if occupied else "free",
            not occupied or own_service,
            f"Port {host_port} is already bound on this server. Stop the process using it, or re-plan "
            "so a different port is assigned.",
        ))
    # The proxy step wants 80/443, but an existing proxy legitimately holds them.
    for port in (80, 443):
        checks.append(_check(
            f"port_{port}", f"Reverse proxy port {port}", "free or proxy-owned",
            "in use" if port in listening else "free", True,
            "", blocking=False,
        ))

    # ── GPU, only when the project asks for one ───────────────────────────
    if _needs_gpu(detection):
        gpu = facts.get("gpu", "")
        checks.append(_check(
            "gpu", "GPU", "NVIDIA GPU visible to the host", gpu,
            bool(gpu),
            "This project's stack requires CUDA/GPU acceleration. Use a GPU server with the NVIDIA "
            "driver installed (nvidia-smi must succeed), then retry.",
        ))

    # ── Plan-specific supporting tools ────────────────────────────────────
    checks.append(_check(
        "tar", "Archive tool", "tar present", facts.get("tar", ""),
        facts.get("tar") == "present",
        "tar is not installed yet; LaunchForge installs it automatically so the release can be "
        "unpacked on the server.",
        auto_fixable=_fixable("tar", facts), remediation="install tar",
    ))
    checks.append(_check(
        "curl", "HTTP client", "curl present", facts.get("curl", ""),
        facts.get("curl") == "present",
        "curl is not installed yet; LaunchForge installs it automatically so the health "
        "verification step can probe the application.",
        blocking=False,
        auto_fixable=_fixable("curl", facts), remediation="install curl",
    ))
    # Dependency installs and health probes speak HTTPS; a minimal image
    # without a CA bundle fails both with certificate errors.
    checks.append(_check(
        "ca_certificates", "CA certificates", "CA bundle present", facts.get("ca_certs", ""),
        facts.get("ca_certs") == "present",
        "No CA certificate bundle was found; LaunchForge installs ca-certificates automatically "
        "so HTTPS dependency downloads verify correctly.",
        blocking=False,
        auto_fixable=_fixable("ca_certificates", facts), remediation="install ca-certificates",
    ))
    for name in detection.get("env_vars_required") or []:
        checks.append(_check(
            f"env_{name}", f"Environment variable {name}", "set before start", "provided at release time",
            True, "", blocking=False,
        ))
    return checks


def scan(session: Session, plan: dict[str, Any], server_id: str) -> CapabilityReport:
    """Probe the server read-only and evaluate the approved plan's requirements."""
    resources = plan.get("resources") or {}
    target = str(resources.get("deployment_path") or "/")
    service_name = str(resources.get("service_name") or "")
    if not re.fullmatch(r"[A-Za-z0-9@_.-]+", service_name):
        service_name = "launchforge-no-such-service"
    script = (_PROBE.replace("__TARGET__", quote(target))
              .replace("__SERVICE__", quote(service_name)))
    strategy = str(((plan.get("strategy") or {}).get("strategy")) or "NATIVE").upper()

    result = session.run(script, timeout=get_settings().execution_capability_timeout_seconds)
    facts = _parse_probe(result.stdout)
    if not facts:
        return CapabilityReport(
            server_id=server_id, strategy=strategy, outcome=CheckOutcome.FAIL,
            required_upgrades=[
                "The server did not answer the read-only capability probe. Confirm it is running and "
                "reachable over SSH, then retry."
            ],
            scanned_at=datetime.utcnow(),
        )

    checks = build_checks(plan, facts)
    blocking_failures = [c for c in checks if c.outcome is CheckOutcome.FAIL]
    outcome = CheckOutcome.FAIL if blocking_failures else (
        CheckOutcome.WARN if any(c.outcome is CheckOutcome.WARN for c in checks) else CheckOutcome.PASS
    )
    return CapabilityReport(
        server_id=server_id, strategy=strategy, outcome=outcome, checks=checks,
        required_upgrades=[f"{c.label}: {c.remedy}" for c in blocking_failures],
        probe_source="ssh", scanned_at=datetime.utcnow(),
    )
