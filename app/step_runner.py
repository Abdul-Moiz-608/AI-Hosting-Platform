"""Part E.4 - the step runner.

Executes the steps the approved ``DeploymentPlan`` already declared, in the order
it declared them.  Every command comes from the fixed library in this module,
keyed by the plan's own step ID: nothing is generated, inferred, or composed from
model output, and every interpolated value is shell quoted.

Guarantees preserved from the plan:
  * commands are written to be idempotent, so a retry is safe;
  * only steps marked retryable are retried, and only on a transient failure;
  * long steps run detached so a dropped SSH session does not kill the work;
  * a step with no safe implementation is SKIPPED with a reason, never faked.

Timeout policy, which the plan no longer fixes:
  * an install step has **no deployment-level deadline** by default.  A slow mirror
    is not a deployment failure.  It is still supervised - silence past the stall
    budget resumes it, and the process group is killed rather than orphaned.
  * every other step keeps the timeout its plan step declared.

Every step returns the same result contract: the exact command, its real exit
code, duration, output summary, the runtime versions it ran against, and - on
failure - one sentence naming what to change.
"""
from __future__ import annotations

import logging
import posixpath
import re
from typing import Any, Callable

try:
    from .config import get_settings
    from .deployment_resources import system_identity
    from .command_policy import (
        PolicyViolation, audit_entry, classify_failure,
        placeholder_normalization_shell, render_command, static_root_finder_shell,
        validate_request,
    )
    from .doctor_tools import (
        build_step_diagnostics, collect_service_diagnostics, collect_step_diagnostics, diagnostics_text,
        is_evidence_line, meaningful_error_line,
    )
    from .doctor_loop import Evidence, best_diagnosis, load_knowledge, rank_hypotheses, record_outcome
    from .execution_models import (
        CheckOutcome, ExecutionReport, StepDiagnostics, StepOutcome, StepResult,
    )
    from .execution_transport import (
        CommandResult, CommandTimeout, Session, quote, truncate_output,
    )
    from .install_progress import InstallProgressReporter, total_marker
    from .runtime_matrix import (
        RuntimeSet, artifact_discovery_snippet, launcher_script, normalize_runtimes,
    )
    from .runtime_provisioning import (
        SHELL_HELPERS, package_manager_install, parse_reported_versions, provision_command,
        python_interpreter, runtime_env_prelude,
    )
except ImportError:  # Supports the existing direct `python main.py` entrypoint.
    from config import get_settings
    from deployment_resources import system_identity
    from command_policy import (
        PolicyViolation, audit_entry, classify_failure,
        placeholder_normalization_shell, render_command, static_root_finder_shell,
        validate_request,
    )
    from doctor_tools import (
        build_step_diagnostics, collect_service_diagnostics, collect_step_diagnostics, diagnostics_text,
        is_evidence_line, meaningful_error_line,
    )
    from doctor_loop import Evidence, best_diagnosis, load_knowledge, rank_hypotheses, record_outcome
    from execution_models import (
        CheckOutcome, ExecutionReport, StepDiagnostics, StepOutcome, StepResult,
    )
    from execution_transport import (
        CommandResult, CommandTimeout, Session, quote, truncate_output,
    )
    from install_progress import InstallProgressReporter, total_marker
    from runtime_matrix import (
        RuntimeSet, artifact_discovery_snippet, launcher_script, normalize_runtimes,
    )
    from runtime_provisioning import (
        SHELL_HELPERS, package_manager_install, parse_reported_versions, provision_command,
        python_interpreter, runtime_env_prelude,
    )

logger = logging.getLogger(__name__)


class StepContext:
    """Everything a command builder may read. It is never mutated by a builder."""

    def __init__(self, plan: dict[str, Any], transfer: dict[str, Any] | None = None):
        self.plan = plan
        self.resources: dict[str, Any] = plan.get("resources") or {}
        self.detection: dict[str, Any] = plan.get("detection") or {}
        self.strategy = str(((plan.get("strategy") or {}).get("strategy")) or "NATIVE").upper()
        self.transfer = transfer or {}
        # A detection may name several runtimes in one string ("java 21, node.js").
        # Resolved once here so every builder below provisions, installs and
        # verifies exactly the same independent runtimes.
        self.runtimes: RuntimeSet = normalize_runtimes(self.detection)

    # Convenience accessors, all validated so a malformed plan cannot inject.
    @property
    def release(self) -> str:
        return str(self.resources.get("release_directory") or "").rstrip("/")

    @property
    def deployment_path(self) -> str:
        return str(self.resources.get("deployment_path") or "").rstrip("/")

    @property
    def current(self) -> str:
        return str(self.resources.get("current_symlink") or "").rstrip("/")

    @property
    def env_file(self) -> str:
        return str(self.resources.get("env_file_path") or "")

    @property
    def host_port(self) -> int:
        value = self.resources.get("host_port")
        return int(value) if isinstance(value, int) and 1 <= value <= 65535 else 0

    @property
    def app_port(self) -> int:
        value = self.resources.get("app_port")
        return int(value) if isinstance(value, int) and 1 <= value <= 65535 else 0

    @property
    def image(self) -> str:
        return str(self.resources.get("image_name") or "")

    @property
    def container(self) -> str:
        return str(self.resources.get("container_name") or "")

    @property
    def service(self) -> str:
        return str(self.resources.get("service_name") or "")

    @property
    def service_user(self) -> str:
        """System user/group for the unit, always a valid <=32-char name.

        Older plans have no service_user recorded and their unit artifact
        may name the full service_name as User=, which useradd rejects for
        long repository names; deriving here fixes those plans on retry.
        """
        recorded = str(self.resources.get("service_user") or "")
        return recorded if recorded and len(recorded) <= 32 else system_identity(self.service)

    @property
    def slug(self) -> str:
        return str(self.resources.get("app_slug") or "application")

    @property
    def health_path(self) -> str:
        path = str(self.resources.get("health_check_path") or "/")
        return path if path.startswith("/") else f"/{path}"

    @property
    def health_candidates(self) -> list[str]:
        """Ordered approved probe paths for health auto-discovery."""
        raw = self.resources.get("health_candidates")
        candidates: list[str] = []
        extra = self.resources.get("candidate_paths")
        for value in ["/", self.health_path, *(raw if isinstance(raw, list) else []),
                      *(extra if isinstance(extra, list) else []),
                      "/health", "/api/health", "/healthz", "/ready", "/docs",
                      "/openapi.json", "/index.html", "/"]:
            path = str(value or "").strip()
            if path and not path.startswith("/"):
                path = f"/{path}"
            if re.fullmatch(r"/[A-Za-z0-9._/-]*", path) and path not in candidates:
                candidates.append(path)
        return candidates or ["/"]


class Skip(Exception):
    """Raised by a builder when a step is already satisfied or not applicable."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


# ── Command library ────────────────────────────────────────────────────────
# One entry per plan step ID. A builder returns the exact command to run, or
# raises Skip with the reason it is not needed on this host.

def _check_server(ctx: StepContext) -> str:
    return (
        f"test -d {quote(posixpath.dirname(ctx.deployment_path) or '/')} && "
        f"echo 'deployment root writable: '$(test -w {quote(posixpath.dirname(ctx.deployment_path) or '/')} "
        f"&& echo yes || echo no) && uname -a"
    )


def _create_release(ctx: StepContext) -> str:
    shared = posixpath.dirname(ctx.env_file) or f"{ctx.deployment_path}/shared"
    return (
        f"mkdir -p {quote(ctx.release)} {quote(shared)} && "
        f"touch {quote(ctx.env_file)} && chmod 600 {quote(ctx.env_file)} && "
        f"echo 'release directory ready'"
    )


def _sync_source(ctx: StepContext) -> str:
    # The transfer stage already placed the complete approved release here. This
    # step verifies that rather than moving the same bytes twice.
    raise Skip(
        f"The full project transfer already delivered "
        f"{ctx.transfer.get('total_files', 0)} files of commit "
        f"{str(ctx.transfer.get('commit_sha') or '')[:12]} into the release directory."
    )


def _generate_artifacts(ctx: StepContext) -> str:
    raise Skip(
        f"{ctx.transfer.get('artifact_files', 0)} generated deployment artifact(s) were written during the "
        "project transfer."
    )


def _validate_artifacts(ctx: StepContext) -> str:
    raise Skip("The project validation stage already validated the release on this server.")


def _provision_resources(ctx: StepContext) -> str:
    # Every sub-step is idempotent and names its own failure: a retry after a
    # partial attempt reuses what already exists, and a real failure reports
    # its cause instead of a bare exit code (useradd exit 6 for a >32-char
    # username is what this guards against).
    parts = [
        f"mkdir -p {quote(ctx.deployment_path)}/data || "
        f"{{ echo 'could not create the application data directory {ctx.deployment_path}/data' >&2; exit 1; }}"
    ]
    if "DOCKER" in ctx.strategy:
        for network in ctx.resources.get("networks") or []:
            name = str(network)
            if name and all(ch.isalnum() or ch in "-_" for ch in name):
                parts.append(f"docker network inspect {quote(name)} >/dev/null 2>&1 || docker network create {quote(name)}")
        for volume in ctx.resources.get("volumes") or []:
            name = str((volume or {}).get("name") or "")
            if name and all(ch.isalnum() or ch in "-_" for ch in name):
                parts.append(f"docker volume inspect {quote(name)} >/dev/null 2>&1 || docker volume create {quote(name)}")
    elif ctx.service and all(ch.isalnum() or ch in "-_" for ch in ctx.service):
        # The generated native unit runs as this per-application identity.  It
        # must exist before systemd sees the unit; otherwise systemd reports
        # status=217/USER and the application never reaches ExecStart. The
        # identity is the <=32-char system name, never the raw service name.
        identity = quote(ctx.service_user)
        release = quote(ctx.release)
        data = quote(f"{ctx.deployment_path}/data")
        # Traversal: directories created by root under a restrictive umask
        # (027 is common on hardened images) land as 750 root:root, and the
        # per-app service user then cannot even chdir into its release -
        # systemd 200/CHDIR, found by real E2E. The deployment tree
        # ancestors must be world-traversable (755); contents stay owned
        # by the service identity and the env file stays 600.
        traversal = " ".join(quote(p) for p in dict.fromkeys(
            p for p in (posixpath.dirname(ctx.deployment_path), ctx.deployment_path,
                        posixpath.dirname(ctx.release), ctx.release) if p and p != "/"))
        parts.append(
            f"chmod 755 {traversal} || "
            f"{{ echo 'could not make the deployment directories traversable for {ctx.service_user}' >&2; exit 1; }}"
        )
        parts.extend([
            f"getent group {identity} >/dev/null 2>&1 || groupadd --system {identity} 2>/dev/null || true",
            f"getent group {identity} >/dev/null 2>&1 || "
            f"{{ echo 'could not create the system group {ctx.service_user} for this application' >&2; exit 1; }}",
            f"id -u {identity} >/dev/null 2>&1 || useradd --system --no-create-home --home-dir {release} --gid {identity} --shell /usr/sbin/nologin {identity} 2>/dev/null || true",
            f"id -u {identity} >/dev/null 2>&1 || "
            f"{{ echo 'could not create the system user {ctx.service_user} for this application' >&2; exit 1; }}",
            f"chown -R {identity}:{identity} {release} {data} || "
            f"{{ echo 'could not set ownership of the release directory for {ctx.service_user}' >&2; exit 1; }}",
        ])
        if ctx.env_file:
            parts.append(
                f"touch {quote(ctx.env_file)} && chown {identity}:{identity} {quote(ctx.env_file)} || true"
            )
    if ctx.host_port:
        # A port bound by this application's own already-running service is
        # the retry case: the service is restarted later in the plan, so
        # reuse it. A port bound by anything else blocks with its reason;
        # unknown processes are never killed.
        own_service = (
            f"systemctl is-active --quiet {quote(ctx.service)}"
            if ctx.service and "DOCKER" not in ctx.strategy else "false"
        )
        parts.append(
            f"if (ss -ltn 2>/dev/null || netstat -ltn 2>/dev/null) | grep -qE '[:.]{ctx.host_port}\\b'; then "
            f"if {own_service}; then "
            f"echo 'port {ctx.host_port} is bound by the running service of this application; it will be restarted'; "
            f"else echo 'port {ctx.host_port} is already bound by another process on the server' >&2; exit 1; fi; fi"
        )
        if "DOCKER" not in ctx.strategy:
            # A fresh server with ufw active would otherwise serve the app
            # locally while every external request times out.  Opening the
            # ports this deployment publishes is a known-safe infra fix.
            parts.append(
                "if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi 'Status: active'; then "
                f"ufw allow {ctx.host_port}/tcp >/dev/null 2>&1 || true; "
                "ufw allow 80/tcp >/dev/null 2>&1 || true; "
                "ufw allow 443/tcp >/dev/null 2>&1 || true; "
                f"echo 'firewall: opened {ctx.host_port}, 80 and 443 in ufw'; fi"
            )
    parts.append("echo 'resources provisioned'")
    return " && ".join(parts)


def _build_image(ctx: StepContext) -> str:
    if not ctx.image:
        raise Skip("The plan assigned no image name.")
    return f"cd {quote(ctx.release)} && docker build -t {quote(ctx.image)} ."


def _compose_prefix(ctx: StepContext) -> str:
    """``docker compose`` with the release's compose file and runtime env file.

    ``--env-file`` points Compose's ``${VAR}`` interpolation at the generated
    runtime environment file, which lives outside the release and is never part of
    it. Without this, every ``${VAR}`` in a committed compose file would resolve to
    empty and the project would start misconfigured.
    """
    compose = str(ctx.transfer.get("compose_file") or "docker-compose.yml")
    env = f"--env-file {quote(ctx.env_file)} " if ctx.env_file else ""
    return f"docker compose {env}-f {quote(compose)}"


def _pull_images(ctx: StepContext) -> str:
    return f"cd {quote(ctx.release)} && {_compose_prefix(ctx)} pull --ignore-pull-failures"


def _build_compose(ctx: StepContext) -> str:
    return f"cd {quote(ctx.release)} && {_compose_prefix(ctx)} build"


def _start_container(ctx: StepContext) -> str:
    if not ctx.image or not ctx.container:
        raise Skip("The plan assigned no image or container name.")
    env = f"--env-file {quote(ctx.env_file)} " if ctx.env_file else ""
    networks = [str(n) for n in (ctx.resources.get("networks") or []) if str(n).replace("-", "").replace("_", "").isalnum()]
    network = f"--network {quote(networks[-1])} " if networks else ""
    ports = f"-p 127.0.0.1:{ctx.host_port}:{ctx.app_port} " if ctx.host_port and ctx.app_port else ""
    return (
        # Remove any container from a previous release first: that is what makes
        # this step safe to retry.
        f"docker rm -f {quote(ctx.container)} >/dev/null 2>&1 || true; "
        f"docker run -d --name {quote(ctx.container)} --restart unless-stopped "
        f"{ports}{network}{env}{quote(ctx.image)}"
    )


def _start_compose(ctx: StepContext) -> str:
    return (
        f"cd {quote(ctx.release)} && {_compose_prefix(ctx)} "
        f"-p {quote(ctx.slug)} up -d --remove-orphans"
    )


def _install_packages(packages: dict[str, str]) -> str:
    """Install one runtime's package set with whichever manager the host has.

    Delegates to :mod:`app.runtime_provisioning`, which is the single owner of
    every package-installation command the platform issues.
    """
    return package_manager_install(packages)


def _install_runtime(ctx: StepContext) -> str:
    """Provision and then verify every runtime this project needs, independently.

    A composite detection used to match no package set at all, so this step
    skipped, the dependency step skipped, and the build then failed with exit 127
    on a toolchain that was never installed. Each runtime is now installed on its
    own and, crucially, *verified* afterwards: the step fails here rather than
    letting the build discover the missing toolchain.

    Provisioning is version-aware. When the repository declared a version in one
    of its own files, that version is the floor: a server that already satisfies
    it installs nothing, a server that does not is brought up to it, and a server
    that cannot be brought up to it fails here with what to do about it. The
    exact version of every runtime is reported on a marker line and recorded in
    the deployment events.
    """
    runtimes = ctx.runtimes
    if runtimes.unsupported and not runtimes.runtimes:
        # Defence in depth: the capability gate already blocks this before
        # anything is written to the server.
        unknown = ", ".join(runtimes.unsupported)
        return (
            f"echo 'No runtime installer or verification exists for {unknown}. The deployment was "
            f"stopped before the build rather than building against a missing toolchain.' >&2; exit 1"
        )

    command = provision_command(runtimes)
    if not command:
        raise Skip(
            f"{runtimes.describe()} needs no runtime toolchain on the server, so nothing was installed."
        )
    return command


# Dependency installers, one per ecosystem. Each is run inside its own module
# directory, so a repository that keeps its backend in backend/ and its frontend
# in frontend/ has both installed correctly.

def _java_dependencies() -> str:
    """Resolve Maven or Gradle dependencies, preferring the committed wrapper."""
    return (
        "if [ -f \"$d/pom.xml\" ]; then found=1; ( cd \"$d\" && "
        "if [ -x ./mvnw ]; then ./mvnw -q -B -DskipTests dependency:go-offline; "
        "elif command -v mvn >/dev/null 2>&1; then mvn -q -B -DskipTests dependency:go-offline; "
        "else echo 'a Maven project was found but neither ./mvnw nor mvn is available' >&2; exit 1; fi ) "
        "|| exit 1; "
        "elif [ -f \"$d/build.gradle\" ] || [ -f \"$d/build.gradle.kts\" ]; then found=1; ( cd \"$d\" && "
        "if [ -x ./gradlew ]; then ./gradlew --quiet dependencies; "
        "elif command -v gradle >/dev/null 2>&1; then gradle --quiet dependencies; "
        "else echo 'a Gradle project was found but neither ./gradlew nor gradle is available' >&2; exit 1; fi ) "
        "|| exit 1; fi"
    )


def _node_memory_precheck() -> str:
    """Memory pre-check that runs before every Node dependency install.

    A small VPS (e.g. 1 GB Linode, no swap) OOM-kills ``npm ci`` mid-step:
    the detached step simply vanishes with an empty log. So, before
    installing: read MemTotal/SwapTotal from /proc/meminfo; on <2 GB RAM
    with no swap, attempt the same approved swap creation as the ADD_SWAP
    remediation (/swapfile.launchforge, 2G, fallocate/dd, mkswap, swapon)
    inline — failure is non-fatal but logged clearly. Size the Node heap
    to the box (50% of RAM, clamped 384-2048 MB) unless NODE_OPTIONS is
    already set, instead of a fixed 1024 MB that alone can OOM a 1 GB
    server. Point npm at a shared cache so retries/other apps reuse
    downloads, and silence audit/fund/progress noise while keeping npm
    error output visible (loglevel stays default). User code and the
    lockfile are never mutated.
    """
    return (
        "lf_mem_kb=$(awk '/^MemTotal:/{print $2}' /proc/meminfo 2>/dev/null); "
        "lf_swap_kb=$(awk '/^SwapTotal:/{print $2}' /proc/meminfo 2>/dev/null); "
        "case \"$lf_mem_kb\" in ''|*[!0-9]*) lf_mem_kb=0;; esac; "
        "case \"$lf_swap_kb\" in ''|*[!0-9]*) lf_swap_kb=0;; esac; "
        "lf_ram_mb=$((lf_mem_kb / 1024)); lf_heap=0; lf_node_options_set=0; "
        "echo \"[launchforge] install memory pre-check: RAM=${lf_ram_mb}MB "
        "swap=$((lf_swap_kb / 1024))MB\"; "
        "if [ \"$lf_mem_kb\" -gt 0 ] && [ \"$lf_mem_kb\" -lt 2097152 ] "
        "&& [ \"$lf_swap_kb\" -eq 0 ]; then "
        "echo '[launchforge] low RAM and no swap: attempting approved 2G swap "
        "file /swapfile.launchforge before install'; "
        "( if swapon --show=NAME --noheadings 2>/dev/null | grep -q .; then "
        "echo '[launchforge] swap is already active'; exit 0; fi; "
        "if [ ! -f /swapfile.launchforge ]; then "
        "fallocate -l 2G /swapfile.launchforge 2>/dev/null || "
        "dd if=/dev/zero of=/swapfile.launchforge bs=1M count=2048 status=none || "
        "exit 1; fi; "
        "chmod 600 /swapfile.launchforge && "
        "mkswap /swapfile.launchforge >/dev/null 2>&1 && "
        "swapon /swapfile.launchforge ) "
        "&& echo '[launchforge] swap space ensured for install' "
        "|| echo '[launchforge] WARNING: could not create swap (disk full or "
        "swap forbidden on this server); continuing without swap - the install "
        "may be OOM-killed on low RAM' >&2; "
        "fi; "
        "if [ \"$lf_ram_mb\" -gt 0 ]; then "
        "lf_heap=$((lf_ram_mb / 2)); "
        "[ \"$lf_heap\" -lt 384 ] && lf_heap=384; "
        "[ \"$lf_heap\" -gt 2048 ] && lf_heap=2048; "
        "if [ -z \"${NODE_OPTIONS:-}\" ]; then "
        "export NODE_OPTIONS=\"--max-old-space-size=$lf_heap\"; "
        "lf_node_options_set=1; "
        "echo \"[launchforge] NODE_OPTIONS sized to RAM: "
        "--max-old-space-size=$lf_heap\"; fi; fi; "
        "if mkdir -p /opt/launchforge/.npm-cache 2>/dev/null; then "
        "export npm_config_cache=/opt/launchforge/.npm-cache; "
        "else echo '[launchforge] WARNING: could not create shared npm cache "
        "/opt/launchforge/.npm-cache; using the default npm cache' >&2; fi; "
        "export npm_config_audit=false npm_config_fund=false "
        "npm_config_progress=false; "
    )


def _node_install(include_dev: bool) -> str:
    """Install from whichever lockfile the repository actually committed.

    The lockfile decides the package manager - ``package-lock.json`` means npm,
    ``pnpm-lock.yaml`` means pnpm, ``yarn.lock`` means yarn - and the lockfile is
    respected rather than regenerated. Corepack is preferred for pnpm and yarn
    because it installs the version the project pinned in ``packageManager``
    instead of whatever global happens to be newest.
    """
    if include_dev:
        # A build-only frontend needs its devDependencies: vite, tsc and the like
        # live there, and the build cannot run without them.
        npm = "npm ci --no-audit --no-fund"
        yarn = "yarn install --frozen-lockfile"
        pnpm = "pnpm install --frozen-lockfile"
        fallback = "npm install --no-audit --no-fund"
    else:
        npm = "npm ci --omit=dev --no-audit --no-fund"
        yarn = "yarn install --production --frozen-lockfile"
        pnpm = "pnpm install --prod --frozen-lockfile"
        fallback = "npm install --omit=dev --no-audit --no-fund"
    # AI Doctor install-repair marker (written by the approved
    # REPAIR_DEPENDENCY_INSTALL remediation): the retry reads it and adds
    # approved flags only. User code/lockfile are never mutated
    # (--package-lock=false). Heartbeat lines keep long installs visibly
    # alive so they are not treated as stalled.
    marker = _node_memory_precheck() + (
        "lf_mode=$(cat .launchforge-install-mode 2>/dev/null || cat ../.launchforge-install-mode 2>/dev/null || echo ''); "
        "case \"$lf_mode\" in "
        "legacy-peer-deps) echo '[launchforge] Doctor install mode: legacy-peer-deps'; "
        "npm() { command npm install --legacy-peer-deps --package-lock=false --no-audit --no-fund; }; "
        "export -f npm 2>/dev/null || true;; "
        "lockfile-fallback) echo '[launchforge] Doctor install mode: lockfile-fallback'; "
        "npm() { command npm install --package-lock=false --no-audit --no-fund; }; "
        "export -f npm 2>/dev/null || true;; "
        "registry-retry) echo '[launchforge] Doctor install mode: registry-retry'; "
        "export npm_config_fetch_retries=5 npm_config_fetch_retry_mintimeout=20000 "
        "npm_config_registry=https://registry.npmmirror.com;; "
        # low-memory caps the heap at min(1024, RAM-sized heap): a fixed
        # 1024 alone can OOM a 1 GB box. A user-preset NODE_OPTIONS (not
        # set by the pre-check) is left untouched.
        "low-memory) echo '[launchforge] Doctor install mode: low-memory'; "
        "if [ \"${lf_node_options_set:-0}\" = 1 ] && [ \"${lf_heap:-0}\" -gt 1024 ]; then "
        "export NODE_OPTIONS=--max-old-space-size=1024; lf_heap=1024; fi; "
        "export npm_config_maxsockets=2;; "
        "clean-cache) echo '[launchforge] Doctor install mode: clean-cache';; "
        "esac; "
        "( while true; do sleep 60; echo '[launchforge] install heartbeat: still working'; done ) & "
        "lf_hb=$!; trap 'kill $lf_hb 2>/dev/null || true' EXIT; "
    )
    # npm ci ignores legacy-peer-deps function override args ordering; the
    # function above converts any npm invocation to the repair install.
    # Strategy chain per lockfile: manager -> corepack prepare -> npm-global
    # install -> npm fallback (--package-lock=false, lockfile never mutated).
    # Deployment never dies because the preferred manager is unavailable.
    npm_fallback = ("npm install " + ("" if include_dev else "--omit=dev ")
                    + "--package-lock=false --no-audit --no-fund")
    bun = "bun install --frozen-lockfile" if include_dev else "bun install --production --frozen-lockfile"
    return marker + (
        f"if [ -f package-lock.json ] || [ -f npm-shrinkwrap.json ]; then {npm}; "
        f"elif [ -f yarn.lock ]; then "
        f"if command -v yarn >/dev/null 2>&1; then {yarn}; "
        f"elif command -v corepack >/dev/null 2>&1 && corepack enable >/dev/null 2>&1 && corepack prepare yarn@stable --activate >/dev/null 2>&1 && command -v yarn >/dev/null 2>&1; then {yarn}; "
        f"elif npm install -g yarn --no-audit --no-fund >/dev/null 2>&1 && command -v yarn >/dev/null 2>&1; then {yarn}; "
        f"else echo '[launchforge] AI Doctor: yarn unavailable; falling back to npm (lockfile untouched)'; {npm_fallback}; fi; "
        f"elif [ -f pnpm-lock.yaml ]; then "
        f"if command -v pnpm >/dev/null 2>&1; then {pnpm}; "
        f"elif command -v corepack >/dev/null 2>&1 && corepack enable >/dev/null 2>&1 && corepack prepare pnpm@latest --activate >/dev/null 2>&1 && command -v pnpm >/dev/null 2>&1; then {pnpm}; "
        f"elif npm install -g pnpm --no-audit --no-fund >/dev/null 2>&1 && command -v pnpm >/dev/null 2>&1; then {pnpm}; "
        f"else echo '[launchforge] AI Doctor: pnpm unavailable; falling back to npm (lockfile untouched)'; {npm_fallback}; fi; "
        f"elif [ -f bun.lockb ] || [ -f bun.lock ]; then "
        f"if command -v bun >/dev/null 2>&1; then {bun}; "
        f"elif npm install -g bun --no-audit --no-fund >/dev/null 2>&1 && command -v bun >/dev/null 2>&1; then {bun}; "
        f"else echo '[launchforge] AI Doctor: bun unavailable; falling back to npm (lockfile untouched)'; {npm_fallback}; fi; "
        f"else echo 'no lockfile is committed; installing from package.json'; {fallback}; fi"
    )


def _python_install(interpreter: str) -> str:
    """Install Python dependencies with the manager the project's files declare.

    ``uv.lock`` means uv, ``poetry.lock`` means Poetry, ``Pipfile.lock`` means
    Pipenv, and a bare ``requirements.txt`` means pip. Each is installed into the
    release's own virtualenv, built with the interpreter the project declared - so
    a project asking for Python 3.11 does not get a 3.9 virtualenv because
    ``python3`` still points at the distribution default.
    """
    # requirements.txt is the one manifest whose length is a real denominator, so
    # the install can report a true percentage.
    count = total_marker(
        "pip",
        "grep -cE '^[[:space:]]*[^#[:space:]-]' requirements.txt",
    )
    return (
        f"{interpreter} -m venv .venv && "
        ".venv/bin/python -m pip install --quiet --upgrade pip && "
        'PATH="$PWD/.venv/bin:$PATH"; export PATH; '
        'VIRTUAL_ENV="$PWD/.venv"; export VIRTUAL_ENV; '
        "if [ -f uv.lock ]; then "
        "command -v uv >/dev/null 2>&1 || .venv/bin/python -m pip install --quiet uv || true; "
        "if command -v uv >/dev/null 2>&1; then uv sync --frozen; "
        "elif [ -f pyproject.toml ]; then echo '[launchforge] AI Doctor: uv unavailable; falling back to pip'; .venv/bin/python -m pip install --progress-bar off .; "
        "elif [ -f requirements.txt ]; then .venv/bin/python -m pip install --progress-bar off -r requirements.txt; fi; "
        "elif [ -f poetry.lock ] || grep -q '\\[tool.poetry\\]' pyproject.toml 2>/dev/null; then "
        ".venv/bin/python -m pip install --quiet poetry && "
        ".venv/bin/poetry config virtualenvs.create false --local && "
        ".venv/bin/poetry install --only main --no-interaction --no-ansi; "
        "elif [ -f Pipfile.lock ] || [ -f Pipfile ]; then "
        ".venv/bin/python -m pip install --quiet pipenv && "
        ".venv/bin/pipenv install --deploy; "
        f"elif [ -f requirements.txt ]; then {count}; "
        # --progress-bar off keeps the log line-oriented so per-package progress
        # can be parsed; the output is otherwise unchanged.
        ".venv/bin/python -m pip install --progress-bar off -r requirements.txt; "
        "elif [ -f pyproject.toml ]; then .venv/bin/python -m pip install --progress-bar off .; "
        "elif [ -f setup.py ]; then .venv/bin/python -m pip install --progress-bar off .; "
        "else echo 'no python dependency manifest present'; fi"
    )


def _in_modules(manifest_test: str, missing_note: str) -> str:
    """Run an installer in every module dir at the release root or one below it."""
    return (
        f"found=0; for d in . */; do {manifest_test} done; "
        f"[ \"$found\" = 1 ] || echo {quote(missing_note)}"
    )


def _install_dependencies(ctx: StepContext) -> str:
    """Install dependencies for each detected ecosystem, independently.

    Every ecosystem gets its own installer; none of them is skipped because
    another one is also present. The runtime prelude runs first, so a versioned
    JDK or a Go toolchain installed outside ``PATH`` by the provisioning step is
    the one the install actually uses.
    """
    release = quote(ctx.release)
    runtimes = ctx.runtimes
    primary = runtimes.primary
    parts: list[str] = []

    if runtimes.has("java"):
        # Module discovery, because a polyglot repository keeps its Java module in
        # a subdirectory (backend/pom.xml) and the wrapper lives beside it. The
        # previous root-only check echoed "no java build wrapper present" and
        # succeeded without installing anything.
        parts.append(_in_modules(
            _java_dependencies(),
            "no Maven or Gradle module was found in the release",
        ))

    if runtimes.has("node.js"):
        node_is_primary = primary is not None and primary.id == "node.js"
        # A build step needs devDependencies (vite/tsc live there).
        needs_build = bool(str(ctx.detection.get("build_cmd") or "").strip())
        install = _node_install(include_dev=not node_is_primary or needs_build)
        app_directory = str(ctx.detection.get("app_directory") or "").strip("/")
        if app_directory and ".." not in app_directory.split("/"):
            # Nested monorepo app: install inside it, not at the root
            # (which has no package.json to install from).
            parts.append(f"( cd {quote(app_directory)} && {install} )")
        elif node_is_primary:
            # Single-runtime Node keeps its existing root-only production install.
            parts.append(install)
        else:
            parts.append(_in_modules(
                f"if [ -f \"$d/package.json\" ]; then found=1; ( cd \"$d\" && {install} ) || exit 1; fi",
                "no package.json was found in the release",
            ))

    if runtimes.has("python"):
        parts.append(_python_install(python_interpreter(runtimes)))

    if runtimes.has("go"):
        parts.append("go mod download")

    if not parts:
        raise Skip(
            f"No dependency installer is registered for {runtimes.describe()}; "
            "nothing was installed."
        )
    prelude = runtime_env_prelude(runtimes)
    head = f"cd {release}" + (f" && {{ {prelude}; }}" if prelude else "")
    # Dependencies are installed as the SSH user (root) after provisioning
    # chowned the release, so a restrictive umask (027) leaves .venv /
    # node_modules at 750 root:root and the per-app service user gets
    # 203/EXEC on its own venv binary. Hand generated dependency trees to
    # the service user (falling back to world read/traverse).
    normalize = (
        "for d in .venv venv node_modules vendor .bundle; do "
        "if [ -d \"$d\" ]; then "
        f"chown -R {quote(ctx.service_user)}:{quote(ctx.service_user)} \"$d\" 2>/dev/null "
        "|| chmod -R a+rX \"$d\"; fi; done; "
        "echo 'dependency tree ownership normalized for the service user'"
    )
    return f"{head} && " + " && ".join(f"{{ {part}; }}" for part in parts) + f" && {{ {normalize}; }}"


def _build_application(ctx: StepContext) -> str:
    command = str(ctx.detection.get("build_cmd") or "").strip()
    if not command and ctx.runtimes.has("java"):
        # A Java project with no detected build command would otherwise produce no
        # artifact at all, and the missing jar would only surface at start time.
        command = (
            "found=0; for d in . */; do "
            "if [ -f \"$d/pom.xml\" ]; then found=1; ( cd \"$d\" && "
            "if [ -x ./mvnw ]; then ./mvnw -q -B -DskipTests package; else mvn -q -B -DskipTests package; fi ) "
            "|| exit 1; "
            "elif [ -f \"$d/build.gradle\" ] || [ -f \"$d/build.gradle.kts\" ]; then found=1; ( cd \"$d\" && "
            "if [ -x ./gradlew ]; then ./gradlew --quiet build -x test; else gradle --quiet build -x test; fi ) "
            "|| exit 1; fi; done; "
            "[ \"$found\" = 1 ] || { echo 'no Maven or Gradle module to build' >&2; exit 1; }"
        )
    if not command:
        raise Skip("The plan detected no build command for this project.")
    prefix = ""
    if ctx.runtimes.has("python"):
        # Use the release virtualenv the dependency step created.
        prefix = 'PATH="$PWD/.venv/bin:$PATH" '
    # Select the same toolchain the provisioning step installed: a versioned JDK
    # installs beside the distribution default, and a Go tarball installs outside
    # PATH entirely, so the build has to be pointed at them explicitly.
    prelude = runtime_env_prelude(ctx.runtimes)
    head = f"cd {quote(ctx.release)}" + (f" && {{ {prelude}; }}" if prelude else "")
    return f"{head} && {prefix}bash -c {quote(command)}"


def _generate_runtime_env(ctx: StepContext) -> str:
    """Placeholder builder: this step is written over SFTP, never as a command.

    The runtime environment file is generated by
    :func:`app.execution_pipeline._write_runtime_env`, which uploads it with
    :meth:`app.execution_transport.Session.upload`. Values must never appear in a
    command line, where the host's process list and this platform's own command
    audit trail would both capture them - so there is deliberately no command
    here, and a run that reaches this builder without an env writer skips it
    rather than inventing one.
    """
    raise Skip(
        "The runtime environment file is written directly over SFTP by the environment stage, "
        "so no shell command carries its values."
    )


def _verify_build_artifact(ctx: StepContext) -> str:
    """Prove the build actually produced a runnable artifact before starting it.

    Only the primary runtime is blocking here: it is the process that will be
    supervised, and a jar whose name nobody knows yet cannot be started. An
    interpreted primary runtime has no discoverable artifact, so it is recorded
    as not applicable rather than faked.
    """
    primary = ctx.runtimes.primary
    if primary is None or not primary.spec.compiled:
        raise Skip(
            f"{ctx.runtimes.describe()} runs from source, so there is no compiled artifact to verify. "
            "The build step's own exit status is authoritative."
        )
    discovery = artifact_discovery_snippet(primary.id)
    return (
        f"cd {quote(ctx.release)} && {discovery} && "
        f"if [ -z \"${{artifact:-}}\" ]; then echo 'The build completed but produced no runnable "
        f"{primary.label} artifact, so there is nothing to start. Check the build output.' >&2; exit 1; fi && "
        f"if [ ! -s \"$artifact\" ]; then echo 'The {primary.label} artifact '\"$artifact\"' is empty.' >&2; "
        f"exit 1; fi && echo \"build artifact verified: $artifact ($(wc -c < \"$artifact\") bytes)\""
    )



def _unit_candidates(ctx: StepContext) -> list[str]:
    """Release-relative paths the plan's systemd unit may have landed at.

    The plan writes the unit to ``deploy/<app_slug>.service``, so the path is read
    back off the plan's own artifact list rather than assumed. ``deploy/app.service``
    stays in the list for plans generated before the unit was named per application.
    """
    candidates: list[str] = []
    for artifact in ctx.plan.get("artifacts") or []:
        if not isinstance(artifact, dict) or artifact.get("kind") != "SYSTEMD_SERVICE":
            continue
        path = str(artifact.get("path") or "").replace("\\", "/").lstrip("/")
        if path and ".." not in path.split("/"):
            candidates.append(path)
    for fallback in (f"deploy/{ctx.slug}.service", "deploy/app.service"):
        if fallback not in candidates:
            candidates.append(fallback)
    return candidates


def _install_service_unit(ctx: StepContext) -> str:
    if not ctx.service:
        raise Skip("The plan assigned no service name.")
    candidates = _unit_candidates(ctx)
    unit_target = f"/etc/systemd/system/{ctx.service}.service"
    # The release directory is the one path this step truly needs; the
    # transfer stage created/reused it. If it is gone, say so specifically
    # so the pipeline can re-transfer once instead of blaming the unit.
    parts = [
        f"if [ ! -d {quote(ctx.release)} ]; then "
        f"echo \"LAUNCHFORGE_RELEASE_MISSING: Release directory '{ctx.release}' does not exist.\" >&2; "
        f"exit 1; fi"
    ]
    # Self-heal the `current` pointer: on a first deployment it does not
    # exist until ACTIVATE_RELEASE (after health), and a dangling pointer
    # from a deleted release is equally broken. Repair only the
    # missing/dangling case; a pointer at the previous release is left
    # alone until activation, preserving promotion semantics. The unit
    # itself is normalized to the concrete release below, so it never
    # depends on this pointer to run the new code.
    if ctx.current:
        parts.append(
            f"if [ ! -e {quote(ctx.current)} ]; then "
            f"ln -sfn {quote(ctx.release)} {quote(ctx.current + '.new')} && "
            f"mv -Tf {quote(ctx.current + '.new')} {quote(ctx.current)} && "
            f"echo 'AI Doctor: current release pointer missing — repaired to point at this release'; fi"
        )
    parts.append(f"cd {quote(ctx.release)}")

    # Start-command generation. This runs *after* the build and after the build
    # artifact was verified, so the launcher resolves a file that exists instead
    # of baking in a versioned filename nobody can know at planning time.
    launcher = launcher_script(ctx.runtimes)
    if launcher:
        parts.append(
            f"install -d -m 755 deploy && printf '%s' {quote(launcher)} > deploy/start.sh && "
            f"chmod 755 deploy/start.sh && echo 'start command generated from the built artifact'"
        )

    # Locate the unit file in the release directory (NOT yet installed).
    listed = " ".join(quote(path) for path in candidates)
    parts.append(
        f"unit=''; for candidate in {listed}; do "
        f"if [ -f \"$candidate\" ]; then unit=\"$candidate\"; break; fi; done; "
        f"if [ -z \"$unit\" ]; then echo 'the plan systemd unit was not found in the release "
        f"(looked for: {', '.join(candidates)})' >&2; exit 1; fi"
    )

    # Normalize a copy of the unit (never the user's file in the release):
    # plans generated before the concrete-release fix name the `current`
    # pointer in WorkingDirectory/ExecStart, which does not exist on a
    # first deployment and points at the old release on a redeploy. Pin
    # both to this release directory, and User/Group to the provisioned
    # <=32-char identity, then validate and install the normalized copy.
    current_re = re.escape(ctx.current) if ctx.current else ""
    normalize = (
        "unit_norm=$(mktemp) && cp \"$unit\" \"$unit_norm\" && "
        f"sed -i -E 's|^WorkingDirectory=.*|WorkingDirectory={ctx.release}|; "
        f"s/^User=.*/User={ctx.service_user}/; s/^Group=.*/Group={ctx.service_user}/' \"$unit_norm\""
    )
    if current_re:
        normalize += (
            f" && sed -i '/^ExecStart=/s|{current_re}/|{ctx.release}/|g' \"$unit_norm\""
        )
    normalize += " && unit=\"$unit_norm\""
    parts.append(normalize)

    # Last-resort static serving: capability remediation installs caddy, but
    # if it is still absent (no package source reachable) and python3 exists,
    # serve the same directory with python's http.server on the same port
    # instead of failing the deployment. Only the normalized copy changes.
    if ctx.host_port:
        parts.append(
            "if grep -q '^ExecStart=.*caddy' $unit && ! command -v caddy >/dev/null 2>&1 "
            "&& command -v python3 >/dev/null 2>&1; then "
            "pybin=$(command -v python3) && "
            f"sed -i \"s|^ExecStart=.*|ExecStart=$pybin -m http.server {int(ctx.host_port)} --bind 0.0.0.0|\" $unit && "
            "echo 'AI Doctor: caddy unavailable - serving this static site with python3 http.server "
            f"on port {int(ctx.host_port)} instead'; fi"
        )

    # ── Validate BEFORE installing ──────────────────────────────────────────
    # All validation runs against the unit file in the release directory.  The
    # unit is only installed after every check passes, so a failure never leaves
    # a broken unit behind.
    unit_q = quote("$unit")

    # 1. Verify the ExecStart command exists and is executable on the server.
    #    For "/usr/bin/env <cmd> ..." or "/bin/sh <script>", check the actual
    #    command.  For bare paths, check the binary itself.  When the command
    #    lives inside a project virtual environment, resolve it there first.
    release_q = quote(ctx.release)
    parts.append(
        # Extract the ExecStart line and the executable token.
        "exec_line=$(grep -m1 '^ExecStart=' $unit | sed 's/^ExecStart=//') && "
        # systemd has no shell: a discovered entrypoint in a subdirectory
        # may arrive as "cd backend && npm run start". Wrap it in /bin/sh
        # on the normalized copy so the unit can actually execute it.
        "case \"$exec_line\" in "
        "\"/usr/bin/env cd \"*\" && \"*) "
        "inner=$(echo \"$exec_line\" | sed 's|^/usr/bin/env ||') && "
        "sed -i \"s|^ExecStart=.*|ExecStart=/bin/sh -c '$inner'|\" $unit && "
        "exec_line=$(grep -m1 '^ExecStart=' $unit | sed 's/^ExecStart=//') ;; "
        "esac && "
        "exec_first=$(echo \"$exec_line\" | awk '{print $1}') && "
        "case \"$exec_first\" in "
        # Skip leading VAR=value assignments (PYTHONPATH=src uvicorn ...):
        # the executable is the first non-assignment token after env.
        "/usr/bin/env) exec_bin=$(echo \"$exec_line\" | awk '{for(i=2;i<=NF;i++){if($i ~ /^[A-Za-z_][A-Za-z0-9_]*=/) continue; print $i; exit}}') ;; "
        "/bin/sh|/bin/bash) exec_bin=$(echo \"$exec_line\" | awk '{print $2}'); "
        "case \"$exec_bin\" in -c) exec_bin=\"$exec_first\" ;; esac ;; "
        "*) exec_bin=\"$exec_first\" ;; esac && "
        # Resolve the executable: try project venv, then global PATH, then absolute path.
        "exec_resolved='' && "
        # Check common virtual-environment locations inside the release directory.
        "for venv_dir in " + release_q + "/.venv " + release_q + "/venv " + release_q + "/env; do "
        "if [ -x \"$venv_dir/bin/$exec_bin\" ]; then "
        "exec_resolved=\"$venv_dir/bin/$exec_bin\"; break; fi; done && "
        # If not in a venv, check global PATH.
        "if [ -z \"$exec_resolved\" ] && command -v \"$exec_bin\" >/dev/null 2>&1; then "
        "exec_resolved=$(command -v \"$exec_bin\"); fi && "
        # Many images ship only python3; a start command naming `python`
        # (outside a venv, which provides it) resolves to python3.
        "if [ -z \"$exec_resolved\" ] && [ \"$exec_bin\" = python ] "
        "&& command -v python3 >/dev/null 2>&1; then "
        "exec_resolved=$(command -v python3); fi && "
        # If not in PATH, check if it is an absolute path that is executable.
        "if [ -z \"$exec_resolved\" ] && [ -n \"$exec_bin\" ] && "
        "case \"$exec_bin\" in /*) [ -x \"$exec_bin\" ] && exec_resolved=\"$exec_bin\" ;; esac; then "
        "true; fi && "
        # A script run through an interpreter (/bin/sh script) only needs to
        # exist and be readable; demanding +x blocks valid units.
        "if [ -z \"$exec_resolved\" ]; then case \"$exec_first\" in "
        "/bin/sh|/bin/bash) [ -f \"$exec_bin\" ] && exec_resolved=\"$exec_bin\" ;; esac; fi && "
        # Block installation if no verified executable was found.
        "if [ -z \"$exec_resolved\" ]; then "
        "echo \"LAUNCHFORGE_EXEC_MISSING: Service start command validation failed: '$exec_bin' does not exist "
        "or is not executable. The systemd unit was not installed.\" >&2; "
        "echo \"  Serving strategy: " + str(ctx.strategy) + "\" >&2; "
        "echo \"  Expected start command: $exec_line\" >&2; "
        "echo \"  Missing executable: $exec_bin\" >&2; "
        "echo \"  Project path: " + str(ctx.release) + "\" >&2; "
        "echo \"  Remediation: the AI Doctor installs known system tools automatically; "
        "an unknown executable must be added to the project.\" >&2; "
        "exit 1; fi && "
        "echo \"ExecStart command verified: $exec_resolved\""
    )

    # 1b. Normalize ExecStart on the copy being installed (never the
    # user's file). Three real-host failures this prevents, all found by
    # E2E: (a) systemd only substitutes $PORT as a whole word - embedded
    # forms like `:$PORT` / `0.0.0.0:$PORT` reach the app literally and
    # caddy/php reject them, so rewrite to ${PORT}; (b) `/usr/bin/env
    # uvicorn` cannot find the release venv (systemd PATH has no .venv),
    # so pin the resolved absolute executable; (c) a detected uvicorn/
    # flask/gunicorn command without a port binds its framework default
    # (8000/5000) while health checks probe the assigned host port, so
    # append the assigned port/host when none was specified.
    port = int(ctx.host_port or 0)
    # Runs on every install/retry regardless of plan age: $PORT/$HOST are
    # braced in the unit copy and the generated launcher, and
    # Environment=PORT/HOST are pinned to the assigned values (older plans
    # may lack them, leaving ${PORT} to expand empty).
    parts.append(
        placeholder_normalization_shell(
            '"$unit"', port, "deploy/start.sh" if launcher else "") + " && "
        "case \"$exec_bin\" in */*) ;; *) "
        "case \"$exec_resolved\" in /*) "
        "sed -i \"s|^ExecStart=/usr/bin/env $exec_bin |ExecStart=$exec_resolved |\" $unit && "
        "sed -i \"s|^ExecStart=/usr/bin/env $exec_bin\\$|ExecStart=$exec_resolved|\" $unit && "
        "if grep -qE \"^ExecStart=/usr/bin/env( [A-Za-z_][A-Za-z0-9_]*=[^ ]*)+ $exec_bin \" $unit; "
        "then sed -i \"s| $exec_bin | $exec_resolved |\" $unit; fi ;; "
        "esac ;; esac && "
        + (f"exec_line=$(grep -m1 '^ExecStart=' $unit | sed 's/^ExecStart=//') && "
           f"case \"$exec_line\" in *--port*|*'${{PORT}}'*|*--bind*|*' -b '*) ;; "
           f"*uvicorn*|*flask*\\ run*) "
           f"sed -i 's|^ExecStart=.*|& --host 0.0.0.0 --port {port}|' $unit; "
           f"echo 'AI Doctor: start command had no port - pinned to assigned port {port}' ;; "
           f"*gunicorn*) "
           f"sed -i 's|^ExecStart=.*|& --bind 0.0.0.0:{port}|' $unit; "
           f"echo 'AI Doctor: start command had no bind address - pinned to assigned port {port}' ;; "
           f"esac && " if port else "")
        + "grep -m1 '^ExecStart=' $unit"
    )

    # 2. Verify WorkingDirectory exists.
    parts.append(
        "workdir=$(grep -m1 '^WorkingDirectory=' $unit | sed 's/^WorkingDirectory=//') && "
        "if [ -n \"$workdir\" ] && [ ! -d \"$workdir\" ]; then "
        "echo \"LAUNCHFORGE_WORKDIR_MISSING: WorkingDirectory '$workdir' does not exist.\" >&2; exit 1; fi"
    )

    # 3. Verify EnvironmentFile exists (lines prefixed with '-' are optional).
    parts.append(
        # EnvironmentFile is optional in systemd when the path is prefixed
        # with '-'; the runtime env file is generated after unit install
        # (immediately before start), so an optional file legitimately may
        # not exist yet. (The old grep -c '^-' never matched the
        # 'EnvironmentFile=-...' line and silently aborted the step.)
        "envline=$(grep -m1 '^EnvironmentFile=' $unit || true) && "
        "envfile=$(echo \"$envline\" | sed 's/^EnvironmentFile=-//' | sed 's/^EnvironmentFile=//') && "
        "case \"$envline\" in EnvironmentFile=-*) optional_env=1 ;; *) optional_env=0 ;; esac && "
        "if [ \"$optional_env\" -eq 0 ] && [ -n \"$envfile\" ] && [ ! -f \"$envfile\" ]; then "
        "echo \"LAUNCHFORGE_ENVFILE_MISSING: EnvironmentFile '$envfile' does not exist.\" >&2; exit 1; fi"
    )

    # ── Install only after validation passes ────────────────────────────────
    parts.append(
        f"install -m 644 $unit {quote(unit_target)}"
    )
    # User=/Group= were already normalized to the provisioned <=32-char
    # identity on the temp copy above, before validation/install.
    parts.append(f"systemctl daemon-reload")

    # 4. Run systemd-analyze verify for additional diagnostics (non-blocking).
    parts.append(
        f"if command -v systemd-analyze >/dev/null 2>&1; then "
        f"systemd-analyze verify --no-pager {quote(unit_target)} 2>&1 || true; fi"
    )

    parts.append(f"echo 'unit installed and validated: {ctx.service}'")
    return " && ".join(parts)



def _start_service(ctx: StepContext) -> str:
    if not ctx.service:
        raise Skip("The plan assigned no service name.")
    svc = quote(ctx.service)
    unit_file = quote(f"/etc/systemd/system/{ctx.service}.service")
    port = ctx.host_port or ctx.app_port
    launcher = quote(ctx.release + "/deploy/start.sh") if ctx.release else ""
    # Pre-start document-root verification for static/SPA serving:
    # index.html must exist in the real root BEFORE the service starts,
    # so Doctor repairs (or rebuilds) here instead of at health check.
    framework = str(ctx.detection.get("framework") or "").lower()
    start_cmd = str(ctx.detection.get("start_command") or "")
    staticish = bool(ctx.detection.get("static_output_dir")) or "file-server" in start_cmd \
        or framework.startswith(("react", "vue", "angular", "svelte", "static"))
    root_check = ""
    if staticish and ctx.release:
        root_check = (
            "( " + static_root_finder_shell(ctx.release)
            + "echo \"[launchforge] static document root verified before start: $root_rel\"; "
            ") || { echo 'LAUNCHFORGE_STATIC_ROOT_NOT_FOUND: no index.html in the "
            "release before start; AI Doctor will rebuild/repair in this run' >&2; exit 1; }; ")
    return (
        root_check + (
        # Normalize the *installed* unit and generated launcher on every
        # start, not only at install time: a resume/retry that skips
        # INSTALL_SERVICE_UNIT (e.g. resuming from START_SERVICE or
        # VERIFY_HEALTH after a failure) must not restart a unit installed
        # by an older plan/code still carrying an embedded :$PORT. Only
        # LaunchForge-generated files are touched; a missing unit is left
        # for the restart/diagnostics below to classify (unit-not-found).
        f"if [ -f {unit_file} ]; then "
        + placeholder_normalization_shell(unit_file, int(port or 0), launcher)
        + " && systemctl daemon-reload || true; fi; "
        # Enable, then restart: on a retry/redeploy the service may already
        # be running the previous release, and `enable --now` would leave
        # that old code serving. Restart converges to the new unit/release.
        f"systemctl enable {svc} 2>&1 || true; "
        f"systemctl restart {svc} 2>&1 || true; "
        # Poll briefly: a service that is still activating is not a failure,
        # and one that entered the failed state will not recover by waiting.
        f"for attempt in $(seq 1 10); do "
        f"if systemctl is-active {svc} >/dev/null 2>&1; then "
        f"echo '{ctx.service} is active'; exit 0; fi; "
        f"if systemctl is-failed {svc} >/dev/null 2>&1; then break; fi; "
        f"sleep 1; done; "
        # ── Diagnostics before failing ─────────────────────────────────────
        # Everything goes to stdout, journal last: the old version sent the
        # section headers to stderr while the journal went to stdout, so the
        # UI's "last error line" was literally "=== ExecStart ===" and the
        # root cause was hidden. The runner additionally collects structured
        # diagnostics over SSH (app.doctor_tools) and classifies them.
        f"echo '=== SERVICE STATUS ==='; "
        f"systemctl status {svc} --no-pager -l 2>&1 || true; "
        f"echo '=== SERVICE PROPERTIES ==='; "
        f"systemctl show {svc} --no-pager --property=LoadState,ActiveState,SubState,Result,"
        f"ExecMainCode,ExecMainStatus,ExecStart,WorkingDirectory,User,Group 2>&1 || true; "
        f"echo '=== UNIT FILE ==='; "
        f"cat {unit_file} 2>&1 || true; "
        f"grep -m1 '^ExecStart=' {unit_file} 2>&1 || true; "
        + (f"echo '=== PORT {port} ==='; "
           f"(ss -ltnp 2>/dev/null || ss -ltn 2>/dev/null) | grep -E '[:.]{port}\\b' "
           f"|| echo 'nothing is listening on port {port}'; " if port else "")
        + (f"echo '=== WORKING DIRECTORY ==='; ls -la {quote(ctx.release)} 2>&1 | head -n 60; "
           if ctx.release else "")
        + f"echo '=== JOURNAL (last 100 lines) ==='; "
        f"journalctl -u {svc} -n 100 --no-pager 2>&1 || true; "
        f"echo 'LAUNCHFORGE_SERVICE_START_FAILED: {ctx.service} did not become active; "
        f"the journal lines above are the root-cause evidence.' >&2; "
        f"exit 1"
    ))


def _verify_health(ctx: StepContext) -> str:
    """Health verification that adapts to the application, never vice versa.

    Any HTTP answer proves the service is alive. The configured path is
    probed first; on 404/405 the approved candidate list is probed
    (auto-discovery) and the first 2xx/3xx path is reported with
    LAUNCHFORGE_HEALTH_PATH_DISCOVERED so it is persisted for future
    deploys. 401/403 means the app is up behind auth. If every candidate
    answers 4xx while the service stays active, the deployment still
    succeeds with a warning - a missing root/health route is never a
    deployment failure and the user is never told to add one. Only a
    dead/crash-looping service, connection refused after the full
    budget, or persistent 5xx fails (Doctor diagnostics then classify).
    """
    if not ctx.host_port:
        raise Skip("The plan published no host port, so there is no endpoint to probe.")
    base = f"http://127.0.0.1:{ctx.host_port}"
    url = f"{base}{ctx.health_path}"
    candidates = " ".join(quote(path) for path in ctx.health_candidates)
    svc = quote(ctx.service) if ctx.service else ""
    dead_check = (
        f"state=$(systemctl is-active {svc} 2>/dev/null || true); "
        f"sub=$(systemctl show {svc} --no-pager --property=SubState --value 2>/dev/null || true); "
        f"restarts=$(systemctl show {svc} --no-pager --property=NRestarts --value 2>/dev/null || echo 0); "
        f"case \"$state\" in failed|inactive) "
        f"echo \"LAUNCHFORGE_SERVICE_INACTIVE: {ctx.service} is $state after $attempt health "
        f"attempt(s); not waiting out the health budget\"; dead=1; break ;; esac; "
        f"if [ \"$sub\" = auto-restart ] && [ \"${{restarts:-0}}\" -ge 2 ] 2>/dev/null; then "
        f"echo \"LAUNCHFORGE_SERVICE_CRASH_LOOP: {ctx.service} is crash-looping "
        f"(auto-restart, $restarts restarts) after $attempt health attempt(s); "
        f"not waiting out the health budget\"; dead=1; break; fi; "
    ) if svc else ""
    service_active = (
        f"[ \"$(systemctl is-active {svc} 2>/dev/null || true)\" = active ]"
        if svc else "true"
    )
    return (
        f"dead=0; attempt=0; last_code=000; "
        f"probe() {{ c=$(curl -s -m 5 -o /dev/null -w '%{{http_code}}' \"{base}$1\" 2>/dev/null); echo \"${{c:-000}}\"; }}; "
        f"for attempt in $(seq 1 30); do "
        f"code=$(probe {quote(ctx.health_path)}); last_code=$code; "
        f"case \"$code\" in "
        # The live URL is the root: a healthy /api/health with a 500 root
        # is not live (2026-12-28 testing-repo static/index.html missing).
        # Fail with journal evidence so Doctor repairs the root in-run.
        + ((f"2*|3*) root_code=$(probe /); case \"$root_code\" in "
            f"5*) echo \"LAUNCHFORGE_ROOT_5XX: health {ctx.health_path} HTTP $code "
            f"but root / HTTP $root_code; journal evidence drives AI Doctor\"; "
            + (f"journalctl -u {svc} -n 100 --no-pager 2>&1 || true; " if svc else "")
            + f"exit 1 ;; esac; "
            f"echo \"healthy after $attempt attempt(s) on {ctx.health_path} (HTTP $code, root HTTP $root_code)\"; exit 0 ;; ")
           if ctx.health_path != "/" else
           f"2*|3*) echo \"healthy after $attempt attempt(s) on {ctx.health_path} (HTTP $code)\"; exit 0 ;; ")
        + f"401|403) echo \"AI Doctor: application is running and answering HTTP $code on "
        f"{ctx.health_path} (authentication required) - treating as healthy; "
        f"LAUNCHFORGE_HEALTH_PATH_DISCOVERED={ctx.health_path}\"; exit 0 ;; "
        f"404|405) "
        # Auto-discovery: approved read-only probes only.
        f"echo \"AI Doctor fixing: health path {ctx.health_path} answered HTTP $code; "
        f"auto-discovering the application's health endpoint\"; "
        f"found=''; saw_client_error=0; saw_server_error=0; "
        f"for candidate in {candidates}; do "
        f"ccode=$(probe \"$candidate\"); "
        f"case \"$ccode\" in "
        f"2*|3*) found=\"$candidate\"; echo \"AI Doctor verifying: $candidate answered HTTP $ccode\"; break ;; "
        f"401|403) found=\"$candidate\"; echo \"AI Doctor verifying: $candidate answered HTTP $ccode (auth required, app is up)\"; break ;; "
        f"4*) saw_client_error=1 ;; "
        f"5*) saw_server_error=1 ;; "
        f"esac; done; "
        f"if [ -n \"$found\" ]; then "
        f"echo \"healthy after $attempt attempt(s) on $found; "
        f"LAUNCHFORGE_HEALTH_PATH_DISCOVERED=$found\"; exit 0; fi; "
        f"if [ \"$saw_client_error\" = 1 ] && [ \"$saw_server_error\" = 0 ] && {service_active} && [ \"$attempt\" -ge 5 ]; then "
        f"echo \"AI Doctor fixing: application is running but every probed route returned 404 "
        f"(probed: {' '.join(ctx.health_candidates)}); diagnosing serving root/routes. "
        f"LAUNCHFORGE_HEALTH_NO_ROUTE=1\"; "
        f"ls -la {quote(ctx.release)} 2>/dev/null | head -n 40; "
        f"find {quote(ctx.release)} -maxdepth 3 -name index.html 2>/dev/null | head -n 20; "
        f"exit 1; fi ;; "
        f"esac; "
        + dead_check
        + f"sleep 2; done; "
        f"if [ \"$dead\" = 1 ]; then echo 'service died during health check; "
        f"journal evidence below drives the AI Doctor repair'; "
        f"else echo \"no healthy response from {url} after 30 attempts (last HTTP $last_code)\"; fi; "
        f"echo '=== HEALTH PROBE ==='; "
        f"curl -sS -m 5 -i {quote(url)} 2>&1 | head -n 20; "
        f"echo '=== PORT {ctx.host_port} ==='; "
        f"(ss -ltnp 2>/dev/null || ss -ltn 2>/dev/null) | grep -E '[:.]{ctx.host_port}\\b' "
        f"|| echo 'nothing is listening on port {ctx.host_port}'; "
        + (f"echo '=== SERVICE STATUS ==='; systemctl status {svc} --no-pager -l 2>&1 || true; "
           f"echo '=== JOURNAL (last 100 lines) ==='; "
           f"journalctl -u {svc} -n 100 --no-pager 2>&1 || true; " if svc else "")
        + f"exit 1"
    )

def _attach_proxy(ctx: StepContext) -> str:
    # Reconfiguring a reverse proxy this platform does not own could take
    # unrelated sites down, so the config is staged and only a proxy that is
    # already present and managed is reloaded.
    caddy = posixpath.join(ctx.release, "deploy", "Caddyfile")
    nginx = posixpath.join(ctx.release, "deploy", "nginx.conf")
    return (
        f"staged=''; "
        f"if [ -f {quote(caddy)} ] && command -v caddy >/dev/null 2>&1; then "
        f"caddy validate --config {quote(caddy)} --adapter caddyfile || "
        f"{{ echo 'caddy config validation failed; see the error above' >&2; exit 1; }}; "
        f"install -d -m 755 /etc/caddy/conf.d /var/log/caddy && "
        f"chown caddy:caddy /var/log/caddy 2>/dev/null || true; "
        f"install -m 644 {quote(caddy)} /etc/caddy/conf.d/{quote(ctx.slug)}.caddy || "
        f"{{ echo 'could not install the caddy site config' >&2; exit 1; }}; "
        # The distribution Caddyfile does not import conf.d, so a staged
        # site config alone is never loaded (E2E finding). Append the
        # import once - additive only, existing sites untouched - then
        # validate the whole config before reloading anything.
        f"if [ ! -f /etc/caddy/Caddyfile ]; then "
        f"printf 'import conf.d/*.caddy\\n' > /etc/caddy/Caddyfile; "
        f"elif ! grep -q 'conf.d/\\*\\.caddy' /etc/caddy/Caddyfile; then "
        f"printf '\\n# LaunchForge site configs\\nimport conf.d/*.caddy\\n' >> /etc/caddy/Caddyfile; fi; "
        f"caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile || "
        f"{{ echo 'the main caddy config (/etc/caddy/Caddyfile) failed validation; "
        f"the staged site config was left in /etc/caddy/conf.d but caddy was not reloaded' >&2; exit 1; }}; "
        f"staged=caddy; "
        f"elif [ -f {quote(nginx)} ] && command -v nginx >/dev/null 2>&1; then "
        f"install -d -m 755 /etc/nginx/conf.d && install -m 644 {quote(nginx)} "
        f"/etc/nginx/conf.d/{quote(ctx.slug)}.conf || "
        f"{{ echo 'could not install the nginx site config' >&2; exit 1; }}; "
        f"nginx -t || {{ echo 'nginx config test failed; see the emerg line above' >&2; exit 1; }}; "
        f"staged=nginx; fi; "
        f"if [ \"$staged\" = caddy ]; then systemctl reload caddy || systemctl restart caddy; "
        f"elif [ \"$staged\" = nginx ]; then systemctl reload nginx || systemctl restart nginx; "
        f"else echo 'NO_MANAGED_PROXY'; fi"
    )


def _activate_release(ctx: StepContext) -> str:
    if not ctx.current or not ctx.release:
        raise Skip("The plan assigned no current symlink.")
    # Record the outgoing release as the rollback target before swapping:
    # it was health-verified when it was activated, so it is the previous
    # known-good release. Only a different, existing release qualifies.
    previous_marker = posixpath.join(ctx.deployment_path, "shared", "previous-release")
    # Atomic swap: create the new link beside the old one, then rename over it.
    # A pre-existing real directory at the pointer path (not a symlink) would
    # make the rename fail; move it aside once instead of failing activation.
    return (
        f"previous_release=$(readlink -f {quote(ctx.current)} 2>/dev/null || true); "
        f"if [ -n \"$previous_release\" ] && [ \"$previous_release\" != {quote(ctx.release)} ] "
        f"&& [ -d \"$previous_release\" ]; then "
        f"mkdir -p {quote(posixpath.dirname(previous_marker))} && "
        f"printf '%s\\n' \"$previous_release\" > {quote(previous_marker)} && "
        f"echo \"previous known-good release recorded for rollback: $previous_release\"; fi; "
        f"if [ -d {quote(ctx.current)} ] && [ ! -L {quote(ctx.current)} ] && "
        f"[ ! -e {quote(ctx.current + '.pre-launchforge')} ]; then "
        f"mv {quote(ctx.current)} {quote(ctx.current + '.pre-launchforge')} && "
        f"echo 'AI Doctor: existing directory at current pointer moved aside'; fi && "
        f"ln -sfn {quote(ctx.release)} {quote(ctx.current + '.new')} && "
        f"mv -Tf {quote(ctx.current + '.new')} {quote(ctx.current)} && "
        f"readlink -f {quote(ctx.current)}"
    )


def _mark_success(ctx: StepContext) -> str:
    marker = posixpath.join(ctx.deployment_path, "shared", "last-release")
    return (
        f"mkdir -p {quote(posixpath.dirname(marker))} && "
        f"printf '%s\\n' {quote(ctx.release)} > {quote(marker)} && "
        f"echo 'release recorded'"
    )


_COMMANDS: dict[str, Callable[[StepContext], str]] = {
    "CHECK_SERVER": _check_server,
    "CREATE_RELEASE": _create_release,
    "SYNC_SOURCE": _sync_source,
    "GENERATE_ARTIFACTS": _generate_artifacts,
    "VALIDATE_ARTIFACTS": _validate_artifacts,
    "PROVISION_RESOURCES": _provision_resources,
    "BUILD_IMAGE": _build_image,
    "PULL_IMAGES": _pull_images,
    "INSTALL_RUNTIME": _install_runtime,
    "INSTALL_DEPENDENCIES": _install_dependencies,
    "BUILD_APPLICATION": _build_application,
    "VERIFY_BUILD_ARTIFACT": _verify_build_artifact,
    "INSTALL_SERVICE_UNIT": _install_service_unit,
    # Written over SFTP by the environment stage, immediately before startup.
    "GENERATE_RUNTIME_ENV": _generate_runtime_env,
    # Native default. Both container strategies override this below, because the
    # planner reuses one step ID for "start the systemd unit", "start the
    # container", and "bring the compose project up".
    "START_SERVICE": _start_service,
    "VERIFY_HEALTH": _verify_health,
    "ATTACH_PROXY": _attach_proxy,
    "ACTIVATE_RELEASE": _activate_release,
    "MARK_SUCCESS": _mark_success,
}

# Strategy-specific meanings of a shared step ID.
_STRATEGY_OVERRIDES: dict[str, dict[str, Callable[[StepContext], str]]] = {
    "DOCKER": {
        "START_SERVICE": _start_container,
    },
    "DOCKER_COMPOSE": {
        "BUILD_IMAGE": _build_compose,
        "START_SERVICE": _start_compose,
    },
}

# Step IDs that may be skipped when no command is registered for them, because
# an earlier phase retired them. Anything NOT listed here is a required step: if
# the approved plan asks for it and the library has no command, the deployment is
# blocked rather than silently continuing with the step missing.
_OBSOLETE_STEPS: frozenset[str] = frozenset()

# Steps that start or supervise the application service. A container strategy
# must never reach systemd through one of these.
_SERVICE_STARTUP_STEPS = frozenset({"START_SERVICE", "INSTALL_SERVICE_UNIT"})

# Steps whose failure automatically collects approved read-only diagnostics
# (journal, systemctl status/show, unit file, port sockets, working
# directory, app logs) so classification and the UI see the root cause.
_SERVICE_DIAGNOSTIC_STEPS = frozenset({"START_SERVICE", "VERIFY_HEALTH", "INSTALL_SERVICE_UNIT"})

# Steps that hold a shell open long enough that a dropped SSH session would
# otherwise kill the work.
_DETACHED_STEPS = frozenset({
    "BUILD_IMAGE", "PULL_IMAGES", "INSTALL_RUNTIME", "INSTALL_DEPENDENCIES", "BUILD_APPLICATION",
})

# Steps whose duration is governed by the network and by how much a project
# declares, not by anything this platform controls. They run under the install
# timeout policy: no deployment-level deadline by default, but supervised, so a
# genuinely stuck install is resumed and nothing is ever orphaned.
#
# The old behaviour applied a single 900s cap here, which killed correct installs
# on slow mirrors and large lockfiles and reported them as deployment failures.
_INSTALL_STEPS = frozenset({"INSTALL_RUNTIME", "INSTALL_DEPENDENCIES", "PULL_IMAGES"})

# Steps whose output carries per-package install progress worth streaming.
_PROGRESS_STEPS = frozenset({"INSTALL_RUNTIME", "INSTALL_DEPENDENCIES", "PULL_IMAGES", "BUILD_IMAGE"})

# Steps that are safe to re-run verbatim after a transient failure. Anything
# that changes what is live (activation, service start, proxy) is not retried.
_RETRYABLE_STEPS = frozenset({
    "CHECK_SERVER", "CREATE_RELEASE", "PROVISION_RESOURCES", "PULL_IMAGES",
    "INSTALL_RUNTIME", "INSTALL_DEPENDENCIES", "BUILD_IMAGE",
})

# AI Doctor in-run repair bounds: a fixable step failure pauses the step,
# applies an approved remediation and retries the *same* step in the same
# deployment run - it does not end the deployment. Bounded per step and
# across the whole run so a crash-looping app cannot loop forever; only
# unfixable/serious causes (user-code traceback, dependency conflict,
# unknown process on the port, credentials, hardware) stop the run.
_MAX_DOCTOR_ROUNDS_PER_STEP = 8
_MAX_DOCTOR_ROUNDS_PER_RUN = 20

# Transient markers worth one more attempt: network and lock contention only.
_TRANSIENT_MARKERS = (
    "temporary failure in name resolution", "could not resolve host", "connection reset by peer",
    "connection timed out", "network is unreachable", "timeout was reached",
    "could not get lock", "unable to acquire the dpkg frontend lock", "resource temporarily unavailable",
    "tls handshake timeout", "i/o timeout", "503 service unavailable", "429 too many requests",
)


def _is_transient(result: CommandResult) -> bool:
    haystack = result.output.lower()
    return any(marker in haystack for marker in _TRANSIENT_MARKERS)


def _builder_for(step_id: str, strategy: str) -> Callable[[StepContext], str] | None:
    override = _STRATEGY_OVERRIDES.get(strategy, {}).get(step_id)
    return override or _COMMANDS.get(step_id)


class StrategyMismatch(Exception):
    """Raised when a step would start the service the wrong way for this strategy.

    The strategy the user approved decides how the application is started. If a
    container plan somehow resolves a service-startup step to systemd, that is a
    defect, and running it could install a unit for a container that systemd does
    not manage. The run is stopped instead.
    """


def _assert_startup_matches_strategy(step_id: str, strategy: str, command: str) -> None:
    if step_id not in _SERVICE_STARTUP_STEPS or "DOCKER" not in strategy:
        return
    if "systemctl" in command or "/etc/systemd" in command:
        raise StrategyMismatch(
            f"Step '{step_id}' resolved to a systemd command, but this plan was approved for the "
            f"{strategy} strategy. The application must be started through "
            f"{'Docker Compose' if strategy == 'DOCKER_COMPOSE' else 'Docker'}. "
            "The deployment was stopped rather than starting the service the wrong way."
        )


# ── Actionable failure reasons ─────────────────────────────────────────────
# Output markers mapped to the one sentence a user can act on. Ordered: the first
# match wins, so the most specific cause is reported.
_FAILURE_HINTS: tuple[tuple[tuple[str, ...], str], ...] = (
    (("could not create the system group", "could not create the system user",
      "invalid user name", "invalid group name", "useradd:", "groupadd:"),
     "The per-application system user/group could not be created. LaunchForge uses a "
     "shortened identity for long repository names; retrying reuses the identity if it "
     "now exists."),
    (("already bound by another process",),
     "The assigned host port is bound by another process on the server. Stop that process, "
     "or re-plan so a different port is assigned. A port bound by this application's own "
     "service is reused automatically."),
    (("no space left on device", "disk quota exceeded"),
     "The server ran out of disk space. Free space on the deployment filesystem and retry."),
    (("killed", "out of memory", "oom-killed", "cannot allocate memory", "signal 9"),
     "The step was killed for using too much memory. Resize the server or add swap, then retry."),
    (("temporary failure in name resolution", "could not resolve host", "name or service not known"),
     "The server could not resolve a hostname, so packages could not be downloaded. Check its DNS "
     "configuration and retry."),
    (("connection timed out", "network is unreachable", "failed to connect", "no route to host"),
     "The server could not reach the package registry. Check its outbound network access and retry."),
    (("could not get lock", "unable to acquire the dpkg frontend lock", "another app is currently holding"),
     "Another package operation is running on the server. Wait for it to finish, then retry."),
    (("permission denied", "operation not permitted", "eacces"),
     "The deploying account was refused permission. Grant it write access to the deployment path, or "
     "re-bootstrap the server so it has root, then retry."),
    (("address already in use", "port is already allocated", "bind: address already in use"),
     "The published port is already bound on the server. Stop the process using it, or re-plan so a "
     "different port is assigned."),
    (("err_pnpm_outdated_lockfile", "lockfile does not match", "npm ci can only install packages when",
      "your lockfile needs to be updated"),
     "The committed lockfile does not match the manifest. Run the install locally and commit the "
     "updated lockfile."),
    (("no matching distribution found", "could not find a version that satisfies",
      "404 not found - get https://registry.npmjs.org"),
     "A declared dependency does not exist at the version the project pins. Correct the manifest and "
     "commit it."),
    (("resolutionimpossible", "conflicting peer dependency", "eresolve unable to resolve dependency tree"),
     "The declared dependencies cannot be resolved together. Fix the version conflict in the project "
     "and commit it."),
    (("unsupported class file major version", "invalid target release", "class file has wrong version",
      "requires java", "source option", "release version"),
     "The project was built against the wrong Java release. Declare the version in pom.xml or "
     "build.gradle so LaunchForge provisions it."),
    (("syntaxerror", "cannot find module", "modulenotfounderror", "importerror", "ts1", "ts2"),
     "The project's own source failed to compile. Fix the reported file and line, then retry."),
    # ── systemd / service-startup hints (before generic "not found") ────────
    (("launchforge_exec_missing",),
     "Service start command validation failed: the executable does not exist or is not executable. "
     "Known system tools are installed automatically by the AI Doctor; an unknown executable "
     "must be added to the project or the start command corrected."),
    (("launchforge_workdir_missing",),
     "The WorkingDirectory specified by the service unit does not exist on the server."),
    (("launchforge_envfile_missing",),
     "The EnvironmentFile specified by the service unit does not exist on the server."),
    (("203/exec",),
     "systemd could not execute the start command (203/EXEC): the executable is missing or "
     "not executable. The diagnostics name the exact path; known tools are installed "
     "automatically, anything else must be added to the project."),
    (("200/chdir", "failed to change to directory"),
     "systemd could not change into the unit WorkingDirectory (200/CHDIR). The release "
     "directory is missing or the service user cannot traverse it."),
    (("217/user", "failed to determine user credentials"),
     "systemd could not set up the service user (217/USER). The per-application system "
     "user/group is missing; LaunchForge recreates it automatically on retry."),
    (("226/namespace", "failed to set up mount namespacing"),
     "systemd could not set up the mount namespace (226/NAMESPACE). A service directory is "
     "missing or not owned by the service user."),
    (("could not be found", "unit not found", "not loaded"),
     "The systemd unit failed to start because it is not installed/loaded on the server. "
     "LaunchForge reinstalls the generated unit automatically; see the journal diagnostics."),
    (("start request repeated too quickly", "start-limit-hit"),
     "systemd refused to restart the service after repeated crashes (start-limit-hit). "
     "Fix the crash in the journal excerpt, then retry."),
    (("no module named",),
     "The application crashed with ModuleNotFoundError. Declared dependencies are "
     "reinstalled automatically; if the module is still missing, add its package to "
     "requirements.txt and commit it."),
    (("cannot find module",),
     "The application crashed with 'Cannot find module'. Declared dependencies are "
     "reinstalled automatically; a missing relative file must be committed to the repository."),
    (("exec format error",),
     "Exec format error: the launcher has CRLF line endings or the binary was built for a "
     "different CPU architecture."),
    (("failed with result 'exit-code'", "entered failed state"),
     "The systemd service failed to start. The root cause is in the journal excerpt in "
     "the diagnostics, not the exit code."),
    (("main process exited, code=", "process exited with status"),
     "The application process started by systemd exited. The journal excerpt in the "
     "diagnostics contains its exact error output."),
    (("command not found",),
     "A command the build/start needs is not installed on the server. Known system tools "
     "are installed automatically; declare the runtime in the repository or add the tool."),
)


_HEADER_OR_CONFIG = re.compile(
    r"^(=+\s.*\s=+|(ExecStart|WorkingDirectory|Environment|User|Group|Restart|"
    r"Description|After|Wants|Type|EnvironmentFile)=)")


def _last_output_line(result: CommandResult) -> str:
    """The most specific line the failing command printed, for the UI.

    Section headers (``=== JOURNAL ===``) and unit-file config lines are
    never the reason a step failed; returning one hid the root cause.
    """
    for text in (result.stderr, result.stdout):
        # A meaningful error line (npm ERR!/pip ERROR/OOM) wins; resource
        # snapshot rows, heartbeats and [launchforge] notices never do.
        exact = meaningful_error_line(text or "")
        if exact:
            return exact
        lines = [line.strip() for line in (text or "").splitlines()
                 if line.strip() and not _HEADER_OR_CONFIG.match(line.strip())
                 and not line.strip().startswith("[launchforge]")]
        # Drop snapshot-looking rows via the same evidence filter: if the
        # only lines left are context, there is no exact error to show.
        lines = [line for line in lines if is_evidence_line(line)]
        if lines:
            return lines[-1][:300]
    return ""


def _failure_note(title: str, result: CommandResult) -> str:
    if result.cancelled:
        return (
            "The deployment was cancelled while this step was running; the remote process "
            "was stopped."
        )
    reason = _last_output_line(result)
    if reason:
        return f"{title} failed (exit code {result.exit_code}): {reason}"
    return f"{title} failed with exit code {result.exit_code} and no error output."


def _actionable_reason(step_id: str, result: CommandResult) -> str:
    """One sentence naming what to change, derived from the real failure output."""
    if result.cancelled:
        return "The deployment was cancelled, and the remote process was stopped."
    haystack = f"{result.stdout}\n{result.stderr}".lower()
    for markers, hint in _FAILURE_HINTS:
        if any(marker in haystack for marker in markers):
            return hint
    if result.stalled:
        return (
            "The step stopped producing output and could not be resumed. Check the server's network "
            "access to its package registry, then retry."
        )
    if step_id == "VERIFY_HEALTH":
        return (
            "The application started but never answered its health check. The diagnosis below names "
            "the most likely cause."
        )
    reason = _last_output_line(result)
    if reason:
        return f"The step failed: {reason} Fix the reported error and retry."
    return (
        f"The step failed with exit code {result.exit_code} and no error output. The command "
        "is recorded above; retry, and check the server logs if it persists."
    )


def _effective_timeout(step_id: str, declared: int, settings) -> int:
    """The timeout actually enforced for one step.

    An install step is governed by ``DEPLOYMENT_INSTALL_TIMEOUT_SECONDS``, which is
    ``0`` by default and means *no deployment-level deadline*. Everything else keeps
    the timeout its plan step declared.
    """
    if step_id in _INSTALL_STEPS:
        return max(0, int(settings.deployment_install_timeout_seconds))
    return max(1, declared)


def run_plan(
    session: Session,
    plan: dict[str, Any],
    transfer: dict[str, Any] | None = None,
    on_event: Callable[[str, str, dict], None] | None = None,
    env_writer: Callable[[Session, StepContext], StepResult] | None = None,
    cancelled: Callable[[], bool] | None = None,
    start_from: str | None = None,
) -> ExecutionReport:
    """Execute every step of the approved plan in order.

    Stops at the first blocking failure and reports which step failed, its exact
    command, its real exit code and its output. Steps already satisfied by an
    earlier stage are recorded as SKIPPED with the reason.

    ``env_writer`` generates the runtime environment file. It is a callback rather
    than a command because environment values must never appear in a command line.
    ``cancelled`` is polled while a long step runs; a cancelled step has its remote
    process group killed rather than being left to finish unobserved.
    """
    settings = get_settings()
    ctx = StepContext(plan, transfer)
    steps = [s for s in (plan.get("steps") or []) if isinstance(s, dict)]
    report = ExecutionReport(
        ssh_user=session.user, host_key_fingerprint=session.host_key_fingerprint,
        total_steps=len(steps),
    )
    notify = on_event or (lambda *_: None)
    # Runtime versions accumulate across steps: the provisioning step discovers
    # them and every later step reports the toolchain it actually ran against.
    versions: dict[str, str] = {}
    # Overall AI Doctor repair budget for this run (per-step bound is
    # _MAX_DOCTOR_ROUNDS_PER_STEP); shared across steps via nonlocal.
    doctor_rounds_total = 0

    def finish(result: StepResult, step: dict) -> ExecutionReport | None:
        """Record one step's contract, and stop the run when it failed."""
        result.detected_runtime_version = dict(versions)
        report.steps.append(result)
        notify("step.end", result.step_id, result.model_dump(mode="json"))
        if result.outcome is not StepOutcome.FAILED:
            report.completed_steps += 1
            return None
        report.outcome = CheckOutcome.FAIL
        report.failed_step_id = result.step_id
        report.detected_runtime_version = dict(versions)
        report.diagnostics = result.diagnostics
        rollback = str(step.get("rollback") or "").strip()
        marker = ""
        if result.diagnostics and any(
                "LAUNCHFORGE_RELEASE_MISSING" in str(fix.get("detail") or "")
                for fix in result.diagnostics.tried_fixes):
            marker = "LAUNCHFORGE_RELEASE_MISSING"
        report.error = " ".join(part for part in (
            f"Step '{result.title}' failed: {result.note}",
            result.actionable_failure_reason,
            marker,
            f"Documented rollback: {rollback}" if rollback else "",
        ) if part).strip()
        return report

    for step in steps:
        step_id = str(step.get("id") or "")
        title = str(step.get("title") or step_id)
        declared_timeout = int(step.get("timeout_seconds") or 60)
        timeout = _effective_timeout(step_id, declared_timeout, settings)
        risk = str(step.get("risk") or "LOW")
        builder = _builder_for(step_id, ctx.strategy)

        if cancelled is not None and cancelled():
            result = StepResult(
                step_id=step_id, title=title, outcome=StepOutcome.FAILED, risk=risk,
                cancelled=True, note="The deployment was cancelled before this step started.",
                actionable_failure_reason="The deployment was cancelled. Start a new run when ready.",
            )
            return finish(result, step) or report

        # Step-level resume: skip steps before the target step (spec requirement #8).
        if start_from and step_id != start_from:
            result = StepResult(
                step_id=step_id, title=title, outcome=StepOutcome.SKIPPED, risk=risk,
                note=f"Step skipped: resuming from step '{start_from}'.",
            )
            finish(result, step)
            continue
        # Once we reach the target step, clear start_from so subsequent steps run normally.
        if start_from and step_id == start_from:
            start_from = None

        # The runtime environment file is written over SFTP, never as a command,
        # so its values cannot reach a command line or this platform's audit log.
        if step_id == "GENERATE_RUNTIME_ENV" and env_writer is not None:
            notify("step.start", step_id, {
                "title": title, "timeout_seconds": timeout, "risk": risk, "detached": False,
            })
            try:
                result = env_writer(session, ctx)
            except Exception as exc:  # A writer failure must still be auditable.
                logger.exception("The runtime environment file could not be written")
                result = StepResult(
                    step_id=step_id, title=title, outcome=StepOutcome.FAILED, risk=risk,
                    note=f"The runtime environment file could not be written: {exc}",
                    actionable_failure_reason=(
                        "The runtime environment file could not be written to the server. Confirm the "
                        "deployment account can write to the shared directory, then retry."
                    ),
                )
            stopped = finish(result, step)
            if stopped is not None:
                return stopped
            continue

        if builder is None:
            if step_id in _OBSOLETE_STEPS:
                result = StepResult(
                    step_id=step_id, title=title, outcome=StepOutcome.SKIPPED, risk=risk,
                    note="This step is obsolete and is no longer part of the deployment library.",
                )
                finish(result, step)
                continue
            # A required step with no implementation cannot be skipped: doing so
            # would deploy a plan the user never approved.
            note = (
                f"No command is registered for required step '{step_id}'. The deployment was stopped "
                "instead of running an approved plan with a step missing."
            )
            result = StepResult(
                step_id=step_id, title=title, outcome=StepOutcome.FAILED, risk=risk, note=note,
                actionable_failure_reason=(
                    "This plan asks for a step this version of LaunchForge cannot run. Re-plan the "
                    "deployment so the plan matches the current step library."
                ),
            )
            return finish(result, step) or report

        try:
            command = builder(ctx)
            _assert_startup_matches_strategy(step_id, ctx.strategy, command)
        except Skip as skip:
            result = StepResult(
                step_id=step_id, title=title, outcome=StepOutcome.SKIPPED, risk=risk, note=skip.reason,
            )
            finish(result, step)
            continue
        except StrategyMismatch as mismatch:
            result = StepResult(
                step_id=step_id, title=title, outcome=StepOutcome.FAILED, risk=risk, note=str(mismatch),
                actionable_failure_reason=(
                    "The plan and the approved strategy disagree about how to start the application. "
                    "Re-plan the deployment with the strategy you intend to use."
                ),
            )
            return finish(result, step) or report

        detached = step_id in _DETACHED_STEPS
        max_attempts = settings.execution_step_retry_attempts if step_id in _RETRYABLE_STEPS else 1
        notify("step.start", step_id, {
            "title": title, "timeout_seconds": timeout, "declared_timeout_seconds": declared_timeout,
            "risk": risk, "detached": detached, "command": command,
            # 0 is not "instant": it is this platform's way of saying the step has
            # no deployment-level deadline at all.
            "unbounded": timeout == 0,
        })

        attempt, outcome = 0, None
        remediation_rounds = 0
        tried_remediations: set[str] = set()
        tried_fixes: list[dict] = []

        def attempt_doctor_repair(step_output: str, sections: dict) -> bool:
            """Pause this step, diagnose from evidence, apply one approved
            remediation. Returns True when the caller must retry the same
            step (fix applied, or fix failed and the fresh failure must be
            re-classified for the next bounded round); False when the
            cause is unfixable/serious or the repair budget is exhausted,
            so the step fails with its diagnostics panel."""
            nonlocal remediation_rounds, doctor_rounds_total
            if (remediation_rounds >= _MAX_DOCTOR_ROUNDS_PER_STEP
                    or doctor_rounds_total >= _MAX_DOCTOR_ROUNDS_PER_RUN):
                return False
            # General Doctor loop: structured evidence -> ranked hypotheses
            # (deterministic analyzers + knowledge-base learning) -> one
            # approved fix -> verify by retrying this step -> re-diagnose
            # with fresh evidence. See app/doctor_loop.py.
            evidence = Evidence(step_id=step_id, step_output=step_output,
                                sections=sections)
            hypotheses = rank_hypotheses(evidence, plan, load_knowledge())
            # Escalation discipline: try every ranked strategy (primary +
            # fallback chains), not only the single best hypothesis.
            diagnosis = None
            for hyp in hypotheses:
                cand = hyp.diagnosis
                if not cand.remediation_id:
                    continue
                cand_sig = f"{cand.remediation_id}:{sorted(cand.params.items())}"
                # No-progress detection: same remediation applied twice
                # without the step passing is banned for this run (the
                # screenshot looped REPAIR_CADDY_CONFIG 3x); Doctor must
                # move to the next hypothesis instead.
                same_id_tried = sum(
                    1 for fix in tried_fixes
                    if fix.get("remediation_id") == cand.remediation_id)
                # A fix may be retried after a DIFFERENT intervening
                # strategy changed the state (static-root -> build ->
                # static-root); identical consecutive repeats stay banned.
                intervening = bool(tried_fixes) and tried_fixes[-1].get(
                    "remediation_id") != cand.remediation_id
                if same_id_tried < 2 and (
                        cand_sig not in tried_remediations or intervening):
                    diagnosis = cand
                    break
            evidence_lines = [ln.strip()[:200] for ln in evidence.text.splitlines()
                              if any(k in ln.lower() for k in
                                     ("error", "not found", "failed", "missing", "cannot"))][-3:]
            notify("doctor.diagnosing", step_id, {
                "message": (
                    f"AI Doctor diagnosing '{title}': "
                    + (f"found {diagnosis.root_cause or diagnosis.classification} "
                       f"(confidence {int(diagnosis.confidence * 100)}%); "
                       f"attempt {remediation_rounds + 1} of {_MAX_DOCTOR_ROUNDS_PER_STEP}."
                       if diagnosis else
                       "no approved fix matches the evidence; gathering the exact cause.")),
                "classification": diagnosis.classification if diagnosis else "UNKNOWN",
                "confidence": diagnosis.confidence if diagnosis else 0,
                "root_cause": diagnosis.root_cause if diagnosis else "",
                "evidence_lines": evidence_lines,
                "hypotheses": [{"remediation_id": h.diagnosis.remediation_id,
                                "score": h.score, "source": h.source}
                               for h in hypotheses],
                "attempt": remediation_rounds + 1,
                "max_attempts": _MAX_DOCTOR_ROUNDS_PER_STEP,
                "tried_fixes": list(tried_fixes),
            })
            if not diagnosis or not diagnosis.remediation_id:
                # User-code traceback, dependency conflict, unknown process
                # on the port, missing credentials, unknown cause: stop
                # with the exact next action; never mutate, never kill.
                if tried_fixes:
                    notify("doctor.escalated", step_id, {
                        "message": (f"AI Doctor escalated '{title}' after "
                                    f"{len(tried_fixes)} approved strateg"
                                    f"{'y' if len(tried_fixes) == 1 else 'ies'}; "
                                    "see the report for each fix tried and its result."),
                        "tried_fixes": list(tried_fixes),
                        "evidence_lines": evidence_lines,
                        "attempt": remediation_rounds,
                        "max_attempts": _MAX_DOCTOR_ROUNDS_PER_STEP,
                    })
                return False
            signature = (f"{diagnosis.remediation_id}:"
                         f"{sorted(diagnosis.params.items())}")
            try:
                spec, params = validate_request(diagnosis.request())
            except PolicyViolation as violation:
                tried_fixes.append({
                    "remediation_id": diagnosis.remediation_id,
                    "classification": diagnosis.classification,
                    "result": "REFUSED", "detail": str(violation)[:500],
                })
                notify("doctor.audit", step_id, {
                    "message": f"AI Doctor remediation refused by strict policy: {violation}",
                    "classification": diagnosis.classification,
                })
                return False
            tried_remediations.add(signature)
            remediation_rounds += 1
            doctor_rounds_total += 1
            fixing = {
                "message": (
                    f"AI Doctor fixing: {diagnosis.root_cause or diagnosis.classification} "
                    f"Applying approved fix {spec.id} "
                    f"(round {remediation_rounds} of {_MAX_DOCTOR_ROUNDS_PER_STEP} "
                    f"for this step), then retrying the step in the same run."
                ),
                "remediation_id": spec.id, "params": params,
                "classification": diagnosis.classification,
                "signature": diagnosis.signature,
                "root_cause": diagnosis.root_cause,
                "round": remediation_rounds,
                "max_rounds": _MAX_DOCTOR_ROUNDS_PER_STEP,
                "attempt": remediation_rounds,
                "max_attempts": _MAX_DOCTOR_ROUNDS_PER_STEP,
                "confidence": diagnosis.confidence,
                "evidence_lines": evidence_lines,
                "tried_fixes": list(tried_fixes),
            }
            notify("doctor.fixing", step_id, fixing)
            # Legacy event name the dashboard already renders.
            notify("step.remediation", step_id, fixing)
            try:
                fix_result = session.run(
                    render_command(spec, params, plan),
                    timeout=settings.execution_remediation_timeout_seconds,
                )
                fix_ok = bool(fix_result.ok)
                # Full repair output is evidence: why a repair failed
                # (candidate roots, validate error, probe result) must
                # reach the diagnostics panel, not vanish.
                fix_detail = ((fix_result.stdout or "") + "\n"
                              + (fix_result.stderr or "")).strip()[-2000:]
            except Exception as exc:  # transport drop etc.
                fix_ok, fix_detail = False, str(exc)
            # A fix command exiting 0 is not proof: it is APPLIED until
            # its postcondition marker printed or the retried step passes
            # (then upgraded to FIXED). Screenshot bug: REPAIR_CADDY_CONFIG
            # showed FIXED while health still failed.
            verified = fix_ok and "LAUNCHFORGE_FIX_VERIFIED" in (
                (fix_result.stdout or "") + (fix_result.stderr or "")) \
                if 'fix_result' in locals() else False
            if step_id == "VERIFY_HEALTH":
                # Health-step fixes are FIXED only when the retried
                # health probe passes (upgraded on step success), never
                # on a config-validate marker alone.
                verified = False
            tried_fixes.append({
                "remediation_id": spec.id,
                "classification": diagnosis.classification,
                "result": "FIXED" if verified else ("APPLIED" if fix_ok else "FAILED"),
                "detail": fix_detail,
                "signature": diagnosis.signature or evidence.fingerprint(),
            })
            if not fix_ok:
                record_outcome(diagnosis.signature or evidence.fingerprint(),
                               spec.id, success=False,
                               classification=diagnosis.classification)
            notify("doctor.audit", step_id, {
                "message": (
                    f"AI Doctor fix {spec.id} "
                    f"{'succeeded; retrying the step.' if fix_ok else 'failed: ' + fix_detail}"),
                **audit_entry(
                    spec, params, classification=diagnosis.classification,
                    confidence=diagnosis.confidence,
                    result="FIXED" if verified else ("APPLIED" if fix_ok else "FAILED")),
            })
            if fix_ok:
                notify("doctor.verifying", step_id, {
                    "message": (
                        f"AI Doctor verifying: fix {spec.id} applied; "
                        f"retrying '{title}' to verify in the same run."),
                    "remediation_id": spec.id,
                    "classification": diagnosis.classification,
                    "round": remediation_rounds,
                    "max_rounds": _MAX_DOCTOR_ROUNDS_PER_STEP,
                    "attempt": remediation_rounds,
                    "max_attempts": _MAX_DOCTOR_ROUNDS_PER_STEP,
                    "root_cause": diagnosis.root_cause,
                    "confidence": diagnosis.confidence,
                })
            # Retry the same step either way: on success it verifies the
            # fix; on failure its fresh evidence is re-classified (the
            # tried signature cannot repeat) for the next bounded round
            # instead of ending the deployment at the first failed fix.
            return True

        while True:
            attempt += 1
            reporter = InstallProgressReporter() if step_id in _PROGRESS_STEPS else None

            def stream(chunk: str, _reporter=reporter, _step_id=step_id) -> None:
                """Turn new install output into per-package progress events."""
                if _reporter is None:
                    return
                for event in _reporter.feed(chunk):
                    notify("install.progress", _step_id, {
                        "message": event.describe(), **event.to_dict(),
                    })

            try:
                if detached:
                    command_result = session.run_detached(
                        command, timeout=timeout, work_dir=ctx.release or "/tmp",
                        tag=step_id.lower(), poll_seconds=settings.execution_progress_poll_seconds,
                        on_progress=stream,
                        stall_seconds=settings.execution_install_stall_seconds,
                        resume_attempts=settings.execution_install_resume_attempts,
                        cancelled=cancelled,
                    )
                    if reporter is not None:
                        for event in reporter.flush():
                            notify("install.progress", step_id, {
                                "message": event.describe(), **event.to_dict(),
                            })
                else:
                    command_result = session.run(command, timeout=max(1, timeout))
            except CommandTimeout as exc:
                sections = collect_step_diagnostics(session, plan, step_id)
                diagnostics = build_step_diagnostics(
                    plan, step_id, f"{exc}\nstep timed out after {timeout}s",
                    sections, tried_fixes)
                if diagnostics["classification"] == "UNKNOWN":
                    diagnostics["classification"] = "TIMEOUT"
                    diagnostics["signature"] = "step-timeout"
                    diagnostics["root_cause"] = (
                        f"The step was stopped after {timeout}s without finishing.")
                    diagnostics["next_action"] = (
                        "Check the journal excerpt for where it hung; raise the step "
                        "timeout only if the work was genuinely progressing, then retry.")
                notify("step.diagnostics", step_id, {
                    "message": f"{title} diagnostics: {diagnostics['root_cause']} "
                               f"Next: {diagnostics['next_action']}",
                    "diagnostics": diagnostics,
                    "root_cause": diagnostics["root_cause"],
                    "classification": diagnostics["classification"],
                    "next_action": diagnostics["next_action"],
                })
                # A timeout is a step failure like any other: if the
                # collected evidence classifies as fixable (e.g. the unit
                # carries an unexpanded $PORT and the health step timed
                # out waiting on a dead service), repair and retry the
                # same step instead of ending the deployment.
                if attempt_doctor_repair(
                        f"{exc}\nstep timed out after {timeout}s", sections):
                    continue
                outcome = StepResult(
                    step_id=step_id, title=title, outcome=StepOutcome.FAILED, risk=risk,
                    command=command, attempts=attempt, detached=detached,
                    note=f"{title} failed: {diagnostics['root_cause']}",
                    output=truncate_output(str(exc)),
                    actionable_failure_reason=diagnostics["next_action"],
                    diagnostics=StepDiagnostics(**diagnostics),
                )
                break

            # Every runtime the provisioning step verified is recorded here, so a
            # later build failure can always be traced to the exact toolchain.
            reported = parse_reported_versions(command_result.stdout)
            if reported:
                versions.update(reported)
                notify("runtime.version", step_id, {"versions": reported})

            progress_summary = reporter.describe() if reporter is not None else ""
            base = {
                "step_id": step_id, "title": title, "risk": risk, "command": command,
                "exit_code": command_result.exit_code, "attempts": attempt,
                "detached": detached, "resumed": command_result.resumed,
                "cancelled": command_result.cancelled, "stalled": command_result.stalled,
                "started_at": command_result.started_at,
                "duration_seconds": command_result.duration_seconds,
                "output": command_result.output,
                "stdout": truncate_output(command_result.stdout),
                "stderr": truncate_output(command_result.stderr),
                "signal": command_result.signal,
            }

            # ATTACH_PROXY reports a missing managed proxy in-band rather than
            # reconfiguring a proxy this platform does not control.
            if step_id == "ATTACH_PROXY" and "NO_MANAGED_PROXY" in command_result.stdout:
                outcome = StepResult(**base, outcome=StepOutcome.SKIPPED, note=(
                    "No platform-managed reverse proxy (caddy or nginx) is installed on this server, so "
                    f"no proxy configuration was changed. The application is reachable on host port "
                    f"{ctx.host_port}."
                ))
                break
            if command_result.ok:
                if remediation_rounds:
                    # Verified: the step passed after Doctor fixes. Learn
                    # signature -> fix so it is tried first next time.
                    for fix in tried_fixes:
                        if fix.get("result") == "APPLIED":
                            fix["result"] = "FIXED"  # step retry verified it
                        if fix.get("result") == "FIXED":
                            record_outcome(str(fix.get("signature") or ""),
                                           str(fix.get("remediation_id") or ""),
                                           success=True,
                                           classification=str(fix.get("classification") or ""))
                    notify("doctor.fixed", step_id, {
                        "message": (
                            f"AI Doctor fixed '{title}' in {remediation_rounds} "
                            f"repair round(s); the step verified and the "
                            f"deployment continues in the same run."),
                        "rounds": remediation_rounds,
                        "tried_fixes": list(tried_fixes),
                    })
                note = progress_summary and f"Installed {progress_summary}."
                if step_id == "VERIFY_HEALTH":
                    discovered = re.search(
                        r"LAUNCHFORGE_HEALTH_PATH_DISCOVERED=(/[A-Za-z0-9._/-]*)",
                        command_result.stdout or "")
                    if discovered:
                        # Persist into the plan resources; the pipeline
                        # writes the plan back to the database so future
                        # deploys probe the discovered endpoint first.
                        resources = plan.setdefault("resources", {})
                        if isinstance(resources, dict):
                            resources["verified_path"] = discovered.group(1)
                            resources["health_check_path"] = discovered.group(1)
                            candidates = resources.get("health_candidates")
                            merged = [discovered.group(1)] + [
                                c for c in (candidates if isinstance(candidates, list) else [])
                                if c != discovered.group(1)]
                            resources["health_candidates"] = merged
                        note = (f"Application healthy on auto-discovered health "
                                f"endpoint {discovered.group(1)} (saved for future deploys).")
                        notify("doctor.fixed", step_id, {
                            "message": (
                                f"AI Doctor fixed 'Verify application health': "
                                f"auto-discovered health endpoint {discovered.group(1)}; "
                                "the deployment continues in the same run."),
                            "health_path": discovered.group(1),
                        })
                    elif "healthy after" in (command_result.stdout or ""):
                        resources = plan.setdefault("resources", {})
                        if isinstance(resources, dict) and not resources.get("verified_path"):
                            resources["verified_path"] = ctx.health_path
                        note = f"Application healthy on {ctx.health_path} (verified working URL path). "
                outcome = StepResult(**base, outcome=StepOutcome.SUCCEEDED, note=note or "")
                break
            if (
                attempt < max_attempts
                and not command_result.cancelled
                and _is_transient(command_result)
            ):
                notify("step.retry", step_id, {
                    "attempt": attempt, "reason": "a transient error was detected",
                    "exit_code": command_result.exit_code,
                })
                continue
            # ── Diagnostics + AI Doctor remediation ────────────────────────
            # On a service start/health failure, automatically collect the
            # approved read-only diagnostics (journal -n 100, systemctl
            # status/show, unit file, port sockets, working directory, app
            # logs) and classify from that evidence: the journal root cause
            # drives the approved fix, and the structured diagnostics are
            # surfaced in the step result/events for the dashboard. Bounded:
            # max 3 remediation rounds per step (8 per run), each distinct
            # fix once, retrying the same step in the same run. User-code
            # causes get their exact next action and are never mutated;
            # unknown processes are never killed.
            sections: dict = {}
            diagnostics: dict | None = None
            if not command_result.cancelled:
                sections = collect_step_diagnostics(
                    session, plan, step_id,
                    log_path=getattr(command_result, "log_path", "") or "")
                step_output = f"{command_result.stdout}\n{command_result.stderr}"
                diagnostics = build_step_diagnostics(
                    plan, step_id, step_output, sections, tried_fixes)
                notify("step.diagnostics", step_id, {
                    "message": (
                        f"{title} diagnostics: {diagnostics['root_cause']} "
                        f"Next: {diagnostics['next_action']}"),
                    "diagnostics": diagnostics,
                    "root_cause": diagnostics["root_cause"],
                    "classification": diagnostics["classification"],
                    "signature": diagnostics["signature"],
                    "next_action": diagnostics["next_action"],
                    "exit_code": command_result.exit_code,
                })
                if attempt_doctor_repair(step_output, sections):
                    continue
                # Rebuild with the fixes actually tried, so next_action is
                # the exact manual action once approved fixes are exhausted.
                diagnostics = build_step_diagnostics(
                    plan, step_id, step_output, sections, tried_fixes)
            if diagnostics is not None:
                # Exact error: a meaningful error line (npm ERR!/pip
                # ERROR/OOM-killed) or the explicit empty-log statement
                # from diagnostics — never a resource-snapshot row.
                exact = meaningful_error_line(
                    "\n".join(diagnostics["root_cause_lines"]))
                if not exact and diagnostics["root_cause_lines"]:
                    exact = diagnostics["root_cause_lines"][-1]
                note = (f"{title} failed (exit code {command_result.exit_code}): "
                        f"{diagnostics['root_cause']}")
                if exact and exact not in note:
                    note = f"{note} Exact error: {exact[:300]}"
                outcome = StepResult(
                    **base, outcome=StepOutcome.FAILED,
                    note=note,
                    actionable_failure_reason=diagnostics["next_action"],
                    diagnostics=StepDiagnostics(**diagnostics),
                )
            else:
                outcome = StepResult(
                    **base, outcome=StepOutcome.FAILED,
                    note=_failure_note(title, command_result),
                    actionable_failure_reason=_actionable_reason(step_id, command_result),
                )
            break

        assert outcome is not None
        if step_id == "ATTACH_PROXY" and outcome.outcome is StepOutcome.FAILED:
            # Relentless rule: the proxy is optional routing. If every
            # Doctor strategy failed but the app already verified healthy
            # on its direct port, deployment succeeds with the direct
            # IP:port live link instead of dying on proxy config.
            outcome = StepResult(
                **{**base, "exit_code": outcome.exit_code},
                outcome=StepOutcome.SKIPPED,
                note=("Reverse proxy could not be attached after AI Doctor "
                      "repair strategies; application remains live and "
                      f"health-verified on direct host port {ctx.host_port}."),
                diagnostics=outcome.diagnostics)
        stopped = finish(outcome, step)
        if stopped is not None:
            return stopped

    report.outcome = CheckOutcome.PASS
    report.detected_runtime_version = dict(versions)
    return report
