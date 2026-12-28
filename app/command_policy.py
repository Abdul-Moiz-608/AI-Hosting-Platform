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

The deterministic classifier (:func:`classify_failure`) is the Doctor's
known-signature knowledge base.  It maps log/journal signatures - systemd
203/EXEC, 200/CHDIR, 217/USER, 226/NAMESPACE, port conflicts, missing
modules, caddy config errors, OOM, disk full, DNS, TLS, missing env vars,
exec-format errors, missing units, health timeouts - to an approved
remediation ID, or, for application-code crashes, to the exact user action
with the application's own error lines.  User code is never mutated and
unknown processes are never killed.

Failure taxonomy (every class maps to an approved remediation or to an
exact user action; nothing falls through to a generic restart when a
specific signature is present):

===============================  ==========================================
class                            handling
===============================  ==========================================
entrypoint (ASGI/WSGI/Flask/     REPAIR_ENTRYPOINT: rescan the release
  Node import target wrong)      tree, regenerate launcher + unit
missing module/package           INSTALL_PYTHON_PACKAGE (allowlisted
                                 import->distribution map), else reinstall
                                 declared Python/Node dependencies
missing env var                  ENVIRONMENT/USER: exact variable named
                                 (DATABASE_URL/REDIS_URL included)
port conflict / wrong port       own service restart / placeholder
                                 normalization; unknown holder = user action
permission                       REPAIR_PERMISSIONS / REPAIR_LAUNCHER
syntax / config parse            USER with exact file+line; a parse error
                                 in a LaunchForge-generated config is
                                 LAUNCHFORGE-owned (regenerate/redeploy)
database / cache connection      USER exact action (missing URL env is
                                 ENVIRONMENT; local refused/auth/missing
                                 database are distinguished)
build / dependency install       REPAIR_DEPENDENCY_INSTALL modes, build
                                 toolchain install, registry retry
runtime version                  INSTALL_SYSTEM_TOOL (node/python) or
                                 exact declared-version action
memory / disk                    ADD_SWAP / CLEAN_DISK
network / DNS / TLS              REPAIR_DNS, WAIT_AND_RETRY, exact TLS
                                 certificate action
proxy (caddy/nginx)              REPAIR_CADDY_CONFIG / REPAIR_NGINX_CONFIG
                                 / RELOAD_PROXY
systemd unit/identity/chdir      REINSTALL_SERVICE_UNIT, RESET_FAILED_
                                 SERVICE, REPAIR_SERVICE_IDENTITY,
                                 REPAIR_WORKING_DIRECTORY
file-not-found                   generated file -> its repair; user file
                                 -> USER exact path
case-sensitive paths             REPAIR_ENTRYPOINT (import/entry case
                                 mismatch), else exact case fix
CRLF / shebang (bad interpreter) REPAIR_LAUNCHER (strip CRLF, +x)
native deps (shared libraries)   exact system-library action (never a
                                 guessed pip install)
health route / timeout           static-root repair, health auto-discovery
                                 wait, placeholder normalization
===============================  ==========================================
"""
from __future__ import annotations

import posixpath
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
    "make": "tool_build",
    "gcc": "tool_build",
    "g++": "tool_build",
    "pnpm": "pkgmgr_pnpm", "yarn": "pkgmgr_yarn", "bun": "pkgmgr_bun",
    "corepack": "pkgmgr_corepack", "poetry": "pkgmgr_poetry",
    "pipenv": "pkgmgr_pipenv", "uv": "pkgmgr_uv",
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
    # param name -> validator kind:
    # tool | path | optional_path | service | user | slug | port |
    # install_mode | package (allowlisted Python distribution)
    params: dict[str, str] = field(default_factory=dict)
    builder: Callable[[dict[str, Any], dict[str, Any]], str] | None = None


def _ensure_package_manager(params: dict[str, Any], plan: dict[str, Any]) -> str:
    try:
        from .package_managers import ensure_manager_command
    except ImportError:
        from package_managers import ensure_manager_command
    return ensure_manager_command(params["manager"])


def _install_tool_command(params: dict[str, Any], plan: dict[str, Any]) -> str:
    # Deferred import: capability_remediation owns the fixed package sets.
    try:
        from .capability_remediation import install_capability_command
    except ImportError:
        from capability_remediation import install_capability_command
    tool = params["tool"]
    return install_capability_command([KNOWN_SYSTEM_TOOLS[tool]], plan)



def _traversal_paths(deployment_path: str, release: str = "") -> str:
    """Deployment-tree ancestors that must be world-traversable (755).

    Root-created directories under a restrictive umask (027) land as
    750 root:root; the per-app service user then cannot chdir into its
    release (systemd 200/CHDIR). Contents/env files keep their modes.
    """
    candidates = [posixpath.dirname(deployment_path), deployment_path]
    if release:
        candidates += [posixpath.dirname(release), release]
    return " ".join(quote(p) for p in dict.fromkeys(candidates) if p and p != "/")


def _repair_permissions(params: dict[str, Any], plan: dict[str, Any]) -> str:
    target, release, user = params["path"], params.get("release") or "", params["user"]
    parts = [
        f"install -d -m 755 {quote(target)} {quote(target + '/data')} || "
        f"{{ echo 'could not create the deployment directory {target}' >&2; exit 1; }}",
        f"chmod 755 {_traversal_paths(target, release)}",
    ]
    # Ownership is what the service identity actually needs to write its
    # data/logs; chmod alone left the app unable to write (permission denied
    # at startup). Only LaunchForge-owned trees are chowned, and only to the
    # plan's own service identity.
    owned = " ".join(quote(p) for p in (release, target + "/data") if p)
    if owned:
        parts.append(
            f"if id -u {quote(user)} >/dev/null 2>&1; then "
            f"chown -R {quote(user + ':' + user)} {owned} || "
            f"{{ echo 'could not set ownership for {user}' >&2; exit 1; }}; fi"
        )
    parts.append(f"echo '[launchforge] AI Doctor: permissions repaired for {target}'")
    return " && ".join(parts)


def _clean_disk(params: dict[str, Any], plan: dict[str, Any]) -> str:
    target = params["path"]
    # Only LaunchForge-owned scratch: incoming archives, apt cache, journal.
    return (
        f"rm -f {quote(target)}/*.incoming.tar.gz 2>/dev/null || true; "
        "apt-get clean >/dev/null 2>&1 || true; "
        "journalctl --vacuum-size=100M >/dev/null 2>&1 || true; "
        f"df -h {quote(target)} 2>/dev/null | tail -n 1; "
        "echo '[launchforge] AI Doctor: freed disk space from caches and scratch files'"
    )


def _add_swap(params: dict[str, Any], plan: dict[str, Any]) -> str:
    # Every step names its own failure: the old template echoed "ensured"
    # even when mkswap/swapon had failed, masking the real cause.
    return (
        "if swapon --show=NAME --noheadings 2>/dev/null | grep -q .; then "
        "echo '[launchforge] AI Doctor: swap is already active'; exit 0; fi; "
        "if [ ! -f /swapfile.launchforge ]; then "
        "fallocate -l 2G /swapfile.launchforge 2>/dev/null || "
        "dd if=/dev/zero of=/swapfile.launchforge bs=1M count=2048 status=none || "
        "{ echo 'could not allocate a swap file (disk full?)' >&2; exit 1; }; fi; "
        "chmod 600 /swapfile.launchforge && "
        "mkswap /swapfile.launchforge >/dev/null 2>&1 || "
        "{ echo 'mkswap failed for /swapfile.launchforge' >&2; exit 1; }; "
        "swapon /swapfile.launchforge || "
        "{ echo 'swapon failed; the server may forbid swap (container/LXC)' >&2; exit 1; }; "
        "echo '[launchforge] AI Doctor: swap space ensured'"
    )


def _restart_service(params: dict[str, Any], plan: dict[str, Any]) -> str:
    svc = quote(params["service"])
    return (
        f"systemctl reset-failed {svc} >/dev/null 2>&1 || true; "
        f"systemctl restart {svc} && systemctl is-active {svc}"
    )


def _reload_proxy(params: dict[str, Any], plan: dict[str, Any]) -> str:
    # Honest result: a failed reload of the active proxy is a failure, not
    # "no managed proxy" (the old template masked it behind the next branch).
    return (
        "if systemctl is-active --quiet caddy 2>/dev/null; then "
        "systemctl reload caddy || systemctl restart caddy; "
        "elif systemctl is-active --quiet nginx 2>/dev/null; then "
        "nginx -t && systemctl reload nginx; "
        "else echo '[launchforge] AI Doctor: no managed proxy is active to reload'; fi"
    )


def _repair_pointer(params: dict[str, Any], plan: dict[str, Any]) -> str:
    release, current = params["release"], params["current"]
    return (
        f"if [ ! -d {quote(release)} ]; then "
        f"echo \"LAUNCHFORGE_RELEASE_MISSING: Release directory '{release}' does not exist.\" >&2; "
        "exit 1; fi && "
        f"ln -sfn {quote(release)} {quote(current + '.new')} && "
        f"mv -Tf {quote(current + '.new')} {quote(current)} && "
        "echo '[launchforge] AI Doctor: current release pointer repaired'"
    )


def _wait_and_retry(params: dict[str, Any], plan: dict[str, Any]) -> str:
    return "sleep 5; echo '[launchforge] AI Doctor: waited for transient condition to clear'"


def _reinstall_venv_tool(params: dict[str, Any], plan: dict[str, Any]) -> str:
    # uvicorn/gunicorn missing from the release venv: reinstall declared
    # dependencies into that venv only (never system pip, never PEP 668).
    release = params["release"]
    return (
        f"cd {quote(release)} || {{ echo 'release directory missing' >&2; exit 1; }}; "
        "if [ ! -x .venv/bin/pip ]; then "
        "python3 -m venv .venv && .venv/bin/python -m pip install --quiet --upgrade pip || "
        "{ echo 'could not create the release virtualenv' >&2; exit 1; }; fi; "
        "if [ -f requirements.txt ]; then .venv/bin/pip install -r requirements.txt; "
        f"else .venv/bin/pip install {quote(params['tool'])}; fi && "
        "echo '[launchforge] AI Doctor: project dependencies reinstalled into the release venv'"
    )


def _repair_service_identity(params: dict[str, Any], plan: dict[str, Any]) -> str:
    """217/USER and 226/NAMESPACE: the unit's User/Group or its mount
    namespace directories do not exist. Recreate the plan's own identity
    (idempotent) and the directories systemd needs before ExecStart."""
    user, release, path = params["user"], params.get("release") or "", params["path"]
    identity = quote(user)
    parts = [
        f"getent group {identity} >/dev/null 2>&1 || groupadd --system {identity} 2>/dev/null || true",
        f"getent group {identity} >/dev/null 2>&1 || "
        f"{{ echo 'could not create the system group {user}' >&2; exit 1; }}",
        f"id -u {identity} >/dev/null 2>&1 || useradd --system --no-create-home "
        f"--home-dir {quote(release or path)} --gid {identity} --shell /usr/sbin/nologin {identity} 2>/dev/null || true",
        f"id -u {identity} >/dev/null 2>&1 || "
        f"{{ echo 'could not create the system user {user}' >&2; exit 1; }}",
        f"mkdir -p {quote(path + '/data')} {quote(path + '/shared')} || "
        f"{{ echo 'could not create service directories under {path}' >&2; exit 1; }}",
    ]
    owned = " ".join(quote(p) for p in (release, path + "/data", path + "/shared") if p)
    parts.append(
        f"for owned_path in {owned}; do if [ -e \"$owned_path\" ]; then "
        f"chown -R {identity}:{identity} \"$owned_path\" || "
        f"{{ echo 'could not set ownership of service directories for {user}' >&2; exit 1; }}; fi; done")
    if release:
        parts.append(
            f"if [ ! -d {quote(release)} ]; then "
            f"echo \"LAUNCHFORGE_RELEASE_MISSING: Release directory '{release}' does not exist.\" >&2; "
            "exit 1; fi"
        )
    parts.append(f"echo '[launchforge] AI Doctor: service identity {user} and directories repaired'")
    return " && ".join(parts)


def _repair_working_directory(params: dict[str, Any], plan: dict[str, Any]) -> str:
    """200/CHDIR: systemd could not change into WorkingDirectory. Repair the
    current pointer and traversal permissions; a genuinely missing release
    is reported with the marker the pipeline re-transfers on, never faked
    by creating an empty directory."""
    release, current, path, user = (
        params["release"], params.get("current") or "", params["path"], params["user"])
    parts = [
        f"if [ ! -d {quote(release)} ]; then "
        f"echo \"LAUNCHFORGE_RELEASE_MISSING: Release directory '{release}' does not exist.\" >&2; "
        "exit 1; fi",
        f"mkdir -p {quote(path + '/data')} && chmod 755 {_traversal_paths(path, release)}",
        f"if id -u {quote(user)} >/dev/null 2>&1; then "
        f"chown -R {quote(user + ':' + user)} {quote(release)} {quote(path + '/data')} || "
        f"{{ echo 'could not set working-directory ownership for {user}' >&2; exit 1; }}; fi",
    ]
    if current:
        parts.append(
            f"ln -sfn {quote(release)} {quote(current + '.new')} && "
            f"mv -Tf {quote(current + '.new')} {quote(current)}"
        )
    parts.append("echo '[launchforge] AI Doctor: working directory and release pointer repaired'")
    return " && ".join(parts)


def _repair_launcher(params: dict[str, Any], plan: dict[str, Any]) -> str:
    """203/EXEC (permission) / exec-format from CRLF: the generated launcher
    lost its execute bit or gained CRLF line endings. Only LaunchForge's
    own deploy/start.sh and the release venv binaries are touched - user
    code is never modified."""
    release = quote(params["release"])
    return (
        f"cd {release} || {{ echo 'release directory missing' >&2; exit 1; }}; "
        "changed=0; "
        "for launcher in deploy/start.sh deploy/launchforge-launcher.sh; do "
        "if [ -f \"$launcher\" ]; then sed -i 's/\\r$//' \"$launcher\" && "
        "chmod 755 \"$launcher\" && changed=1; fi; done; "
        "for d in .venv .venv/bin venv venv/bin node_modules; do "
        "if [ -d \"$d\" ]; then chmod a+rx \"$d\" 2>/dev/null && changed=1; fi; done; "
        "for f in .venv/bin/* venv/bin/*; do "
        "if [ -f \"$f\" ]; then chmod +x \"$f\" 2>/dev/null && changed=1; fi; done; "
        "if [ \"$changed\" != 1 ]; then "
        "echo 'no generated launcher or release venv found to repair' >&2; exit 1; fi; "
        "echo '[launchforge] AI Doctor: generated launcher made executable (CRLF stripped)'"
    )


def placeholder_normalization_shell(unit_expr: str, port: int = 0,
                                    launcher_expr: str = "") -> str:
    """Idempotent shell that normalizes $PORT/$HOST placeholders in a
    LaunchForge-generated systemd unit (and generated launcher).

    systemd substitutes ``$PORT`` only as a whole word, so embedded forms
    (``:$PORT``, ``0.0.0.0:$PORT``, ``--port=$PORT``) reach the app
    literally and it rejects its listen address. Every unbraced form is
    rewritten to ``${PORT}``/``${HOST}`` (already-braced forms are
    untouched: the pattern cannot match ``${PORT}``), and the unit is
    pinned to ``Environment=PORT=<assigned>`` / ``Environment=HOST=0.0.0.0``
    so substitution always has a value even on plans generated before the
    template carried those lines. ``unit_expr``/``launcher_expr`` are
    already shell expressions (a quoted path or a ``"$var"``); only
    generated files are ever passed here, never user code.
    """
    parts = [
        f"sed -i '/^ExecStart/s/\\$PORT/${{PORT}}/g; /^ExecStart/s/\\$HOST/${{HOST}}/g' {unit_expr}",
    ]
    if port:
        parts.append(
            f"sed -i -e '/^Environment=PORT=/d' -e '/^Environment=HOST=/d' {unit_expr} && "
            f"sed -i '0,/^ExecStart=/s|^ExecStart=|Environment=PORT={int(port)}\\n"
            f"Environment=HOST=0.0.0.0\\nExecStart=|' {unit_expr}"
        )
    if launcher_expr:
        # The generated launcher is a shell script: $PORT would expand
        # there, but only if PORT is in the environment. Bracing is
        # semantically identical and makes the placeholder unambiguous.
        parts.append(
            f"if [ -f {launcher_expr} ]; then "
            f"sed -i 's/\\$PORT/${{PORT}}/g; s/\\$HOST/${{HOST}}/g' {launcher_expr}; fi"
        )
    return " && ".join(parts)


def _normalize_unit_placeholders(params: dict[str, Any], plan: dict[str, Any]) -> str:
    """Unexpanded $PORT/$HOST in the start command: rewrite the installed
    unit (and the generated launcher / unit artifact, so a later reinstall
    cannot reintroduce it), pin Environment=PORT to the assigned port,
    daemon-reload and restart only this deployment's own service.

    A restart that still fails does not fail the remediation: the step
    retry is the verification, and its fresh journal is re-classified for
    the next bounded Doctor round instead of ending the deployment here.
    """
    service, release, slug = params["service"], params.get("release") or "", params["slug"]
    port = int(params["port"])
    unit = quote(f"/etc/systemd/system/{service}.service")
    launcher = quote(release + "/deploy/start.sh") if release else ""
    parts = [
        f"if [ ! -f {unit} ]; then "
        f"echo 'LAUNCHFORGE_UNIT_MISSING: installed unit {service}.service not found' >&2; "
        "exit 1; fi",
        placeholder_normalization_shell(unit, port, launcher),
    ]
    if release:
        candidates = " ".join(
            quote(f"{release}/deploy/{name}.service")
            for name in dict.fromkeys((slug, service, "app")))
        parts.append(
            f"for artifact in {candidates}; do "
            "if [ -f \"$artifact\" ]; then "
            + placeholder_normalization_shell('"$artifact"', port)
            + "; fi; done"
        )
    parts.append(
        f"if grep -E '^ExecStart.*\\$(PORT|HOST)([^A-Za-z0-9_]|$)' {unit} >/dev/null 2>&1; then "
        "echo 'unexpanded $PORT/$HOST placeholder still present in ExecStart after normalization' >&2; "
        "exit 1; fi"
    )
    parts.append(
        "{ systemctl daemon-reload || "
        "{ echo 'systemctl daemon-reload failed after placeholder normalization' >&2; exit 1; }; "
        f"systemctl reset-failed {quote(service)} >/dev/null 2>&1 || true; "
        f"systemctl restart {quote(service)} 2>&1 || true; "
        f"echo \"service state after placeholder normalization: "
        f"$(systemctl is-active {quote(service)} 2>/dev/null || echo unknown)\"; "
        f"echo '[launchforge] AI Doctor: $PORT/$HOST placeholders normalized to "
        f"${{PORT}}/${{HOST}} with Environment=PORT={port}; service restarted'; }}"
    )
    return " && ".join(parts)


def _reset_failed_service(params: dict[str, Any], plan: dict[str, Any]) -> str:
    """Start-limit-hit / stale unit state: reload unit definitions and clear
    the failed state so the step retry can actually start the service."""
    svc = quote(params["service"])
    return (
        "systemctl daemon-reload && "
        f"systemctl reset-failed {svc} >/dev/null 2>&1 || true; "
        f"load=$(systemctl show {svc} --no-pager --property=LoadState --value 2>/dev/null); "
        f"if [ \"$load\" != loaded ]; then "
        f"echo \"unit {params['service']} is still not loaded (LoadState=$load)\" >&2; exit 1; fi; "
        "echo '[launchforge] AI Doctor: unit definitions reloaded, failed state cleared'"
    )


def _reinstall_service_unit(params: dict[str, Any], plan: dict[str, Any]) -> str:
    """Unit not found: reinstall LaunchForge's generated unit artifact from
    the release (fixed candidate paths only) and reload systemd."""
    release, service, slug = params["release"], params["service"], params["slug"]
    candidates = " ".join(quote(f"deploy/{name}.service") for name in dict.fromkeys((slug, service, "app")))
    installed = quote("/etc/systemd/system/" + service + ".service")
    port = (plan.get("resources") or {}).get("host_port")
    normalize = placeholder_normalization_shell(
        installed, int(port) if isinstance(port, int) else 0,
        quote(release + "/deploy/start.sh"))
    return (
        f"cd {quote(release)} || {{ echo 'release directory missing' >&2; exit 1; }}; "
        f"unit=''; for candidate in {candidates}; do "
        "if [ -f \"$candidate\" ]; then unit=\"$candidate\"; break; fi; done; "
        "if [ -z \"$unit\" ]; then "
        "echo 'LAUNCHFORGE_UNIT_MISSING: no generated systemd unit artifact in the release deploy/ directory' >&2; "
        "exit 1; fi; "
        # An artifact from an older plan may still carry :$PORT; reinstalling
        # it verbatim would reintroduce the exact failure being repaired.
        f"install -m 644 \"$unit\" {installed} && {normalize} && "
        "systemctl daemon-reload && "
        f"systemctl reset-failed {quote(service)} >/dev/null 2>&1 || true; "
        f"echo '[launchforge] AI Doctor: systemd unit {service} reinstalled from the release artifact'"
    )


def _reinstall_python_dependencies(params: dict[str, Any], plan: dict[str, Any]) -> str:
    """No module named X: reinstall the project's *declared* dependencies
    into the release venv. If the module is not declared, the retry fails
    with the same signature and the exact user action names the module."""
    release = quote(params["release"])
    return (
        f"cd {release} || {{ echo 'release directory missing' >&2; exit 1; }}; "
        "if [ ! -x .venv/bin/pip ]; then "
        "python3 -m venv .venv && .venv/bin/python -m pip install --quiet --upgrade pip || "
        "{ echo 'could not create the release virtualenv' >&2; exit 1; }; fi; "
        "if [ -f requirements.txt ]; then .venv/bin/pip install -r requirements.txt; "
        "elif [ -f pyproject.toml ] || [ -f setup.py ]; then .venv/bin/pip install .; "
        "else echo 'no python dependency manifest in the release' >&2; exit 1; fi && "
        "echo '[launchforge] AI Doctor: declared python dependencies reinstalled into the release venv'"
    )


def _reinstall_node_dependencies(params: dict[str, Any], plan: dict[str, Any]) -> str:
    """Cannot find module 'x': reinstall declared Node dependencies from the
    committed lockfile in the release root."""
    release = quote(params["release"])
    return (
        f"cd {release} || {{ echo 'release directory missing' >&2; exit 1; }}; "
        "if [ ! -f package.json ]; then echo 'no package.json in the release root' >&2; exit 1; fi; "
        "if [ -f package-lock.json ]; then npm ci --no-audit --no-fund; "
        "elif [ -f pnpm-lock.yaml ] && command -v pnpm >/dev/null 2>&1; then pnpm install --frozen-lockfile; "
        "elif [ -f yarn.lock ] && command -v yarn >/dev/null 2>&1; then yarn install --frozen-lockfile; "
        "else npm install --no-audit --no-fund; fi && "
        "echo '[launchforge] AI Doctor: declared node dependencies reinstalled'"
    )


CADDY_REPAIR_MODES = frozenset({"validate", "minimal", "bypass"})


def _minimal_caddyfile(plan: dict[str, Any], slug: str) -> str:
    """Known-good minimal generated site config: http-only (no ACME/TLS
    for non-public names), reverse-proxy to the assigned app port."""
    resources = plan.get("resources") or {}
    host = str(resources.get("reverse_proxy_host") or f"{slug}.apps.local").strip()
    port = resources.get("host_port") if isinstance(resources.get("host_port"), int) else 0
    public = "." in host and not host.endswith((".local", ".localhost", ".internal"))
    site = host if public else f"http://{host}"
    return (f"# Generated by LaunchForge AI Doctor (minimal known-good).\n"
            f"{site} {{\n\treverse_proxy 127.0.0.1:{port}\n}}\n")


def _repair_caddy_config(params: dict[str, Any], plan: dict[str, Any]) -> str:
    """Relentless Caddy repair, three approved strategies:

    validate - read `caddy validate` output as evidence; if the
      LaunchForge-generated deploy/Caddyfile is invalid, regenerate a
      minimal known-good config (a committed user Caddyfile is never
      rewritten - it is bypassed with the generated config instead).
    minimal  - unconditionally regenerate minimal http-only config.
    bypass   - remove only this project's proxy snippet, validate the
      main config, reload; the app stays live on its direct IP:port.

    Every mode validates BEFORE install/reload, validates the whole
    main config after, reloads, and probes; LAUNCHFORGE_FIX_VERIFIED is
    printed only after validate+reload succeed. Other projects'
    snippets are never touched.
    """
    release, slug = params["release"], params["slug"]
    mode = params.get("mode") or "validate"
    minimal = _minimal_caddyfile(plan, slug)
    snippet = quote('/etc/caddy/conf.d/' + slug + '.caddy')
    main_validate = (
        "caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile "
        ">/tmp/lf-caddy-main-validate.log 2>&1 || "
        "{ echo 'LAUNCHFORGE_CADDY_MAIN_INVALID: main caddy config failed validation:' >&2; "
        "cat /tmp/lf-caddy-main-validate.log >&2; exit 1; }; ")
    reload_cmd = (
        "if systemctl is-active --quiet caddy 2>/dev/null; then "
        "systemctl reload caddy || systemctl restart caddy || "
        "{ echo 'caddy validated but would not reload' >&2; "
        "journalctl --unit=caddy -n 30 --no-pager >&2 2>&1 || true; exit 1; }; "
        "elif systemctl cat caddy >/dev/null 2>&1; then systemctl restart caddy || "
        "{ echo 'caddy validated but would not start' >&2; "
        "journalctl --unit=caddy -n 30 --no-pager >&2 2>&1 || true; exit 1; }; fi; ")
    ensure_import = (
        "install -d -m 755 /etc/caddy/conf.d /var/log/caddy; "
        "chown caddy:caddy /var/log/caddy 2>/dev/null || true; "
        "if [ ! -f /etc/caddy/Caddyfile ]; then "
        "printf 'import conf.d/*.caddy\\n' > /etc/caddy/Caddyfile; "
        "elif ! grep -q 'conf.d/\\*\\.caddy' /etc/caddy/Caddyfile; then "
        "printf '\\n# LaunchForge site configs\\nimport conf.d/*.caddy\\n' "
        ">> /etc/caddy/Caddyfile; fi; ")
    write_minimal = (
        f"mkdir -p deploy && cat > deploy/Caddyfile <<'LAUNCHFORGE_MINIMAL_CADDY'\n"
        f"{minimal}LAUNCHFORGE_MINIMAL_CADDY\n")
    if mode == "bypass":
        return (
            "if ! command -v caddy >/dev/null 2>&1; then "
            "echo 'caddy not installed; proxy bypassed, app serves direct port'; "
            "echo 'LAUNCHFORGE_FIX_VERIFIED proxy-bypassed'; exit 0; fi; "
            f"rm -f {snippet}; "
            + ensure_import + main_validate + reload_cmd +
            "echo '[launchforge] AI Doctor: this project proxy snippet removed; "
            "app live on direct port'; echo 'LAUNCHFORGE_FIX_VERIFIED proxy-bypassed'")
    regenerate = write_minimal if mode == "minimal" else (
        # validate mode: evidence first, regenerate only if invalid.
        "if [ -f deploy/Caddyfile ]; then cfg=deploy/Caddyfile; "
        "elif [ -f Caddyfile ]; then "
        "echo 'committed user Caddyfile present; validating it (never rewritten)'; "
        "if caddy validate --config Caddyfile --adapter caddyfile "
        ">/tmp/lf-caddy-validate.log 2>&1; then cfg=Caddyfile; "
        "else echo 'LAUNCHFORGE_USER_CADDYFILE_INVALID: committed Caddyfile "
        "rejected; bypassing it with a generated minimal config:' >&2; "
        "cat /tmp/lf-caddy-validate.log >&2; cfg=''; fi; "
        "else cfg=''; fi; "
        "if [ -n \"$cfg\" ]; then caddy fmt --overwrite \"$cfg\" >/dev/null 2>&1 || true; "
        "if ! caddy validate --config \"$cfg\" --adapter caddyfile "
        ">/tmp/lf-caddy-validate.log 2>&1; then "
        "echo 'LAUNCHFORGE_CADDY_CONFIG_INVALID: generated config rejected:' >&2; "
        "cat /tmp/lf-caddy-validate.log >&2; "
        "echo '--- config around the error ---' >&2; cat -n \"$cfg\" >&2; "
        "cfg=''; fi; fi; "
        "if [ -z \"$cfg\" ]; then " + write_minimal + "cfg=deploy/Caddyfile; "
        "echo 'AI Doctor regenerated a minimal known-good Caddyfile'; fi; ")
    return (
        f"cd {quote(release)} || {{ echo 'release directory missing' >&2; exit 1; }}; "
        "if ! command -v caddy >/dev/null 2>&1; then "
        "echo 'caddy is not installed' >&2; exit 1; fi; "
        + regenerate +
        "caddy validate --config deploy/Caddyfile --adapter caddyfile "
        ">/tmp/lf-caddy-validate.log 2>&1 || "
        "{ echo 'LAUNCHFORGE_CADDY_CONFIG_INVALID: regenerated config still invalid:' >&2; "
        "cat /tmp/lf-caddy-validate.log >&2; cat -n deploy/Caddyfile >&2; exit 1; }; "
        + ensure_import +
        f"install -m 644 deploy/Caddyfile {snippet} || "
        "{ echo 'could not install the caddy site config' >&2; exit 1; }; "
        + main_validate + reload_cmd +
        "echo '[launchforge] AI Doctor: caddy config validated, installed and reloaded'; "
        "echo 'LAUNCHFORGE_FIX_VERIFIED caddy-config'")


def _execstart_rewrite_shell(unit: str, exec_line_shell: str) -> str:
    """Shell that replaces ExecStart INSIDE the unit's [Service] section.

    Screenshot bug: both static repairs appended ExecStart at end of
    file, after [Install]; systemd ignores unknown keys there, so the
    service had no ExecStart and could never start - the fallback
    "failed" for a LaunchForge-generated reason. exec_line_shell is a
    shell expression (may reference $root/$caddy_bin variables).
    """
    return (
        f"tmp=$(mktemp); grep -v '^ExecStart=' {quote(unit)} > \"$tmp\" 2>/dev/null || true; "
        f"if grep -q '^\\[Service\\]' \"$tmp\"; then "
        f"awk -v exec=\"{exec_line_shell}\" "
        "'/^\\[Service\\]/{print; print \"ExecStart=\" exec; next} {print}' "
        f"\"$tmp\" > \"$tmp.new\" && mv \"$tmp.new\" \"$tmp\"; "
        f"else printf '\\n[Service]\\nExecStart=%s\\n' \"{exec_line_shell}\" >> \"$tmp\"; fi; "
        f"install -m 644 \"$tmp\" {quote(unit)}; rm -f \"$tmp\"; "
    )


def _static_root_probe_shell(service: str, port: int, label: str) -> str:
    """Stop own service, wait port free, restart, HTTP-probe verify."""
    return (
        f"systemctl daemon-reload; systemctl reset-failed {quote(service)} "
        f">/dev/null 2>&1 || true; systemctl stop {quote(service)} >/dev/null 2>&1 || true; "
        f"for i in $(seq 1 10); do ss -ltn 2>/dev/null | grep -qE '[:.]{port}\\b' || break; sleep 1; done; "
        f"systemctl restart {quote(service)} || "
        f"{{ echo '{label} service would not start' >&2; "
        f"systemctl status {quote(service)} --no-pager -l >&2 2>&1 || true; "
        f"journalctl --unit={quote(service)} -n 40 --no-pager >&2 2>&1 || true; exit 1; }}; "
        f"healthy=0; code=000; for attempt in $(seq 1 15); do "
        f"code=$(curl -s -o /dev/null -w '%{{http_code}}' -m 5 "
        f"{quote(f'http://127.0.0.1:{port}/')} 2>/dev/null || echo 000); "
        f"case \"$code\" in 2*|3*) healthy=1; break;; esac; sleep 2; done; "
        f"if [ \"$healthy\" != 1 ]; then "
        f"echo \"LAUNCHFORGE_STATIC_SERVE_FAILED: {label} did not answer HTTP 200 "
        f"on http://127.0.0.1:{port}/ (last HTTP $code)\" >&2; "
        f"systemctl status {quote(service)} --no-pager -l >&2 2>&1 || true; "
        f"(ss -ltnp 2>/dev/null || ss -ltn) | grep -E '[:.]{port}\\b' >&2 "
        f"|| echo 'nothing is listening on port {port}' >&2; "
        f"journalctl --unit={quote(service)} -n 40 --no-pager >&2 2>&1 || true; exit 1; fi; "
    )

def _static_root_finder_shell(release: str) -> str:
    """Shell setting $root_abs/$root_rel/$index_name to the real document
    root, or exiting 1 with candidate evidence. Searches conventional
    output dirs first, then the whole release recursively (nested
    monorepo output, case-variant Index.html), preferring shallow dirs
    with an assets sibling. Screenshot bug: only dist/build/out/public/.
    at release top level were checked, so nested/absent output failed
    silently and the chain ended."""
    return (
        f"release_dir={quote(release)}; root_abs=''; root_rel=''; index_name='index.html'; "
        "echo '[launchforge] static root candidates:'; "
        "for d in dist build out public output wwwroot .; do "
        "for n in index.html Index.html INDEX.HTML index.htm; do "
        "if [ -f \"$release_dir/$d/$n\" ]; then echo \"  candidate: $d/$n\"; "
        "if [ -z \"$root_abs\" ]; then root_rel=$d; index_name=$n; "
        "root_abs=$(cd \"$release_dir/$d\" 2>/dev/null && pwd -P); fi; fi; done; done; "
        "found_list=$(find \"$release_dir\" -maxdepth 6 "
        "\\( -name node_modules -o -name .git -o -name .venv \\) -prune -o "
        "-type f \\( -iname 'index.html' -o -iname 'index.htm' \\) -print 2>/dev/null | head -40); "
        "if [ -n \"$found_list\" ]; then echo \"$found_list\" | sed 's/^/  found: /'; fi; "
        "if [ -z \"$root_abs\" ] && [ -n \"$found_list\" ]; then "
        "best=''; best_score=9999; "
        # Read line-by-line via a temp file: IFS word-splitting split
        # paths and corrupted score arithmetic (live 2026-12-28).
        "tmp_list=$(mktemp); printf '%s\\n' \"$found_list\" > \"$tmp_list\"; "
        "while IFS= read -r f; do [ -n \"$f\" ] || continue; "
        "rel=${f#$release_dir/}; dir=${rel%/*}; "
        "[ \"$dir\" = \"$rel\" ] && dir=.; "
        "depth=$(printf '%s' \"$dir\" | awk -F/ '{print NF}'); score=$((depth * 10)); "
        # Build output beats a shallower source tree; an index.html
        # referencing /src/ is unbuilt Vite source, never the root.
        "case \"/$dir/\" in */dist/*|*/build/*|*/out/*) score=$((score - 25));; esac; "
        "grep -q '/src/' \"$f\" 2>/dev/null && score=$((score + 50)); "
        "for a in assets static _next js css; do "
        "[ -d \"$release_dir/$dir/$a\" ] && score=$((score - 3)); done; "
        "if [ \"$score\" -lt \"$best_score\" ]; then best_score=$score; best=$f; fi; "
        "done < \"$tmp_list\"; rm -f \"$tmp_list\"; "
        "if [ -n \"$best\" ]; then rel=${best#$release_dir/}; root_rel=${rel%/*}; "
        "[ \"$root_rel\" = \"$rel\" ] && root_rel=.; index_name=${rel##*/}; "
        "root_abs=$(cd \"$release_dir/$root_rel\" 2>/dev/null && pwd -P); fi; fi; "
        "if [ -z \"$root_abs\" ] || [ ! -f \"$root_abs/$index_name\" ]; then "
        "echo 'LAUNCHFORGE_STATIC_ROOT_NOT_FOUND: no index.html anywhere in the release tree' >&2; "
        "echo 'release tree (depth 3):' >&2; "
        "find \"$release_dir\" -maxdepth 3 \\( -name node_modules -o -name .git \\) -prune -o -print >&2 2>/dev/null | head -60; "
        "ls -la \"$release_dir\" >&2 2>/dev/null || true; exit 1; fi; "
        "echo \"[launchforge] document root: $root_rel (index: $index_name)\"; "
        # Service user must traverse parents and read the tree: a 750
        # root-owned release made caddy answer 404 for every route.
        "chmod a+rx \"$release_dir\" 2>/dev/null || true; "
        "d=\"$root_abs\"; while [ \"$d\" != \"$release_dir\" ] && [ \"$d\" != / ]; do "
        "chmod a+rx \"$d\" 2>/dev/null || true; d=$(dirname \"$d\"); done; "
        "chmod -R a+rX \"$root_abs\" 2>/dev/null || true; "
        "if [ \"$index_name\" != index.html ] && [ ! -e \"$root_abs/index.html\" ]; then "
        "ln -s \"$index_name\" \"$root_abs/index.html\" 2>/dev/null || true; fi; "
    )


static_root_finder_shell = _static_root_finder_shell


def _build_static_output(params, plan):
    """Run the project's own build script to produce missing output.

    Approved fixed template: manager chosen by lockfile, script name is
    the literal 'build' from package.json (never caller-supplied shell).
    """
    release = params["release"]
    return (
        f"cd {quote(release)} || {{ echo 'release directory missing' >&2; exit 1; }}; "
        # Nested monorepo frontend: find its package.json (frontend/
        # client leaf preferred) instead of failing at the root.
        "build_dir=.; if [ ! -f package.json ]; then "
        "for cand in $(find . -maxdepth 4 -name package.json "
        "-not -path '*/node_modules/*' -not -path './.git/*' "
        "-print 2>/dev/null | sort); do "
        "case \"$cand\" in */frontend/package.json|*/client/package.json|"
        "*/web/package.json|*/ui/package.json) build_dir=$(dirname \"$cand\"); break;; esac; "
        "[ \"$build_dir\" = . ] && build_dir=$(dirname \"$cand\"); done; fi; "
        "cd \"$build_dir\" || exit 1; "
        "if [ ! -f package.json ]; then "
        "echo 'LAUNCHFORGE_BUILD_NOT_AVAILABLE: no package.json in release' >&2; exit 1; fi; "
        "if ! grep -q '\"build\"[[:space:]]*:' package.json; then "
        "echo 'LAUNCHFORGE_BUILD_NOT_AVAILABLE: package.json has no build script' >&2; exit 1; fi; "
        "[ -d node_modules ] || npm install --no-audit --no-fund >/dev/null 2>&1 || true; "
        "export CI=true; "
        "if [ -f pnpm-lock.yaml ] && command -v pnpm >/dev/null 2>&1; then mgr='pnpm run build'; "
        "elif [ -f yarn.lock ] && command -v yarn >/dev/null 2>&1; then mgr='yarn build'; "
        "elif [ -f bun.lockb ] && command -v bun >/dev/null 2>&1; then mgr='bun run build'; "
        "else mgr='npm run build'; fi; "
        "echo \"[launchforge] AI Doctor rebuilding static output: $mgr\"; "
        "$mgr 2>&1 | tail -40; status=${PIPESTATUS[0]}; "
        "if [ \"$status\" != 0 ]; then "
        "echo \"LAUNCHFORGE_BUILD_FAILED: build script exited $status (tail above)\" >&2; exit 1; fi; "
        "echo '[launchforge] build finished; index.html candidates now:'; "
        "find . -maxdepth 4 \\( -name node_modules -o -name .git \\) -prune -o "
        "-type f -iname 'index.html' -print 2>/dev/null | head -20; "
        "echo 'LAUNCHFORGE_FIX_VERIFIED build-static-output'"
    )


def _serve_static_fallback(params: dict[str, Any], plan: dict[str, Any]) -> str:
    """Last-resort serving: python3 http.server over the real static root
    on the assigned port, as the owned service. ExecStart is rewritten
    inside [Service]; verified by HTTP probe before FIXED."""
    service, release, port = params["service"], params["release"], int(params["port"])
    unit = f"/etc/systemd/system/{service}.service"
    return (
        _static_root_finder_shell(release)
        + "python_bin=$(command -v python3 || echo /usr/bin/python3); "
        "if [ ! -x \"$python_bin\" ]; then echo 'python3 not found for static fallback' >&2; exit 1; fi; "
        + _execstart_rewrite_shell(
            unit,
            f"$python_bin -m http.server {port} --bind 0.0.0.0 "
            "--directory $root_abs")
        + _static_root_probe_shell(service, port, "fallback static")
        + f"echo \"AI Doctor fallback: serving $root_rel via python3 http.server on {port}\"; "
        "echo 'LAUNCHFORGE_FIX_VERIFIED static-fallback'")


def _repair_nginx_config(params: dict[str, Any], plan: dict[str, Any]) -> str:
    """Nginx config error: validate LaunchForge's generated
    deploy/nginx.conf, install it where the managed proxy reads it,
    test the whole config and reload. A committed user nginx.conf is
    only validated, never rewritten."""
    release, slug = params["release"], params["slug"]
    return (
        f"cd {quote(release)} || {{ echo 'release directory missing' >&2; exit 1; }}; "
        "if ! command -v nginx >/dev/null 2>&1; then echo 'nginx is not installed' >&2; exit 1; fi; "
        "if [ -f deploy/nginx.conf ]; then cfg=deploy/nginx.conf; generated=1; "
        "elif [ -f nginx.conf ]; then cfg=nginx.conf; generated=0; "
        "else echo 'no nginx.conf found in the release' >&2; exit 1; fi; "
        "if [ \"$generated\" = 1 ] && [ -d /etc/nginx/conf.d ]; then "
        f"install -m 644 \"$cfg\" {quote('/etc/nginx/conf.d/' + slug + '.conf')} || "
        "{ echo 'could not install the nginx site config' >&2; exit 1; }; fi; "
        "nginx -t || { echo 'nginx config is still invalid; see the emerg line above' >&2; exit 1; }; "
        "if systemctl is-active --quiet nginx 2>/dev/null; then "
        "systemctl reload nginx || systemctl restart nginx || "
        "{ echo 'nginx config validated but the nginx service would not reload' >&2; exit 1; }; "
        "elif systemctl cat nginx >/dev/null 2>&1; then systemctl restart nginx || "
        "{ echo 'nginx config validated but the nginx service would not start' >&2; exit 1; }; fi; "
        "echo '[launchforge] AI Doctor: nginx config validated and reloaded'"
    )

def _repair_env_file(params: dict[str, Any], plan: dict[str, Any]) -> str:
    """EnvironmentFile missing: recreate the runtime env file (empty values
    are never invented; the environment stage rewrites it before start)."""
    path, user = params["path"], params["user"]
    return (
        f"mkdir -p \"$(dirname {quote(path)})\" && touch {quote(path)} && chmod 600 {quote(path)} && "
        f"if id -u {quote(user)} >/dev/null 2>&1; then chown {quote(user + ':' + user)} {quote(path)}; fi && "
        "echo '[launchforge] AI Doctor: runtime environment file recreated with mode 600'"
    )


def _create_missing_directory(params: dict[str, Any], plan: dict[str, Any]) -> str:
    """Create a directory the app requires at startup (e.g. FastAPI
    StaticFiles 'static/' absent from the repo), inside the release
    only, then restart the owned service. Live 2026-12-28 testing-repo:
    RuntimeError: Directory '.../static' does not exist."""
    service, release, path = params["service"], params["release"], params["path"]
    if not (path == release or path.startswith(release.rstrip("/") + "/")):
        raise PolicyViolation("missing directory must be inside the release")
    return (
        f"mkdir -p {quote(path)} && chmod 755 {quote(path)} && "
        f"systemctl reset-failed {quote(service)} >/dev/null 2>&1 || true; "
        f"systemctl restart {quote(service)} && "
        f"echo '[launchforge] AI Doctor: created missing directory {path} "
        "and restarted the service'; echo 'LAUNCHFORGE_FIX_VERIFIED missing-directory'"
    )


def _restore_missing_static_file(params: dict[str, Any], plan: dict[str, Any]) -> str:
    """Copy a same-named file from elsewhere in the release to the path
    the app expects (e.g. root index.html -> static/index.html), plus
    sibling web assets, then restart. Live 2026-12-28 testing-repo."""
    service, release, path = params["service"], params["release"], params["path"]
    if not path.startswith(release.rstrip("/") + "/"):
        raise PolicyViolation("missing file must be inside the release")
    return (
        f"lf_base=$(basename {quote(path)}); lf_dir=$(dirname {quote(path)}); "
        f"mkdir -p \"$lf_dir\" && "
        f"lf_src=$(find {quote(release)} -maxdepth 3 -name \"$lf_base\" -type f "
        f"-not -path \"$lf_dir/*\" -not -path '*/.venv/*' -not -path '*/node_modules/*' "
        f"2>/dev/null | head -n 1); "
        f"if [ -n \"$lf_src\" ]; then cp \"$lf_src\" {quote(path)} && "
        f"echo \"[launchforge] AI Doctor: restored $lf_base from $lf_src\"; "
        f"for lf_asset in app.js styles.css style.css main.js; do "
        f"[ -f {quote(release)}/\"$lf_asset\" ] && [ ! -f \"$lf_dir/$lf_asset\" ] && "
        f"cp {quote(release)}/\"$lf_asset\" \"$lf_dir/$lf_asset\" || true; done; "
        f"else echo \"no same-named file in release for $lf_base\" >&2; exit 1; fi; "
        f"systemctl reset-failed {quote(service)} >/dev/null 2>&1 || true; "
        f"systemctl restart {quote(service)} && "
        f"echo 'LAUNCHFORGE_FIX_VERIFIED restore-static-file'"
    )


def _initialize_app_database(params: dict[str, Any], plan: dict[str, Any]) -> str:
    """Create missing SQLite tables via the app's own ORM metadata.

    Live 2026-12-28 todo app: instance/todo.db is withheld from transfer
    (database files are never shipped) and the app never calls
    db.create_all(), so every request 500s 'no such table: todo'.
    The fix runs the app's own SQLAlchemy metadata create_all inside
    its venv, as the service user, then restarts the owned service.
    No user code is modified; only the missing schema is created.
    """
    service, release = params["service"], params["release"]
    script = (
        "import importlib, os, sys\n"
        "os.chdir(sys.argv[1])\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "for name in ('app', 'main', 'wsgi', 'run'):\n"
        "    try:\n"
        "        module = importlib.import_module(name)\n"
        "    except Exception:\n"
        "        continue\n"
        "    db = getattr(module, 'db', None)\n"
        "    app = getattr(module, 'app', None)\n"
        "    if db is not None and hasattr(db, 'create_all'):\n"
        "        if app is not None and hasattr(app, 'app_context'):\n"
        "            with app.app_context():\n"
        "                db.create_all()\n"
        "        else:\n"
        "            db.create_all()\n"
        "        print('[launchforge] AI Doctor: database tables created via', name)\n"
        "        break\n"
        "else:\n"
        "    raise SystemExit('no SQLAlchemy db object found in app/main/wsgi/run')\n"
    )
    return (
        f"cd {quote(release)} && "
        f"lf_user=$(systemctl show -p User --value {quote(service)} 2>/dev/null); "
        f"lf_py={quote(release)}/.venv/bin/python; "
        f"[ -x \"$lf_py\" ] || lf_py=python3; "
        f"if [ -n \"$lf_user\" ] && [ \"$lf_user\" != root ]; then "
        f"sudo -u \"$lf_user\" \"$lf_py\" -c {quote(script)} {quote(release)}; "
        f"else \"$lf_py\" -c {quote(script)} {quote(release)}; fi && "
        f"systemctl reset-failed {quote(service)} >/dev/null 2>&1 || true; "
        f"systemctl restart {quote(service)} && "
        f"echo 'LAUNCHFORGE_FIX_VERIFIED initialize-database'"
    )


def _repair_dns(params: dict[str, Any], plan: dict[str, Any]) -> str:
    """DNS failure with no resolver configured: add public resolvers. When a
    resolver already exists the failure is upstream or a wrong hostname, so
    this refuses (exit 1) instead of pretending to fix it."""
    return (
        "if grep -q '^nameserver' /etc/resolv.conf 2>/dev/null; then "
        "echo 'a DNS resolver is already configured; the failure is upstream or the hostname is wrong' >&2; "
        "exit 1; fi; "
        "if [ -L /etc/resolv.conf ]; then "
        "echo '/etc/resolv.conf is managed by systemd-resolved; check that service and the network' >&2; "
        "exit 1; fi; "
        "printf 'nameserver 1.1.1.1\\nnameserver 8.8.8.8\\n' >> /etc/resolv.conf && "
        "echo '[launchforge] AI Doctor: DNS resolvers configured in /etc/resolv.conf'"
    )


def _open_firewall_port(params: dict[str, Any], plan: dict[str, Any]) -> str:
    port = int(params["port"])
    return (
        "if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi 'Status: active'; then "
        f"ufw allow {port}/tcp && echo '[launchforge] AI Doctor: opened port {port} in ufw'; "
        "elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then "
        f"firewall-cmd --permanent --add-port={port}/tcp >/dev/null && firewall-cmd --reload >/dev/null && "
        f"echo '[launchforge] AI Doctor: opened port {port} in firewalld'; "
        "else echo 'no active ufw/firewalld firewall found to open' >&2; exit 1; fi"
    )



def _rollback_to_previous_release(params: dict[str, Any], plan: dict[str, Any]) -> str:
    """Roll back to the previous known-good release recorded at activation.

    The target is read from the server-side marker ACTIVATE_RELEASE wrote
    (never from the caller), must live under this deployment's releases/
    tree, and must still exist. Its generated unit is normalized the same
    way the installer normalizes (WorkingDirectory/User/Group pinned,
    $PORT braced, venv executable resolved), the service is restarted,
    health is verified on the assigned port, and only then are the
    current pointer and markers swapped - so a failed rollback leaves
    the pointer naming the release that was live before the attempt.
    """
    path, release, current = params["path"], params["release"], params["current"]
    service, slug, user, port = params["service"], params["slug"], params["user"], int(params["port"])
    health = str((plan.get("resources") or {}).get("health_check_path") or "/")
    if not re.fullmatch(r"/[A-Za-z0-9._/-]*", health):
        health = "/"
    candidates = " ".join(quote(f"deploy/{name}.service")
                           for name in dict.fromkeys((slug, service, "app")))
    return (
        f"previous=$(cat {quote(path + '/shared/previous-release')} 2>/dev/null || true); "
        f"case \"$previous\" in {path}/releases/*) ;; "
        f"*) echo 'no previous known-good release is recorded for this deployment; "
        f"deploy a new release first so a rollback target exists' >&2; exit 1 ;; esac; "
        f"if [ ! -d \"$previous\" ]; then "
        f"echo \"previous release $previous no longer exists on the server\" >&2; exit 1; fi; "
        f"current_release=$(readlink -f {quote(current)} 2>/dev/null || echo {quote(release)}); "
        f"if [ \"$previous\" = \"$current_release\" ]; then "
        f"echo 'the recorded previous release is the current release; nothing to roll back' >&2; exit 1; fi; "
        f"cd \"$previous\" || exit 1; "
        f"unit=''; for candidate in {candidates}; do "
        f"if [ -f \"$candidate\" ]; then unit=\"$candidate\"; break; fi; done; "
        f"if [ -z \"$unit\" ]; then "
        f"echo 'no generated systemd unit artifact in the previous release' >&2; exit 1; fi; "
        f"unit_norm=$(mktemp) && cp \"$unit\" \"$unit_norm\" && "
        f"sed -i -E \"s|^WorkingDirectory=.*|WorkingDirectory=$previous|; "
        f"s/^User=.*/User={user}/; s/^Group=.*/Group={user}/\" \"$unit_norm\" && "
        + placeholder_normalization_shell('"$unit_norm"', port) + "; "
        f"exec_bin=$(grep -m1 '^ExecStart=' \"$unit_norm\" | sed 's/^ExecStart=//' | awk '{{print $2}}'); "
        f"if [ -n \"$exec_bin\" ] && [ -x \"$previous/.venv/bin/$exec_bin\" ]; then "
        f"sed -i \"s|^ExecStart=/usr/bin/env $exec_bin |ExecStart=$previous/.venv/bin/$exec_bin |\" \"$unit_norm\"; fi; "
        f"chmod 755 {_traversal_paths(path)} \"$previous\" 2>/dev/null || true; "
        f"install -m 644 \"$unit_norm\" {quote('/etc/systemd/system/' + service + '.service')} || "
        f"{{ echo 'could not install the previous release unit' >&2; exit 1; }}; "
        f"systemctl daemon-reload && systemctl reset-failed {quote(service)} >/dev/null 2>&1 || true; "
        f"systemctl restart {quote(service)} || "
        f"{{ echo 'the previous release service would not restart' >&2; "
        f"journalctl --unit={quote(service)} -n 50 --no-pager 2>&1 || true; exit 1; }}; "
        f"healthy=0; for attempt in $(seq 1 30); do "
        f"if curl -fsS -m 5 -o /dev/null {quote(f'http://127.0.0.1:{port}{health}')}; then healthy=1; break; fi; "
        f"sleep 2; done; "
        f"if [ \"$healthy\" != 1 ]; then "
        f"echo 'the previous release did not answer its health check after rollback; "
        f"the current pointer was not moved' >&2; "
        f"journalctl --unit={quote(service)} -n 50 --no-pager 2>&1 || true; exit 1; fi; "
        f"ln -sfn \"$previous\" {quote(current + '.new')} && mv -Tf {quote(current + '.new')} {quote(current)} && "
        f"printf '%s\\n' \"$current_release\" > {quote(path + '/shared/previous-release')} && "
        f"printf '%s\\n' \"$previous\" > {quote(path + '/shared/last-release')} && "
        f"echo \"[launchforge] rolled back to previous known-good release $previous; health check passed\""
    )


def _repair_static_root(params, plan):
    """Point generated serving config at the real document root.

    Recursive index.html discovery (nested/case-variant output),
    candidate evidence on failure, permissions repaired for the
    service user, ExecStart inside [Service], config validated,
    HTTP-probe verified before LAUNCHFORGE_FIX_VERIFIED.
    """
    service = params["service"]; release = params["release"]; port = int(params["port"])
    unit = f"/etc/systemd/system/{service}.service"
    cfg = release + "/deploy/launchforge-static.Caddyfile"
    return (
        _static_root_finder_shell(release)
        + "caddy_bin=$(command -v caddy || echo /usr/bin/caddy); "
        "if [ ! -x \"$caddy_bin\" ]; then echo 'caddy binary not found for static serving' >&2; exit 1; fi; "
        f"mkdir -p {quote(release + '/deploy')}; "
        # admin off: the per-app Caddy must not bind the admin endpoint
        # :2019, or the system reverse-proxy Caddy cannot start
        # (reproduced live 2026-12-28: ATTACH_PROXY bind conflict).
        f"printf '{{\\n\\tadmin off\\n}}\\n:%s {{\\n\\troot * %s\\n\\t@spa not file\\n\\trewrite @spa /%s\\n\\tfile_server\\n}}\\n' "
        f"{quote(str(port))} \"$root_abs\" \"$index_name\" > {quote(cfg)}; "
        f"\"$caddy_bin\" validate --config {quote(cfg)} --adapter caddyfile "
        f">/tmp/lf-static-validate.log 2>&1 || "
        f"{{ echo 'LAUNCHFORGE_CADDY_CONFIG_INVALID: generated static config rejected:' >&2; "
        f"cat /tmp/lf-static-validate.log >&2; cat -n {quote(cfg)} >&2; exit 1; }}; "
        f"chmod a+r {quote(cfg)} 2>/dev/null || true; "
        + _execstart_rewrite_shell(
            unit, f"$caddy_bin run --config {cfg} --adapter caddyfile")
        + _static_root_probe_shell(service, port, "static-root")
        + f"echo \"AI Doctor repaired static serving root to $root_rel with SPA fallback; health verified on port {port}\"; "
        "echo 'LAUNCHFORGE_FIX_VERIFIED static-root'")


INSTALL_REPAIR_MODES = frozenset({
    "legacy-peer-deps", "clean-cache", "registry-retry",
    "lockfile-fallback", "low-memory", "pip-retry",
})


def _repair_dependency_install(params, plan):
    """Prepare a dependency-install retry that can actually succeed.

    Writes a LaunchForge-owned marker in the release; the generated
    install step reads it and adds the approved flags (legacy peer deps,
    alternate registry, lockfile fallback, low-memory) without mutating
    user code or the committed lockfile (--package-lock=false). Cache
    modes also clean the package-manager cache (owned scratch only).
    """
    release, mode = params["release"], params["mode"]
    prep = {
        "clean-cache": (
            "npm cache clean --force >/dev/null 2>&1 || true; "
            "yarn cache clean >/dev/null 2>&1 || true; "
            "pnpm store prune >/dev/null 2>&1 || true; "
            "rm -rf node_modules/.cache 2>/dev/null || true; "),
        "low-memory": "rm -rf node_modules/.cache 2>/dev/null || true; ",
    }.get(mode, "")
    return (
        f"cd {quote(release)} && {prep}"
        f"printf '%s\n' {quote(mode)} > .launchforge-install-mode && "
        f"echo '[launchforge] AI Doctor: dependency install repair mode {mode} "
        "armed; retrying install in the same run'"
    )



# ── Python package allowlist: import name -> distribution name ─────────────
# INSTALL_PYTHON_PACKAGE may only install a distribution named here.  The AI
# selects the typed ``package`` parameter (an import name or the canonical
# distribution); anything else - a URL, a version pin, an arbitrary PyPI
# name - is rejected by the policy gate.  This covers the common
# import-name != distribution-name traps (yaml/PyYAML, PIL/Pillow, ...)
# plus the frameworks/servers a generated start command needs.
PYTHON_PACKAGE_ALLOWLIST: dict[str, str] = {
    "yaml": "PyYAML",
    "PIL": "Pillow",
    "cv2": "opencv-python-headless",
    "sklearn": "scikit-learn",
    "dotenv": "python-dotenv",
    "jose": "python-jose",
    "multipart": "python-multipart",
    "email_validator": "email-validator",
    "jwt": "PyJWT",
    "Crypto": "pycryptodome",
    "bs4": "beautifulsoup4",
    "dateutil": "python-dateutil",
    "MySQLdb": "mysqlclient",
    "psycopg2": "psycopg2-binary",
    "redis": "redis",
    "celery": "celery",
    "uvicorn": "uvicorn",
    "gunicorn": "gunicorn",
    "fastapi": "fastapi",
    "flask": "flask",
    "django": "django",
    "httpx": "httpx",
    "requests": "requests",
    "pydantic": "pydantic",
    "sqlalchemy": "sqlalchemy",
    "alembic": "alembic",
    "passlib": "passlib",
    "bcrypt": "bcrypt",
    "cryptography": "cryptography",
    "aiofiles": "aiofiles",
    "jinja2": "jinja2",
    "starlette": "starlette",
    "websockets": "websockets",
    "uvloop": "uvloop",
    "httptools": "httptools",
    "watchfiles": "watchfiles",
    "orjson": "orjson",
    "ujson": "ujson",
    "numpy": "numpy",
    "pandas": "pandas",
}


def _install_python_package(params: dict[str, Any], plan: dict[str, Any]) -> str:
    """Install one allowlisted distribution into the release venv only.

    ``params['package']`` has already been canonicalized to a distribution
    name from :data:`PYTHON_PACKAGE_ALLOWLIST` by the policy gate; it is
    still shell-quoted here.  Never system pip (PEP 668), never a URL or
    version specifier supplied by the AI.
    """
    release, package = params["release"], params["package"]
    return (
        f"cd {quote(release)} || {{ echo 'release directory missing' >&2; exit 1; }}; "
        "if [ ! -x .venv/bin/pip ]; then "
        "python3 -m venv .venv && .venv/bin/python -m pip install --quiet --upgrade pip || "
        "{ echo 'could not create the release virtualenv' >&2; exit 1; }; fi; "
        f".venv/bin/pip install --disable-pip-version-check {quote(package)} && "
        f"echo '[launchforge] AI Doctor: installed {package} into the release venv'"
    )


# ── REPAIR_ENTRYPOINT: platform-owned entrypoint scanner ───────────────────
# The scanner below is a fixed, platform-owned program embedded in the
# remediation template (heredoc).  The AI never supplies any of it: it only
# selects REPAIR_ENTRYPOINT with typed {service, release, slug, port}.
# The scanner AST-parses Python files (it never imports or executes user
# code), ranks FastAPI/Flask/Starlette/Django instances in any layout
# (main.py, src/app.py, backend/server.py, app/main.py, project/wsgi.py),
# falls back to Node package.json main/start + server/index/app.js, and
# writes ONLY LaunchForge-generated files: deploy/launchforge-entrypoint.json
# and deploy/launchforge-launcher.sh, plus the ExecStart/WorkingDirectory/
# Environment=PORT lines of the installed unit.  User code is untouched.
# If nothing is found it exits 1 listing the candidate files it saw, so the
# Doctor loop has evidence instead of a guess.
_ENTRYPOINT_SCANNER = r'''
import ast
import json
import os
import re
import shlex
import sys
from pathlib import Path

root = Path(sys.argv[1]).resolve()
port = int(sys.argv[2])
slug = sys.argv[3]
unit_path = Path(sys.argv[4])
service = sys.argv[5]

SKIP_DIRS = {".venv", "venv", "node_modules", ".git", "__pycache__",
             ".next", ".nuxt", "dist", "build", "site-packages", ".tox",
             ".mypy_cache", ".pytest_cache", "deploy", ".idea", ".vscode"}
MAX_FILES = 4000
MAX_DEPTH = 6
MAX_BYTES = 512 * 1024
CONSTRUCTORS = {"FastAPI": "fastapi", "Starlette": "starlette",
                "Flask": "flask",
                "get_wsgi_application": "django-wsgi",
                "get_asgi_application": "django-asgi"}
FRAMEWORK_MODULES = {"fastapi", "flask", "starlette", "django"}
BASE_SCORE = {"fastapi": 100, "starlette": 95, "django-asgi": 92,
              "flask": 90, "django-wsgi": 88, "factory": 70, "script": 40}
STEM_BONUS = {"main": 30, "app": 28, "server": 26, "wsgi": 30, "asgi": 30,
              "application": 20, "index": 18, "run": 15, "api": 14,
              "manage": 2}
ATTR_BONUS = {"app": 15, "application": 15, "server": 8, "api": 8,
              "create_app": 10, "make_app": 10}
DIR_BONUS = {"backend": 6, "src": 4, "api": 4, "app": 3, "server": 4}
PENALTY_DIRS = {"tests", "test", "examples", "example", "docs", "fixtures",
                "migrations", "scripts"}

py_files = []
package_jsons = []
js_files = []
scanned = 0
for dirpath, dirnames, filenames in os.walk(root):
    current = Path(dirpath)
    rel_dir = current.relative_to(root)
    depth = 0 if str(rel_dir) == "." else len(rel_dir.parts)
    dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
    if depth >= MAX_DEPTH:
        dirnames[:] = []
    for name in sorted(filenames):
        if scanned >= MAX_FILES:
            break
        path = current / name
        if name.endswith(".py"):
            py_files.append(path)
            scanned += 1
        elif name == "package.json":
            package_jsons.append(path)
            scanned += 1
        elif name.endswith((".js", ".cjs", ".mjs")):
            js_files.append(path)
            scanned += 1


def rel_posix(path):
    rel = path.relative_to(root)
    return "." if str(rel) == "." else rel.as_posix()


def module_and_pythonpath(path):
    # Package root is the highest ancestor (below root) whose directory is
    # a package (__init__.py present); PYTHONPATH points at its parent, so
    # src/app/main.py -> module app.main with PYTHONPATH=<root>/src, while
    # backend/server.py (no __init__.py) -> module server, PYTHONPATH=
    # <root>/backend, and app/main.py -> app.main, PYTHONPATH=<root>.
    package_parts = []
    cursor = path.parent
    while cursor != root and (cursor / "__init__.py").is_file():
        package_parts.insert(0, cursor.name)
        cursor = cursor.parent
    parts = list(package_parts)
    if path.stem != "__init__":
        parts.append(path.stem)
    if not parts or not all(part.isidentifier() for part in parts):
        return None, None
    return ".".join(parts), cursor


def score_for(path, framework, attr):
    rel = path.relative_to(root)
    stem = path.parent.name if path.stem == "__init__" else path.stem
    score = BASE_SCORE[framework] + STEM_BONUS.get(stem, 0)
    score += ATTR_BONUS.get(attr, 0)
    score -= 4 * (len(rel.parts) - 1)
    if len(rel.parts) == 1:
        score += 10
    for part in rel.parts[:-1]:
        score += DIR_BONUS.get(part, 0)
        if part in PENALTY_DIRS:
            score -= 80
    if stem.startswith("test_") or stem.endswith("_test"):
        score -= 80
    return score


candidates = []
for path in py_files:
    try:
        if path.stat().st_size > MAX_BYTES:
            continue
        source = path.read_bytes().decode("utf-8-sig", errors="replace")
        tree = ast.parse(source)
    except (OSError, SyntaxError, ValueError):
        continue
    alias = {}
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                imported.add(item.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
            for item in node.names:
                if item.name in CONSTRUCTORS:
                    alias[item.asname or item.name] = item.name
    module, pythonpath_dir = module_and_pythonpath(path)
    if module is None:
        continue

    def call_framework(call):
        func = call.func
        if isinstance(func, ast.Name):
            name = alias.get(func.id, func.id)
            return CONSTRUCTORS.get(name)
        if isinstance(func, ast.Attribute) and func.attr in CONSTRUCTORS:
            if isinstance(func.value, ast.Name) and (
                    func.value.id in FRAMEWORK_MODULES
                    or func.attr.startswith("get_")):
                return CONSTRUCTORS[func.attr]
        return None

    for node in tree.body:  # top-level only: factory locals are not attrs
        targets = []
        value = None
        if isinstance(node, ast.Assign):
            targets = [t.id for t in node.targets if isinstance(t, ast.Name)]
            value = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            targets = [node.target.id]
            value = node.value
        if targets and isinstance(value, ast.Call):
            framework = call_framework(value)
            if framework is None and path.stem in ("wsgi", "asgi") \
                    and "application" in targets:
                framework = "django-" + path.stem
            if framework:
                for attr in targets:
                    if attr.isidentifier():
                        candidates.append({
                            "kind": "python", "framework": framework,
                            "module": module, "attr": attr,
                            "pythonpath": rel_posix(pythonpath_dir),
                            "workdir": rel_posix(pythonpath_dir),
                            "entry_file": rel_posix(path),
                            "score": score_for(path, framework, attr)})
        elif isinstance(node, ast.FunctionDef) and node.name in (
                "create_app", "make_app", "create_application"):
            returns_app = any(
                isinstance(sub, ast.Return) and isinstance(sub.value, ast.Call)
                and call_framework(sub.value) for sub in ast.walk(node))
            if returns_app or imported & FRAMEWORK_MODULES:
                candidates.append({
                    "kind": "python", "framework": "factory",
                    "module": module, "attr": node.name,
                    "pythonpath": rel_posix(pythonpath_dir),
                    "workdir": rel_posix(pythonpath_dir),
                    "entry_file": rel_posix(path),
                    "score": score_for(path, "factory", node.name)})
        elif isinstance(node, ast.If):
            test = node.test
            is_main = (isinstance(test, ast.Compare)
                       and isinstance(test.left, ast.Name)
                       and test.left.id == "__name__")
            runs_server = any(
                isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute)
                and sub.func.attr in ("run", "serve", "run_simple")
                for sub in ast.walk(node))
            if is_main and runs_server and path.stem != "manage":
                candidates.append({
                    "kind": "script", "framework": "script",
                    "module": module, "attr": "",
                    "pythonpath": rel_posix(pythonpath_dir),
                    "workdir": rel_posix(path.parent),
                    "entry_file": rel_posix(path),
                    "score": score_for(path, "script", "")})


def resolve_node_entry(base_dir, value):
    if not value or any(c in value for c in "\n\r\0"):
        return None
    candidate = (base_dir / value).resolve()
    try:
        candidate.relative_to(root)
    except ValueError:
        return None
    for option in (candidate,
                   candidate.with_suffix(".js"),
                   candidate.with_suffix(".cjs"),
                   candidate.with_suffix(".mjs"),
                   candidate / "index.js"):
        if option.is_file():
            return option
    return None


def node_candidate():
    def pkg_rank(path):
        rel = path.parent.relative_to(root)
        head = rel.parts[0] if rel.parts else ""
        return (0 if not rel.parts else
                1 if head in ("backend", "server", "api") else
                2 if head == "src" else 3, len(rel.parts), rel.as_posix())

    for pkg_path in sorted(package_jsons, key=pkg_rank):
        try:
            data = json.loads(pkg_path.read_bytes().decode(
                "utf-8-sig", errors="replace"))
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict):
            continue
        entry = resolve_node_entry(pkg_path.parent, str(data.get("main") or ""))
        if entry is None:
            start = str((data.get("scripts") or {}).get("start") or "")
            match = re.search(
                r"\b(?:node|nodemon)(?:\.exe)?\s+"
                r"(?:--[\w-]+(?:=\S+)?\s+)*([^\s;&|'\"]+)", start)
            if match:
                entry = resolve_node_entry(pkg_path.parent, match.group(1))
        if entry is not None:
            return {"kind": "node", "framework": "node", "module": "",
                    "attr": "", "pythonpath": ".",
                    "workdir": rel_posix(pkg_path.parent),
                    "entry_file": rel_posix(entry), "score": 60}
    entry_names = ("server.js", "index.js", "app.js", "main.js",
                   "server.cjs", "index.cjs", "app.cjs",
                   "server.mjs", "index.mjs", "app.mjs")
    search_dirs = [root, root / "backend", root / "server", root / "src"]
    for directory in search_dirs:
        for name in entry_names:
            entry = directory / name
            if entry.is_file():
                return {"kind": "node", "framework": "node", "module": "",
                        "attr": "", "pythonpath": ".",
                        "workdir": rel_posix(directory),
                        "entry_file": rel_posix(entry), "score": 55}
    return None


chosen = None
if candidates:
    candidates.sort(key=lambda c: (-c["score"], len(c["entry_file"]),
                                   c["entry_file"], c["attr"]))
    chosen = candidates[0]
else:
    chosen = node_candidate()

if chosen is None:
    seen = sorted([rel_posix(p) for p in py_files]
                  + [rel_posix(p) for p in package_jsons]
                  + [rel_posix(p) for p in js_files
                     if p.stem in ("server", "index", "app", "main")])
    print("LAUNCHFORGE_ENTRYPOINT_NOT_FOUND: no FastAPI/Flask/Starlette/"
          "Django instance or Node entry file found in the release",
          file=sys.stderr)
    print("candidate files seen (%d scanned):" % scanned, file=sys.stderr)
    for name in seen[:50]:
        print("  " + name, file=sys.stderr)
    if not seen:
        print("  (none)", file=sys.stderr)
    sys.exit(1)

target = ("%s:%s" % (chosen["module"], chosen["attr"])
          if chosen["module"] and chosen["attr"] else chosen["entry_file"])
deploy_dir = root / "deploy"
deploy_dir.mkdir(parents=True, exist_ok=True)
marker = {
    "discovered_by": "launchforge-doctor REPAIR_ENTRYPOINT",
    "kind": chosen["kind"], "framework": chosen["framework"],
    "module": chosen["module"], "attr": chosen["attr"], "target": target,
    "pythonpath": chosen["pythonpath"], "workdir": chosen["workdir"],
    "entry_file": chosen["entry_file"], "port": port, "slug": slug,
    "service": service,
}
(deploy_dir / "launchforge-entrypoint.json").write_text(
    json.dumps(marker, indent=2, sort_keys=True) + "\n", encoding="utf-8")

workdir_abs = root if chosen["workdir"] == "." else root / chosen["workdir"]
entry_abs = root / chosen["entry_file"]
lines = [
    "#!/bin/sh",
    "# Generated by LaunchForge Doctor (REPAIR_ENTRYPOINT). Do not edit:",
    "# discovered entrypoint %s (%s) in %s." % (
        target, chosen["framework"], chosen["entry_file"]),
    "set -eu",
    "cd " + shlex.quote(str(workdir_abs)),
    'PORT="${PORT:-%d}"' % port,
    "export PORT",
    'HOST="${HOST:-0.0.0.0}"',
    "export HOST",
]
if chosen["kind"] in ("python", "script"):
    pythonpath_abs = (root if chosen["pythonpath"] == "."
                      else root / chosen["pythonpath"])
    lines.append("PYTHONPATH=%s\"${PYTHONPATH:+:$PYTHONPATH}\""
                 % shlex.quote(str(pythonpath_abs)))
    lines.append("export PYTHONPATH")
venv_bin = root / ".venv" / "bin"
alt_venv_bin = root / "venv" / "bin"


if chosen["framework"] in ("fastapi", "starlette", "django-asgi"):
    # $PORT must expand in the launcher shell, so it is rendered quoted
    # for the shell ("$PORT"), never baked in as a literal.
    for bin_dir in (venv_bin, alt_venv_bin):
        lines.append(
            "if [ -x %s ]; then exec %s %s --host 0.0.0.0 "
            "--port \"$PORT\"; fi" % (shlex.quote(str(bin_dir / "uvicorn")),
                                      shlex.quote(str(bin_dir / "uvicorn")),
                                      shlex.quote(target)))
    lines.append("exec python3 -m uvicorn %s --host 0.0.0.0 "
                 "--port \"$PORT\"" % shlex.quote(target))
elif chosen["framework"] in ("flask", "django-wsgi", "factory"):
    gunicorn_target = target + "()" if chosen["framework"] == "factory" else target
    for bin_dir in (venv_bin, alt_venv_bin):
        lines.append(
            "if [ -x %s ]; then exec %s --bind \"0.0.0.0:$PORT\" %s; fi"
            % (shlex.quote(str(bin_dir / "gunicorn")),
               shlex.quote(str(bin_dir / "gunicorn")),
               shlex.quote(gunicorn_target)))
    if chosen["framework"] in ("flask", "factory"):
        for bin_dir in (venv_bin, alt_venv_bin):
            lines.append(
                "if [ -x %s ]; then exec %s --app %s run --host 0.0.0.0 "
                "--port \"$PORT\"; fi" % (shlex.quote(str(bin_dir / "flask")),
                                          shlex.quote(str(bin_dir / "flask")),
                                          shlex.quote(target)))
        lines.append("exec python3 -m flask --app %s run --host 0.0.0.0 "
                     "--port \"$PORT\"" % shlex.quote(target))
    else:
        lines.append("exec python3 -m gunicorn --bind \"0.0.0.0:$PORT\" %s"
                     % shlex.quote(gunicorn_target))
elif chosen["kind"] == "script":
    for bin_dir in (venv_bin, alt_venv_bin):
        lines.append("if [ -x %s ]; then exec %s %s; fi" % (
            shlex.quote(str(bin_dir / "python")),
            shlex.quote(str(bin_dir / "python")),
            shlex.quote(str(entry_abs))))
    lines.append("exec python3 %s" % shlex.quote(str(entry_abs)))
else:  # node
    lines.append("exec node %s" % shlex.quote(str(entry_abs)))

launcher = deploy_dir / "launchforge-launcher.sh"
launcher.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
os.chmod(launcher, 0o755)

# Rewrite only ExecStart/WorkingDirectory/Environment=PORT in the installed
# unit; every other line (User, EnvironmentFile, Restart, ...) is preserved.
if unit_path.is_file():
    unit_lines = unit_path.read_text(
        encoding="utf-8", errors="replace").replace("\r\n", "\n").splitlines()
else:
    unit_lines = ["[Unit]", "Description=LaunchForge %s" % slug,
                  "After=network.target", "", "[Service]", "Type=simple",
                  "Restart=on-failure", "", "[Install]",
                  "WantedBy=multi-user.target"]
kept = [line for line in unit_lines
        if not line.startswith(("ExecStart=", "WorkingDirectory=",
                                "Environment=PORT="))]
inserted = [
    "WorkingDirectory=%s" % root,
    "Environment=PORT=%d" % port,
    "ExecStart=/bin/sh %s" % launcher,
]
if "[Service]" in kept:
    index = kept.index("[Service]") + 1
    kept[index:index] = inserted
else:
    kept.extend(["", "[Service]"] + inserted)
unit_path.parent.mkdir(parents=True, exist_ok=True)
tmp_unit = unit_path.with_name(unit_path.name + ".launchforge-tmp")
tmp_unit.write_text("\n".join(kept) + "\n", encoding="utf-8", newline="\n")
os.chmod(tmp_unit, 0o644)
os.replace(tmp_unit, unit_path)

print("LAUNCHFORGE_ENTRYPOINT_DISCOVERED kind=%s framework=%s target=%s "
      "entry_file=%s pythonpath=%s workdir=%s" % (
          chosen["kind"], chosen["framework"], target,
          chosen["entry_file"], chosen["pythonpath"], chosen["workdir"]))
'''


def _repair_entrypoint(params: dict[str, Any], plan: dict[str, Any]) -> str:
    """Wrong ASGI/WSGI/Flask/Node entrypoint: rescan the release tree with
    the platform-owned scanner, regenerate the launcher + unit ExecStart,
    daemon-reload and restart only this deployment's own service.

    A restart that still fails (e.g. the next error is a missing package)
    does not fail the remediation: the step retry is the verification and
    its fresh journal is re-classified for the next bounded Doctor round.
    ``LAUNCHFORGE_SYSTEMD_UNIT_DIR`` is a platform/test override for the
    unit directory (default /etc/systemd/system); systemctl is resolved
    from PATH like every other template, so tests stub it via PATH.
    """
    service, release, slug = params["service"], params["release"], params["slug"]
    port = int(params["port"])
    launcher = quote(release + "/deploy/launchforge-launcher.sh")
    return (
        f"if [ ! -d {quote(release)} ]; then "
        f"echo \"LAUNCHFORGE_RELEASE_MISSING: Release directory '{release}' does not exist.\" >&2; "
        "exit 1; fi; "
        'unit_dir="${LAUNCHFORGE_SYSTEMD_UNIT_DIR:-/etc/systemd/system}"; '
        f"unit=\"$unit_dir/{service}.service\"; "
        'mkdir -p "$unit_dir" || '
        "{ echo 'could not create the systemd unit directory' >&2; exit 1; }; "
        f"python3 - {quote(release)} {port} {quote(slug)} \"$unit\" {quote(service)} "
        "<<'LAUNCHFORGE_ENTRYPOINT_PY'\n"
        + _ENTRYPOINT_SCANNER.strip("\n") + "\n"
        "LAUNCHFORGE_ENTRYPOINT_PY\n"
        "scan_status=$?; "
        "if [ \"$scan_status\" != 0 ]; then exit \"$scan_status\"; fi; "
        f"sed -i 's/\\r$//' {launcher} && chmod 755 {launcher} || "
        "{ echo 'could not finalize the generated launcher' >&2; exit 1; }; "
        "systemctl daemon-reload || "
        "{ echo 'systemctl daemon-reload failed after entrypoint repair' >&2; exit 1; }; "
        f"systemctl reset-failed {quote(service)} >/dev/null 2>&1 || true; "
        f"systemctl restart {quote(service)} 2>&1 || true; "
        f"echo \"service state after entrypoint repair: "
        f"$(systemctl is-active {quote(service)} 2>/dev/null || echo unknown)\"; "
        "echo '[launchforge] AI Doctor: entrypoint rediscovered, generated "
        "launcher and unit ExecStart repaired, service restarted'"
    )


REMEDIATIONS: dict[str, RemediationSpec] = {
    spec.id: spec
    for spec in (
        RemediationSpec("INSTALL_SYSTEM_TOOL", "Install a known system tool from distribution packages",
                        True, {"tool": "tool"}, _install_tool_command),
        RemediationSpec("ENSURE_PACKAGE_MANAGER",
                        "Ensure/verify the project package manager via its strategy chain "
                        "(corepack -> npm global; pip -> poetry/pipenv/uv); deployment "
                        "falls back to npm/pip if the preferred manager cannot be provided",
                        True, {"manager": "manager"}, _ensure_package_manager),
        RemediationSpec("REINSTALL_VENV_TOOL", "Reinstall declared dependencies into the release venv",
                        True, {"tool": "tool", "release": "path"}, _reinstall_venv_tool),
        RemediationSpec("REPAIR_PERMISSIONS", "Create/repair the deployment directory and service ownership",
                        True, {"path": "path", "release": "optional_path", "user": "user"},
                        _repair_permissions),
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
        RemediationSpec("REPAIR_SERVICE_IDENTITY",
                        "Recreate the plan's system user/group and service directories (217/USER, 226/NAMESPACE)",
                        True, {"user": "user", "release": "optional_path", "path": "path"},
                        _repair_service_identity),
        RemediationSpec("REPAIR_WORKING_DIRECTORY",
                        "Repair WorkingDirectory traversal, ownership and the current pointer (200/CHDIR)",
                        True, {"release": "path", "current": "optional_path", "path": "path",
                               "user": "user"}, _repair_working_directory),
        RemediationSpec("REPAIR_LAUNCHER",
                        "Make the generated launcher executable and strip CRLF (203/EXEC permission, exec format)",
                        True, {"release": "path"}, _repair_launcher),
        RemediationSpec("RESET_FAILED_SERVICE",
                        "Reload unit definitions and clear failed/start-limit state",
                        True, {"service": "service"}, _reset_failed_service),
        RemediationSpec("REINSTALL_SERVICE_UNIT",
                        "Reinstall the generated systemd unit artifact from the release (unit not found)",
                        True, {"release": "path", "service": "service", "slug": "slug"},
                        _reinstall_service_unit),
        RemediationSpec("NORMALIZE_UNIT_PLACEHOLDERS",
                        "Rewrite unexpanded $PORT/$HOST in the installed unit and generated "
                        "launcher to ${PORT}/${HOST}, pin Environment=PORT to the assigned "
                        "port, daemon-reload and restart the owned service",
                        True, {"service": "service", "release": "optional_path",
                               "slug": "slug", "port": "port"},
                        _normalize_unit_placeholders),
        RemediationSpec("REINSTALL_PYTHON_DEPENDENCIES",
                        "Reinstall declared Python dependencies into the release venv (No module named)",
                        True, {"release": "path"}, _reinstall_python_dependencies),
        RemediationSpec("REINSTALL_NODE_DEPENDENCIES",
                        "Reinstall declared Node dependencies from the lockfile (Cannot find module)",
                        True, {"release": "path"}, _reinstall_node_dependencies),
        RemediationSpec("REPAIR_CADDY_CONFIG",
                        "Validate generated Caddyfile with evidence, regenerate minimal "
                        "known-good http-only config if invalid, validate whole config, "
                        "reload and verify (modes: validate/minimal/bypass)",
                        True, {"release": "path", "slug": "slug", "mode": "caddy_mode"},
                        _repair_caddy_config),
        RemediationSpec("SERVE_STATIC_FALLBACK",
                        "Last-resort static serving via python3 http.server on the "
                        "assigned port, verified by HTTP probe",
                        True, {"service": "service", "release": "path", "port": "port"},
                        _serve_static_fallback),
        RemediationSpec("REPAIR_NGINX_CONFIG",
                        "Validate, install and reload the generated nginx site config",
                        True, {"release": "path", "slug": "slug"}, _repair_nginx_config),
        RemediationSpec("REPAIR_ENV_FILE",
                        "Recreate the runtime environment file with mode 600 (EnvironmentFile missing)",
                        True, {"path": "path", "user": "user"}, _repair_env_file),
        RemediationSpec("CREATE_MISSING_DIRECTORY",
                        "Create a startup-required directory inside the release "
                        "(StaticFiles/static/uploads) and restart the owned service",
                        True, {"service": "service", "release": "path",
                               "path": "path"}, _create_missing_directory),
        RemediationSpec("RESTORE_MISSING_STATIC_FILE",
                        "Copy a same-named file from elsewhere in the "
                        "release to the path the app expects and restart",
                        True, {"service": "service", "release": "path",
                               "path": "path"}, _restore_missing_static_file),
        RemediationSpec("INITIALIZE_APP_DATABASE",
                        "Create missing SQLite tables via the app's own "
                        "SQLAlchemy metadata (db.create_all) and restart",
                        True, {"service": "service", "release": "path"},
                        _initialize_app_database),
        RemediationSpec("REPAIR_DNS",
                        "Configure DNS resolvers when none are configured",
                        True, {}, _repair_dns),
        RemediationSpec("OPEN_FIREWALL_PORT",
                        "Open the published port in the active ufw/firewalld firewall",
                        True, {"port": "port"}, _open_firewall_port),
        RemediationSpec("REPAIR_STATIC_ROOT",
                        "Point generated serving config at the real build output "
                        "(dist/build/out/public) with SPA fallback and restart",
                        True, {"service": "service", "release": "path", "port": "port"},
                        _repair_static_root),
        RemediationSpec("BUILD_STATIC_OUTPUT",
                        "Run the project's own build script (manager by lockfile) "
                        "to produce missing static output, then re-serve",
                        True, {"release": "path"}, _build_static_output),
        RemediationSpec("REPAIR_DEPENDENCY_INSTALL",
                        "Arm an approved dependency-install repair mode (legacy peer "
                        "deps, cache clean, registry retry, lockfile fallback, "
                        "low-memory) and retry the install in the same run; user "
                        "code and lockfile are never mutated",
                        True, {"release": "path", "mode": "install_mode"},
                        _repair_dependency_install),
        RemediationSpec("REPAIR_ENTRYPOINT",
                        "Rediscover the real ASGI/WSGI/Flask/Node entrypoint by scanning "
                        "the release tree, regenerate deploy/launchforge-launcher.sh and "
                        "the unit ExecStart/WorkingDirectory/Environment=PORT, "
                        "daemon-reload and restart the owned service; user code untouched",
                        True, {"service": "service", "release": "path",
                               "slug": "slug", "port": "port"},
                        _repair_entrypoint),
        RemediationSpec("INSTALL_PYTHON_PACKAGE",
                        "Install one allowlisted Python distribution (import->distribution "
                        "allowlist) into the release venv",
                        True, {"release": "path", "package": "package"},
                        _install_python_package),
        RemediationSpec("ROLLBACK_TO_PREVIOUS_RELEASE",
                        "Roll back to the previous known-good release recorded at activation",
                        True, {"path": "path", "release": "path", "current": "path",
                               "service": "service", "slug": "slug", "user": "user",
                               "port": "port"}, _rollback_to_previous_release),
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
    if kind == "optional_path":
        if value in ("", None):
            return ""
        if not isinstance(value, str) or not _SAFE_PATH.match(value) or ".." in value:
            raise PolicyViolation(f"parameter '{name}' is not a safe absolute path: {value!r}")
        return value
    if kind == "package":
        # Accept an allowlisted import name (yaml) or its canonical
        # distribution (PyYAML); canonicalize to the distribution.  URLs,
        # version pins, extras and arbitrary PyPI names are rejected.
        if isinstance(value, str):
            if value in PYTHON_PACKAGE_ALLOWLIST:
                return PYTHON_PACKAGE_ALLOWLIST[value]
            for distribution in set(PYTHON_PACKAGE_ALLOWLIST.values()):
                if value.lower() == distribution.lower():
                    return distribution
        raise PolicyViolation(
            f"parameter '{name}' is not an allowlisted Python package: {value!r}")
    if kind == "manager":
        try:
            from .package_managers import ALL_MANAGERS
        except ImportError:
            from package_managers import ALL_MANAGERS
        if not isinstance(value, str) or value not in ALL_MANAGERS or value in {"unknown", "none"}:
            raise PolicyViolation(f"parameter '{name}' is not an approved package manager: {value!r}")
        return value
    if kind == "caddy_mode":
        if value not in CADDY_REPAIR_MODES:
            raise PolicyViolation(f"parameter '{name}' is not an approved caddy mode: {value!r}")
        return value
    if kind == "install_mode":
        if value not in INSTALL_REPAIR_MODES:
            raise PolicyViolation(f"parameter '{name}' is not an approved install mode: {value!r}")
        return value
    if kind in {"service", "slug"}:
        if not isinstance(value, str) or not _SAFE_SERVICE.match(value):
            raise PolicyViolation(f"parameter '{name}' is not a safe service name: {value!r}")
        return value
    if kind == "user":
        if (not isinstance(value, str) or len(value) > 32
                or not re.match(r"^[a-z_][a-z0-9_-]*$", value)):
            raise PolicyViolation(f"parameter '{name}' is not a safe system user name: {value!r}")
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
        if isinstance(value, str) and value and _METACHARS.search(value):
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
    # Human root-cause sentence and fine-grained signature for diagnostics.
    root_cause: str = ""
    signature: str = ""
    # Exact next action when no (further) approved fix applies.
    next_action: str = ""
    # Original exact action, surfaced only after the approved fix was
    # tried and the same cause remains (genuine external/user need).
    exhausted_action: str = ""

    def request(self) -> dict[str, Any]:
        return {
            "remediationId": self.remediation_id,
            "params": dict(self.params),
            "owner": self.owner,
            "confidence": self.confidence,
        }

    @property
    def action(self) -> str:
        return self.next_action or self.user_action


_EXEC_MISSING = re.compile(
    r"LAUNCHFORGE_EXEC_MISSING:[^\n]*?'([^']+)'|Missing executable:\s*(\S+)|"
    r"(?:^|\s)([A-Za-z0-9._+-]+): command not found|"
    # /usr/bin/env: 'uvicorn': No such file or directory (curly quotes too) -
    # the venv tool exists but systemd PATH cannot see it (E2E finding).
    r"/usr/bin/env:\s*['\u2018]([A-Za-z0-9._+-]+)['\u2019]: No such file or directory", re.M)
_EXEC_PATH = re.compile(
    r"Failed to execute ([^\s:]+)|Unable to locate executable '([^']+)'|"
    r"exec(?:ute)?[^\n:]*:\s*([^\s:]+): (?:No such file|Permission denied)", re.I)
_MODULE_PY = re.compile(r"No module named ['\"]?([A-Za-z0-9_.]+)['\"]?")
_MODULE_NODE = re.compile(r"Cannot find module ['\"]([^'\"]+)['\"]")
_ENV_VAR = re.compile(
    r"(?:Missing required environment variable|required environment variable|"
    r"environment variable)[:\s]+['\"]?([A-Z][A-Z0-9_]{2,})|"
    r"KeyError:\s*['\"]([A-Z][A-Z0-9_]{2,})['\"]|"
    r"\b([A-Z][A-Z0-9_]{2,})\s+(?:is\s+)?(?:not set|is missing|must be set)\b")
_LISTENING_PORT = re.compile(
    r"(?:Uvicorn running on|listening on|server (?:started|listening)|"
    r"started server process|Application startup complete)[^\n]*?:(\d{2,5})\b", re.I)
# Unexpanded placeholder evidence. systemd substitutes $PORT only as a
# whole word, so an *embedded* form in ExecStart (":$PORT", "0.0.0.0:$PORT",
# "--port=$PORT", "$HOST:$PORT") reaches the app literally. A whole-word
# "--port $PORT" is valid systemd and is not evidence on its own. The
# error-context form covers apps that name the literal placeholder in
# their rejection ("invalid listener address :$PORT", "'$PORT' is not a
# valid integer", ERR_SOCKET_BAD_PORT ... $PORT).
_PLACEHOLDER_EXECSTART = re.compile(
    r"(?m)^ExecStart[^\n]*?(?:[^\s=]\$(PORT|HOST)\b|=\$(PORT|HOST)\b"
    r"|\$(PORT|HOST)[^\sA-Za-z0-9_])")
_PLACEHOLDER_ERROR = re.compile(
    r"(?i)(?:invalid|not a valid|unexpanded|bad port|for input string|"
    r"number ?format|failed to parse|could not parse)[^\n]*\$(PORT|HOST)\b"
    r"|\$(PORT|HOST)\b[^\n]*(?:invalid|not a valid|unexpanded|bad port)")
# Entrypoint-import signatures.  A generated start command naming the wrong
# module/attr/file (app.main when the app is main.py, src/app.py,
# backend/server.py, ...) crash-loops with one of these; the fix is always
# REPAIR_ENTRYPOINT (rescan + regenerate), never a generic restart and
# never a manual instruction.  These are checked before the generic
# systemd/module signatures so the root cause outranks the wrapper.
_ENTRYPOINT_STRONG = re.compile(
    r"error loading asgi app|could not import module|"
    r"failed to find flask application|could not locate a flask application|"
    r"failed to find application or factory|"
    r"error: while importing [^\n]*flask|"
    r"no module named ['\"]?[\w.]*\.(?:wsgi|asgi)['\"]?|"
    r"importerror[^\n]*(?:wsgi|asgi)|"
    r"module ['\"][\w.]+['\"] has no attribute ['\"]\w+['\"]", re.I)
_CANNOT_IMPORT_NAME = re.compile(
    r"cannot import name ['\"](\w+)['\"] from ['\"]([\w.]+)['\"]", re.I)
_EXECSTART_TARGET = re.compile(
    r"(?m)^ExecStart[^\n]*?(?:uvicorn|gunicorn|flask\s+--app)\s+"
    r"(?:--[\w-]+(?:=\S+)?\s+)*['\"]?([\w.]+):(\w+)")
_SYNTAX_LOCATION = re.compile(r'File "([^"]+)", line (\d+)')
# Module roots that name the project's own layout, not a PyPI package.
_LOCAL_MODULE_ROOTS = frozenset({
    "app", "main", "server", "src", "backend", "api", "wsgi", "asgi",
    "manage", "run", "index", "application", "web", "core", "project",
})
_ENTRY_MODULE_LEAVES = frozenset({
    "main", "app", "server", "wsgi", "asgi", "application", "run", "index",
    "api",
})
_NODE_ENTRY_STEMS = frozenset({"server", "index", "app", "main"})
_DB_URL_ENV = re.compile(
    r"\b(DATABASE_URL|REDIS_URL|MONGODB_URI|MONGO_URI|MYSQL_URL|"
    r"POSTGRES_URL|AMQP_URL)\b[^\n]{0,60}?"
    r"(?:not set|is missing|missing|required|empty|not configured|"
    r"must be set|is not defined)|"
    r"(?:missing|required|not set)[^\n]{0,60}?"
    r"\b(DATABASE_URL|REDIS_URL|MONGODB_URI|MONGO_URI|MYSQL_URL|"
    r"POSTGRES_URL|AMQP_URL)\b", re.I)
_NATIVE_LIB = re.compile(
    r"(lib[\w.+-]+\.so(?:\.\d+)*)[:\s][^\n]*"
    r"(?:cannot open shared object|no such file)|"
    r"cannot open shared object file[^\n]*?(lib[\w.+-]+\.so(?:\.\d+)*)", re.I)
# Shared library -> distribution package that provides it (exact action).
_NATIVE_LIB_PACKAGES = {
    "libGL.so.1": "libgl1", "libglib-2.0.so.0": "libglib2.0-0",
    "libpq.so.5": "libpq5", "libmysqlclient.so.21": "libmysqlclient21",
    "libssl.so.3": "libssl3", "libffi.so.8": "libffi8",
    "libxml2.so.2": "libxml2", "libxslt.so.1": "libxslt1.1",
    "libjpeg.so.8": "libjpeg8", "libpng16.so.16": "libpng16-16",
    "libsndfile.so.1": "libsndfile1", "libgomp.so.1": "libgomp1",
}


def _service_user(plan: dict[str, Any], resources: dict[str, Any]) -> str:
    recorded = str(resources.get("service_user") or "")
    if recorded and len(recorded) <= 32 and re.match(r"^[a-z_][a-z0-9_-]*$", recorded):
        return recorded
    service = str(resources.get("service_name") or "")
    if service:
        try:
            from .deployment_resources import system_identity
        except ImportError:
            from deployment_resources import system_identity
        return system_identity(service)
    return "launchforge-app"


def classify_failure(step_id: str, output: str, plan: dict[str, Any]) -> Diagnosis | None:
    """Map a step failure to an approved remediation, or a precise user action.

    Returns None when nothing is recognised (caller reports the raw reason
    with the collected journal excerpt). Infrastructure causes get a
    remediation; user-code causes get owner=USER and no remediation, so the
    policy gate refuses to touch them. ``output`` may be the step output
    alone or step output plus collected diagnostics (journal, unit file,
    port status); signatures are ordered most-specific first so a journal
    root cause always outranks the generic "failed to start" wrapper.
    """
    text = output or ""
    low = text.lower()
    resources = plan.get("resources") or {}
    release = str(resources.get("release_directory") or "")
    deployment_path = str(resources.get("deployment_path") or "/opt/launchforge")
    service = str(resources.get("service_name") or "")
    slug = str(resources.get("app_slug") or "application")
    if not _SAFE_SERVICE.match(slug):
        slug = "application"
    current = str(resources.get("current_symlink") or "")
    env_file = str(resources.get("env_file_path") or "")
    host_port = resources.get("host_port") if isinstance(resources.get("host_port"), int) else 0
    user = _service_user(plan, resources)
    safe_release = release if _SAFE_PATH.match(release or "") else ""
    safe_current = current if _SAFE_PATH.match(current or "") else ""

    def diag(classification, owner, confidence, remediation_id, params=None,
             root_cause="", signature="", next_action=""):
        # A failure with an approved remediation is fixed by the AI Doctor
        # in-run; the user must never be instructed to perform it manually.
        # The stored next_action therefore describes the automatic repair
        # (shown if approved fixes are exhausted), not a manual task.
        exhausted_action = next_action if remediation_id and owner != "USER" else ""
        if remediation_id and owner != "USER" and not next_action.startswith("AI Doctor"):
            spec = REMEDIATIONS.get(remediation_id)
            detail = f" ({spec.description})" if spec else ""
            next_action = (
                f"AI Doctor applies approved fix {remediation_id}{detail} "
                "automatically, verifies it, and retries this step in the "
                "same run; no manual action is needed.")
        return Diagnosis(
            classification, owner, confidence, remediation_id, params or {},
            user_action=next_action if owner == "USER" else "",
            root_cause=root_cause, signature=signature, next_action=next_action,
            exhausted_action=exhausted_action)

    def entrypoint_diag(root_cause: str, signature: str) -> Diagnosis:
        port = host_port or (
            resources.get("app_port") if isinstance(resources.get("app_port"), int) else 0)
        if service and _SAFE_SERVICE.match(service) and safe_release and port:
            return diag("ENTRYPOINT", "LAUNCHFORGE", 0.95, "REPAIR_ENTRYPOINT",
                        {"service": service, "release": safe_release,
                         "slug": slug, "port": int(port)},
                        root_cause=root_cause, signature=signature,
                        next_action=(
                            "AI Doctor rescans the release tree for the real "
                            "FastAPI/Flask/Starlette/Django/Node entrypoint, "
                            "regenerates the launcher and unit ExecStart, restarts "
                            "the service and retries this step in the same run; "
                            "no project change is needed."))
        return diag("ENTRYPOINT", "LAUNCHFORGE", 0.9, None,
                    root_cause=root_cause, signature=signature,
                    next_action=(
                        "Redeploy so LaunchForge can rediscover the entrypoint "
                        "and regenerate the launcher/unit, then retry; "
                        "no project change is needed."))

    def install_package_diag(module_name: str, distribution: str) -> Diagnosis:
        if safe_release:
            return diag("DEPENDENCY", "INFRA", 0.92, "INSTALL_PYTHON_PACKAGE",
                        {"release": safe_release, "package": distribution},
                        root_cause=(
                            f"The application crashed with ModuleNotFoundError: "
                            f"No module named '{module_name}', provided by the "
                            f"allowlisted distribution '{distribution}'."),
                        signature=f"module-not-found:{module_name}",
                        next_action=(
                            f"AI Doctor installs {distribution} into the release "
                            "venv, verifies it, and retries this step in the same "
                            f"run; if it recurs, add {distribution} to "
                            "requirements.txt and commit it."))
        return diag("DEPENDENCY", "USER", 0.9, None,
                    root_cause=f"No module named '{module_name}' (distribution '{distribution}').",
                    signature=f"module-not-found:{module_name}",
                    next_action=f"Add {distribution} to requirements.txt, commit it, and retry.")

    # ── Unexpanded $PORT/$HOST placeholder (fixable in-run) ───────────────
    # Checked first for service steps: the collected unit file is direct
    # evidence, and this LaunchForge-generated defect must be repaired and
    # the same step retried in this run - never reported as "update and
    # retry". It outranks a traceback in the same journal because the app
    # may have crashed *on* the literal placeholder; if a genuine code
    # error remains after normalization, the retry surfaces it and stops.
    if step_id in {"START_SERVICE", "VERIFY_HEALTH", "INSTALL_SERVICE_UNIT"}:
        placeholder = _PLACEHOLDER_EXECSTART.search(text) or _PLACEHOLDER_ERROR.search(text)
        if placeholder:
            name = next((g for g in placeholder.groups() if g), "PORT")
            port = host_port or (
                resources.get("app_port") if isinstance(resources.get("app_port"), int) else 0)
            signature = ("execstart-unexpanded-port" if name == "PORT"
                         else "execstart-unexpanded-host")
            root_cause = (
                f"The service start command contained an unexpanded ${name} placeholder "
                f"(systemd only substitutes ${name} as a whole word, so embedded forms "
                f"like :${name} or --port=${name} reach the application literally), "
                "so the server rejected its listen address.")
            if service and _SAFE_SERVICE.match(service) and port:
                return diag("SYSTEMD", "LAUNCHFORGE", 0.95,
                            "NORMALIZE_UNIT_PLACEHOLDERS",
                            {"service": service, "release": safe_release,
                             "slug": slug, "port": int(port)},
                            root_cause=root_cause, signature=signature,
                            next_action=(
                                "AI Doctor rewrites $PORT/$HOST to ${PORT}/${HOST} in the "
                                "installed unit and generated launcher, pins "
                                f"Environment=PORT={int(port)}, restarts the service and "
                                "retries this step in the same run; no project change "
                                "is needed."))
            return diag("SYSTEMD", "LAUNCHFORGE", 0.9, None,
                        root_cause=root_cause, signature=signature,
                        next_action=(
                            "Redeploy so the generated unit is normalized "
                            "($PORT rewritten to ${PORT}) and installed, then retry; "
                            "no project change is needed."))

    # ── Syntax error in user code (exact file+line, never auto-edited) ────
    # Checked before entrypoint repair: uvicorn wrapping a SyntaxError in
    # "Error loading ASGI app" is still the project's own code, and
    # rescanning would rediscover the same broken file.
    if "syntaxerror" in low or "indentationerror" in low or "taberror" in low:
        location = _SYNTAX_LOCATION.search(text)
        file_name = location.group(1) if location else ""
        line_no = location.group(2) if location else ""
        error_line = next((line.strip() for line in text.splitlines()
                           if "syntaxerror" in line.lower()
                           or "indentationerror" in line.lower()
                           or "taberror" in line.lower()), "")
        if file_name and ("site-packages" in file_name or "/.venv/" in file_name) \
                and safe_release:
            return diag("DEPENDENCY", "INFRA", 0.88,
                        "REINSTALL_PYTHON_DEPENDENCIES",
                        {"release": safe_release},
                        root_cause=(f"A syntax error inside an installed package "
                                    f"({file_name}:{line_no}) - the release venv is "
                                    "corrupt or built for another Python version."),
                        signature="syntax-error-in-venv",
                        next_action=("AI Doctor reinstalls the declared dependencies "
                                     "into a clean release venv and retries in the "
                                     "same run."))
        where = f"{file_name}:{line_no}" if file_name else "the file/line in the traceback"
        return diag("USER_CODE", "USER", 0.95, None,
                    root_cause=f"Syntax error at {where}: {error_line[:200]}",
                    signature="syntax-error",
                    next_action=(f"Fix the syntax error at {where} in the project, "
                                 "commit the fix, and retry. LaunchForge never "
                                 "modifies application code."))

    # ── Config parse error: generated config vs user config ───────────────
    if any(m in low for m in ("jsondecodeerror", "yaml.scanner", "yaml.parser",
                               "mapping values are not allowed",
                               "failed to parse", "error parsing")) and any(
            m in low for m in (".json", ".yaml", ".yml", ".toml", "config")):
        config_file = next((m.group(1) for m in re.finditer(
            r"([\w./-]+\.(?:json|yaml|yml|toml))", text)), "")
        generated = bool(config_file) and (
            "/deploy/" in config_file or "launchforge-" in config_file
            or config_file.endswith((".caddy", "Caddyfile")))
        if generated:
            return diag("CONFIG", "LAUNCHFORGE", 0.9, None,
                        root_cause=(f"A LaunchForge-generated config file "
                                    f"({config_file}) does not parse; this is a "
                                    "platform artifact defect, not project code."),
                        signature="generated-config-parse",
                        next_action=("Redeploy so the generated config is rewritten "
                                     "from the plan, then retry; no project change "
                                     "is needed."))
        if config_file:
            return diag("USER_CONFIG", "USER", 0.92, None,
                        root_cause=f"The project config file {config_file} does not parse; the journal excerpt names the line.",
                        signature="user-config-parse",
                        next_action=(f"Fix the syntax of {config_file} (validate it "
                                     "locally), commit the fix, and retry."))

    # ── Entrypoint import failure (before generic systemd/module) ─────────
    # The reported crash-loop: uvicorn "Error loading ASGI app. Could not
    # import module \"app.main\"" was classified as a generic systemd
    # restart.  A wrong generated entrypoint is LaunchForge's own defect:
    # rescan the release, regenerate launcher/unit, restart, continue.
    module_match = _MODULE_PY.search(text)
    module_name = module_match.group(1) if module_match else ""
    module_from_target = False
    if not module_name:
        # 'Could not import module "app.main"' names the generated start
        # target itself, not a dependency the app imports.
        quoted = re.search(r"could not import module ['\"]([\w.]+)['\"]",
                           text, re.I)
        module_name = quoted.group(1) if quoted else ""
        module_from_target = bool(quoted)
    module_top = module_name.split(".")[0] if module_name else ""
    module_leaf = module_name.rsplit(".", 1)[-1] if module_name else ""
    target_match = _EXECSTART_TARGET.search(text)
    target_module = target_match.group(1) if target_match else ""
    target_top = target_module.split(".")[0] if target_module else ""
    slug_module = slug.replace("-", "_")
    local_module = bool(module_name) and (
        module_top.lower() in _LOCAL_MODULE_ROOTS
        or module_top == target_top
        or module_top.lower() == slug_module.lower())
    entrypoint_module = local_module and (
        "." not in module_name
        or module_leaf.lower() in _ENTRY_MODULE_LEAVES
        or module_top.lower() in ("src", "backend")
        or module_top == target_top)
    known_distribution = PYTHON_PACKAGE_ALLOWLIST.get(module_top)
    strong_entrypoint = bool(_ENTRYPOINT_STRONG.search(text))
    cannot_import = _CANNOT_IMPORT_NAME.search(text)
    cannot_import_local = bool(cannot_import) and (
        cannot_import.group(2).split(".")[0].lower() in _LOCAL_MODULE_ROOTS
        or cannot_import.group(2).split(".")[0] == target_top)
    case_mismatch = any(m in low for m in (
        "case-sensitive", "case sensitivity", "case mismatch",
        "different case", "case-insensitive")) and any(
        m in low for m in ("import", "module", "cannot find"))
    node_match = _MODULE_NODE.search(text)
    node_name = node_match.group(1) if node_match else ""
    node_stem = re.sub(r"\.(?:js|cjs|mjs)$", "",
                       node_name.rsplit("/", 1)[-1]) if node_name else ""
    node_entry_missing = bool(node_name) and (
        node_name.startswith((".", "/"))
        and (node_stem in _NODE_ENTRY_STEMS
             or "executeuserentrypoint" in low.replace(" ", "")
             or "run_main" in low or "internal/modules/run_main" in low))
    if step_id in {"START_SERVICE", "VERIFY_HEALTH", "INSTALL_SERVICE_UNIT",
                   "BUILD_APPLICATION"} and (
            strong_entrypoint or cannot_import_local or case_mismatch
            or node_entry_missing or entrypoint_module):
        # A missing third-party package inside a correctly named entrypoint
        # is a dependency fix, not an entrypoint rescan.
        if known_distribution and not local_module and not node_entry_missing:
            return install_package_diag(module_name, known_distribution)
        if module_name and not local_module and not node_entry_missing \
                and not cannot_import_local and not case_mismatch \
                and not module_from_target \
                and module_leaf.lower() not in ("wsgi", "asgi") \
                and safe_release:
            return diag("DEPENDENCY", "INFRA", 0.88,
                        "REINSTALL_PYTHON_DEPENDENCIES",
                        {"release": safe_release},
                        root_cause=f"The application crashed with ModuleNotFoundError: No module named '{module_name}'.",
                        signature=f"module-not-found:{module_name}",
                        next_action=(f"If '{module_name}' is still missing after "
                                     "reinstalling declared dependencies, add the "
                                     f"package providing '{module_name}' to "
                                     "requirements.txt, commit it, and retry."))
        detail = (
            f"Node entry file '{node_name}' does not exist" if node_entry_missing
            else f"cannot import name '{cannot_import.group(1)}' from "
                 f"'{cannot_import.group(2)}'" if cannot_import_local
            else f"import target '{module_name or target_module or 'the generated start command'}' "
                 "does not match the project layout (case-sensitive paths included)"
            if case_mismatch
            else f"the generated start command imports "
                 f"'{module_name or target_module or 'a module that does not exist'}', "
                 "which does not match the project layout")
        signature_target = (
            module_name or target_module or node_name
            or (cannot_import.group(2) if cannot_import else "")
            or "unknown")
        return entrypoint_diag(
            f"Entrypoint import failure: {detail}, so the server crash-loops "
            "before the application code runs.",
            f"entrypoint-import:{signature_target}")

    # ── Shebang / bad interpreter (CRLF launcher, missing interpreter) ────
    if "bad interpreter" in low or "cannot execute: required file not found" in low:
        interpreter = next((m.group(1) for m in re.finditer(
            r"bad interpreter:\s*([^\s:]+)", text)), "")
        tool = interpreter.rsplit("/", 1)[-1].strip().strip("\r")
        if tool in KNOWN_SYSTEM_TOOLS and "\\r" not in low and "\r" not in text:
            return diag("RUNTIME", "INFRA", 0.9, "INSTALL_SYSTEM_TOOL",
                        {"tool": tool},
                        root_cause=f"Bad interpreter: '{interpreter}' does not exist on the server.",
                        signature="bad-interpreter-missing-tool",
                        next_action=f"Install {tool} on the server, then retry.")
        if safe_release:
            return diag("SYSTEMD", "LAUNCHFORGE", 0.9, "REPAIR_LAUNCHER",
                        {"release": safe_release},
                        root_cause=("Bad interpreter: the generated launcher's shebang "
                                    "does not resolve (CRLF line endings append \\r to "
                                    "the interpreter path)."),
                        signature="bad-interpreter-crlf",
                        next_action=("AI Doctor strips CRLF from the generated "
                                     "launcher, makes it executable, and retries "
                                     "in the same run."))

    # ── Missing package manager (auto-provision, never escalate) ──
    _manager_match = re.search(
        r"\b(pnpm|yarn|bun|corepack|poetry|pipenv|uv|npm|pip3?|composer|bundle|cargo|mvn|gradle)"
        r"(?::|\s+is)?\s*(?:command not found|not found|not installed|unavailable|missing)", low)
    if ("missing_package_manager" in low or "missing package manager" in low
            or "package manager" in low and ("not found" in low or "unknown" in low
                                             or "not detected" in low or "unavailable" in low)
            or _manager_match
            or "corepack is unavailable" in low or "yarn/corepack is unavailable" in low
            or "pnpm/corepack is unavailable" in low):
        det = plan.get("detection") or {}
        try:
            from .package_managers import normalize_manager
        except ImportError:
            from package_managers import normalize_manager
        manager = (_manager_match.group(1) if _manager_match else
                   normalize_manager(str(det.get("package_manager") or ""),
                                     str(det.get("runtime") or "")))
        if manager == "pip3":
            manager = "pip"
        if manager == "bundle":
            manager = "bundler"
        if manager == "mvn":
            manager = "maven"
        if manager in {"unknown", "none"}:
            manager = "npm"
        return diag("RUNTIME", "INFRA", 0.95, "ENSURE_PACKAGE_MANAGER",
                    {"manager": manager},
                    root_cause=(f"The package manager '{manager}' for this project was not "
                                "detected or is not installed on the server; LaunchForge "
                                "ensures it via its strategy chain (corepack/npm-global or "
                                "pip) and falls back to npm/pip if needed."),
                    signature=f"missing-package-manager:{manager}",
                    next_action=("AI Doctor ensures the package manager automatically, "
                                 "verifies it, and continues in the same run; "
                                 "no manual action is needed."))

    # ── systemd exec / identity / namespace / chdir (journal signatures) ──
    if "203/exec" in low or "failed to execute" in low and "status=" in low:
        match = _EXEC_PATH.search(text)
        exec_path = next((g for g in (match.groups() if match else ()) if g), "")
        tool = exec_path.rsplit("/", 1)[-1].strip()
        if "permission denied" in low and safe_release:
            return diag("SYSTEMD", "INFRA", 0.92, "REPAIR_LAUNCHER",
                        {"release": safe_release},
                        root_cause=(f"systemd could not execute '{exec_path or 'the start command'}' "
                                    "(203/EXEC, permission denied): the generated launcher or venv "
                                    "binary is not executable."),
                        signature="systemd-203-exec-permission",
                        next_action=("Make the start command executable on the server "
                                     "(chmod +x on the launcher/binary), then retry."))
        if tool in VENV_TOOLS and safe_release:
            return diag("RUNTIME", "INFRA", 0.95, "REINSTALL_VENV_TOOL",
                        {"tool": tool, "release": safe_release},
                        root_cause=f"systemd could not execute '{exec_path}' (203/EXEC): {tool} is missing from the release virtualenv.",
                        signature="systemd-203-exec-venv-tool",
                        next_action=f"Install the project dependencies (including {tool}) into the release virtualenv, then retry.")
        if tool in KNOWN_SYSTEM_TOOLS:
            return diag("RUNTIME", "INFRA", 0.95, "INSTALL_SYSTEM_TOOL", {"tool": tool},
                        root_cause=f"systemd could not execute '{exec_path or tool}' (203/EXEC): {tool} is not installed on the server.",
                        signature="systemd-203-exec-missing-tool",
                        next_action=f"Install {tool} on the server, then retry.")
        if safe_release and (not exec_path or exec_path.startswith(release) or "start.sh" in exec_path):
            return diag("SYSTEMD", "LAUNCHFORGE", 0.85, "REPAIR_LAUNCHER",
                        {"release": safe_release},
                        root_cause=(f"systemd could not execute '{exec_path or 'the generated launcher'}' "
                                    "(203/EXEC). The launcher may be missing its execute bit or have CRLF line endings."),
                        signature="systemd-203-exec-launcher",
                        next_action=("Check that the start command in the generated unit points at a file "
                                     "that exists in the release and is executable, then retry."))
        return diag("USER_CODE", "USER", 0.9, None,
                    root_cause=f"systemd could not execute '{exec_path or tool or 'the start command'}' (203/EXEC): it does not exist on the server and is not a known system tool.",
                    signature="systemd-203-exec-unknown",
                    next_action=(f"Add '{tool or 'the executable'}' to the project (dependency or committed "
                                 "binary) or correct the start command, then retry."))
    if "200/chdir" in low or "failed to change to directory" in low or "launchforge_workdir_missing" in low:
        if safe_release:
            return diag("SYSTEMD", "LAUNCHFORGE", 0.95, "REPAIR_WORKING_DIRECTORY",
                        {"release": safe_release, "current": safe_current,
                         "path": deployment_path, "user": user},
                        root_cause=("systemd could not change into the unit WorkingDirectory "
                                    "(200/CHDIR): the release directory is missing, the current "
                                    "pointer is dangling, or traversal permission is denied."),
                        signature="systemd-200-chdir",
                        next_action=("Confirm the release directory exists on the server and the "
                                     "service user can traverse it, then retry."))
    if "217/user" in low or "failed to determine user credentials" in low or "failed to set up user" in low:
        return diag("SYSTEMD", "LAUNCHFORGE", 0.95, "REPAIR_SERVICE_IDENTITY",
                    {"user": user, "release": safe_release, "path": deployment_path},
                    root_cause=(f"systemd could not set up the service user '{user}' (217/USER): "
                                "the per-application system user/group does not exist."),
                    signature="systemd-217-user",
                    next_action=f"Create the system user/group '{user}' on the server, then retry.")
    if any(m in low for m in ("useradd:", "groupadd:", "could not create the system user",
                               "could not create the system group", "invalid user name",
                               "invalid group name")):
        return diag("SYSTEMD", "LAUNCHFORGE", 0.92, "REPAIR_SERVICE_IDENTITY",
                    {"user": user, "release": safe_release, "path": deployment_path},
                    root_cause=(f"The per-application system user/group '{user}' could not be "
                                "created (see the useradd/groupadd line in the diagnostics)."),
                    signature="service-identity-create-failed",
                    next_action=(f"Create the system user/group '{user}' on the server "
                                 "(shortened identity for long repository names), then retry."))
    if "226/namespace" in low or "failed to set up mount namespacing" in low:
        return diag("SYSTEMD", "LAUNCHFORGE", 0.9, "REPAIR_SERVICE_IDENTITY",
                    {"user": user, "release": safe_release, "path": deployment_path},
                    root_cause=("systemd could not set up the mount namespace (226/NAMESPACE): "
                                "a directory the unit bind-mounts or writes to is missing or "
                                "not owned by the service user."),
                    signature="systemd-226-namespace",
                    next_action=("Confirm the release, data and shared directories exist and are "
                                 f"owned by '{user}', then retry."))
    if any(code in low for code in ("218/capabilities", "209/stdout", "210/root_directory",
                                     "211/stdin", "212/stdout")):
        return diag("SYSTEMD", "LAUNCHFORGE", 0.85, "REPAIR_SERVICE_IDENTITY",
                    {"user": user, "release": safe_release, "path": deployment_path},
                    root_cause="systemd failed during service setup before ExecStart (capabilities/stdio/root directory): service directories or identity are missing.",
                    signature="systemd-setup",
                    next_action=f"Confirm the service identity '{user}' and its directories exist, then retry.")
    if "start request repeated too quickly" in low or "start-limit-hit" in low:
        if service and _SAFE_SERVICE.match(service):
            return diag("SYSTEMD", "INFRA", 0.92, "RESET_FAILED_SERVICE", {"service": service},
                        root_cause="systemd refused to start the service again (start-limit-hit) after repeated crashes.",
                        signature="systemd-start-limit",
                        next_action="Fix the crash shown in the journal, reset the failed state, then retry.")
    if (re.search(r"unit\s+\S+\.service\s+(?:not found|could not be found|not loaded)", low)
            or "failed to restart" in low and "not found" in low
            or "launchforge_unit_missing" in low):
        if safe_release and service and _SAFE_SERVICE.match(service):
            return diag("SYSTEMD", "LAUNCHFORGE", 0.92, "REINSTALL_SERVICE_UNIT",
                        {"release": safe_release, "service": service, "slug": slug},
                        root_cause=f"The systemd unit '{service}.service' is not installed/loaded on the server.",
                        signature="systemd-unit-not-found",
                        next_action=("Reinstall the generated unit into /etc/systemd/system and run "
                                     "systemctl daemon-reload, then retry."))
        return diag("SYSTEMD", "LAUNCHFORGE", 0.85, None,
                    root_cause="The systemd unit for this application is not installed/loaded on the server.",
                    signature="systemd-unit-not-found",
                    next_action="Redeploy so the generated unit is installed, then retry.")
    if "failed to load environment files" in low or "launchforge_envfile_missing" in low:
        if env_file and _SAFE_PATH.match(env_file):
            return diag("ENVIRONMENT", "LAUNCHFORGE", 0.92, "REPAIR_ENV_FILE",
                        {"path": env_file, "user": user},
                        root_cause=f"systemd could not load the EnvironmentFile '{env_file}': it does not exist or is not readable by the service user.",
                        signature="systemd-envfile-missing",
                        next_action=f"Recreate {env_file} (mode 600, owned by {user}), then retry.")

    # ── Missing executable named by validation / shell ────────────────────
    match = _EXEC_MISSING.search(text)
    if match or "launchforge_exec_missing" in low:
        tool = next((g for g in (match.groups() if match else ()) if g), "")
        tool = tool.rsplit("/", 1)[-1].strip()
        if tool in VENV_TOOLS and safe_release:
            return diag("RUNTIME", "INFRA", 0.95, "REINSTALL_VENV_TOOL",
                        {"tool": tool, "release": safe_release},
                        root_cause=f"The start command needs '{tool}', which is missing from the release virtualenv.",
                        signature="exec-missing-venv-tool",
                        next_action=f"Install the project dependencies (including {tool}) into the release virtualenv, then retry.")
        if tool in KNOWN_SYSTEM_TOOLS:
            return diag("RUNTIME", "INFRA", 0.95, "INSTALL_SYSTEM_TOOL", {"tool": tool},
                        root_cause=f"The start command needs '{tool}', which is not installed on the server.",
                        signature="exec-missing-system-tool",
                        next_action=f"Install {tool} on the server, then retry.")
        return diag("USER_CODE", "USER", 0.9, None,
                    root_cause=f"The start command needs '{tool or 'an executable'}', which is not a known system tool and is not in the release.",
                    signature="exec-missing-unknown",
                    next_action=(f"Add '{tool or 'the executable'}' to the project (dependency or "
                                 "committed binary) or correct the start command, then retry."))

    # ── Port conflict (never kill an unknown process) ─────────────────────
    if any(m in low for m in ("address already in use", "already bound by another process",
                               "port is already allocated", "eaddrinuse")):
        own = bool(service and re.search(
            r"listen[^\n]*" + re.escape(service), low))
        if own and _SAFE_SERVICE.match(service):
            return diag("PORT_CONFLICT", "INFRA", 0.85, "RESTART_OWNED_SERVICE",
                        {"service": service},
                        root_cause=f"The assigned port is bound by this application's own service '{service}'.",
                        signature="port-conflict-own-service",
                        next_action=f"Restart the '{service}' service, then retry.")
        holder = next((line.strip() for line in text.splitlines()
                       if "listen" in line.lower() and host_port and str(host_port) in line), "")
        return diag("PORT_CONFLICT", "USER", 0.92, None,
                    root_cause=("The assigned host port is already bound by another process"
                                + (f": {holder[:200]}" if holder else ".")),
                    signature="port-conflict",
                    next_action=("LaunchForge never kills unknown processes: stop the process using "
                                 f"port {host_port or 'the assigned port'}, or re-plan for a different "
                                 "port, then retry."))


    # ── Dependency-install failures (evidence: the step's own log) ───────
    # These are platform-repairable: approved install flags/cache/registry
    # modes, never user-code or lockfile mutation, never a manual task.
    if safe_release and step_id in {"INSTALL_DEPENDENCIES", "BUILD_APPLICATION"}:
        def install_diag(mode, root, signature, conf=0.9):
            return diag("DEPENDENCY", "INFRA", conf, "REPAIR_DEPENDENCY_INSTALL",
                        {"release": safe_release, "mode": mode},
                        root_cause=root, signature=signature,
                        next_action=("AI Doctor arms the approved install repair and "
                                     "retries the install in the same run; no manual "
                                     "action is needed."))
        if any(m in low for m in ("eresolve", "conflicting peer dependency",
                                  "peer dep", "unable to resolve dependency tree",
                                  "could not resolve dependency")):
            return install_diag("legacy-peer-deps",
                "npm could not resolve the peer-dependency tree as committed; "
                "the install is retried with legacy peer resolution.",
                "npm-peer-deps")
        if any(m in low for m in ("eintegrity", "integrity checksum", "checksum failed",
                                  "cache corrupted", "corrupted cache",
                                  "err_pnpm_tarball_integrity", "yarn cache",
                                  "unexpected end of file", "zlib: unexpected")):
            return install_diag("clean-cache",
                "The package-manager cache is corrupted (integrity/checksum "
                "failure in the install log); Doctor cleans it and retries.",
                "install-cache-corrupt")
        if any(m in low for m in ("lockfile does not match", "err_pnpm_outdated_lockfile",
                                  "npm ci can only install packages when",
                                  "your lockfile needs to be updated",
                                  "frozen-lockfile", "lockfile is not up to date")):
            return install_diag("lockfile-fallback",
                "The committed lockfile does not match the manifest; Doctor "
                "installs from the manifest without mutating the lockfile.",
                "lockfile-mismatch")
        if any(m in low for m in ("node-gyp", "gyp err", "make: command not found",
                                  "gcc: command not found", "g++: command not found",
                                  "python: command not found", "no acceptable c compiler",
                                  "error: command 'gcc' failed")):
            return diag("ENVIRONMENT", "INFRA", 0.9, "INSTALL_SYSTEM_TOOL",
                        {"tool": "make"},
                        root_cause=("A native module build needs the system build "
                                    "toolchain (make/gcc/python), which is missing."),
                        signature="native-build-tools-missing",
                        next_action=("AI Doctor installs the build toolchain and "
                                     "retries the install in the same run."))
        if any(m in low for m in ("ebadengine", "unsupported engine",
                                  "requires node", "node version")) and "npm" in low:
            return diag("RUNTIME", "INFRA", 0.85, "INSTALL_SYSTEM_TOOL",
                        {"tool": "node"},
                        root_cause=("The project requires a different Node version "
                                    "than the server provides (EBADENGINE in the log)."),
                        signature="node-version-mismatch",
                        next_action=("AI Doctor provisions the required Node "
                                     "runtime and retries in the same run."))
        if any(m in low for m in ("etimedout", "econnreset", "econnrefused",
                                  "fetch failed", "registry.npmjs.org",
                                  "503 service unavailable", "429 too many requests",
                                  "network timeout", "socket hang up")):
            return install_diag("registry-retry",
                "The package registry connection failed during install; "
                "Doctor retries with backoff and an alternate registry.",
                "registry-network", conf=0.85)
        if any(m in low for m in ("externally-managed-environment",
                                  "no module named pip", "ensurepip")):
            return diag("ENVIRONMENT", "INFRA", 0.9, "REINSTALL_PYTHON_DEPENDENCIES",
                        {"release": safe_release},
                        root_cause=("Python dependency install hit the system "
                                    "environment (PEP 668 / missing pip); Doctor "
                                    "reinstalls into the release venv."),
                        signature="pip-environment")
        if "pip" in low and any(m in low for m in (
                "connection error", "read timed out", "newconnectionerror",
                "temporary failure in name resolution")):
            return install_diag("pip-retry",
                "pip could not reach its index; Doctor retries the install "
                "with network backoff in the same run.", "pip-network", conf=0.85)

    # ── Step vanished / stalled without an exit code ─────────────────────
    # Evidence (step log tail + kernel OOM lines) is collected before this
    # classification runs; a bare vanished step with no other signature is
    # treated as memory pressure first (swap + low-memory install), never
    # UNKNOWN with a manual retry instruction.
    if any(m in low for m in ("stopped on the host without recording an exit code",
                              "resume budget is exhausted", "produced no output for")):
        if any(m in low for m in ("out of memory", "oom", "killed process")):
            return diag("SERVER", "INFRA", 0.88, "ADD_SWAP", {},
                        root_cause=("The step was killed for using too much memory "
                                    "(kernel OOM evidence in the collected log)."),
                        signature="step-oom-killed",
                        next_action=("AI Doctor adds swap and retries the step "
                                     "in the same run."))
        if safe_release and step_id in {"INSTALL_DEPENDENCIES", "BUILD_APPLICATION"}:
            return diag("DEPENDENCY", "INFRA", 0.82, "REPAIR_DEPENDENCY_INSTALL",
                        {"release": safe_release, "mode": "low-memory"},
                        root_cause=("The install step stopped without recording an "
                                    "exit code (killed/stalled on the host); Doctor "
                                    "retries it in low-memory mode with a fresh "
                                    "resume budget."),
                        signature="install-vanished-low-memory",
                        next_action=("AI Doctor retries the install in low-memory "
                                     "mode in the same run; no manual action is needed."))
        return diag("SERVER", "INFRA", 0.82, "WAIT_AND_RETRY", {},
                    root_cause=("The step stopped on the host without recording an "
                                "exit code; Doctor collected its log and retries "
                                "with a fresh resume budget."),
                    signature="step-vanished",
                    next_action="AI Doctor retries the step in the same run.")

    # ── Missing modules / dependencies ────────────────────────────────────
    module = _MODULE_PY.search(text)
    if module:
        name = module.group(1)
        distribution = PYTHON_PACKAGE_ALLOWLIST.get(name.split(".")[0])
        if distribution and step_id in {"START_SERVICE", "VERIFY_HEALTH",
                                        "INSTALL_SERVICE_UNIT",
                                        "BUILD_APPLICATION",
                                        "INSTALL_DEPENDENCIES"}:
            return install_package_diag(name, distribution)
        if safe_release and step_id in {"START_SERVICE", "VERIFY_HEALTH", "INSTALL_SERVICE_UNIT",
                                        "BUILD_APPLICATION", "INSTALL_DEPENDENCIES"}:
            return diag("DEPENDENCY", "INFRA", 0.88, "REINSTALL_PYTHON_DEPENDENCIES",
                        {"release": safe_release},
                        root_cause=f"The application crashed with ModuleNotFoundError: No module named '{name}'.",
                        signature=f"module-not-found:{name}",
                        next_action=(f"If '{name}' is still missing after reinstalling declared "
                                     f"dependencies, add the package providing '{name}' to "
                                     "requirements.txt, commit it, and retry."))
        return diag("USER_CODE", "USER", 0.9, None,
                    root_cause=f"The application crashed with ModuleNotFoundError: No module named '{name}'.",
                    signature=f"module-not-found:{name}",
                    next_action=f"Add the package providing '{name}' to requirements.txt, commit it, and retry.")
    node_module = _MODULE_NODE.search(text)
    if node_module:
        name = node_module.group(1)
        if name.startswith((".", "/")):
            return diag("USER_CODE", "USER", 0.92, None,
                        root_cause=f"The application crashed: Cannot find module '{name}' - a file the code imports is missing from the repository.",
                        signature="node-module-missing-file",
                        next_action=(f"Add the missing file '{name}' to the repository "
                                     "(check .gitignore and exact case-sensitive path "
                                     "spelling - Linux paths are case-sensitive), "
                                     "commit it, and retry."))
        if safe_release:
            return diag("DEPENDENCY", "INFRA", 0.88, "REINSTALL_NODE_DEPENDENCIES",
                        {"release": safe_release},
                        root_cause=f"The application crashed: Cannot find module '{name}'.",
                        signature=f"node-module-not-found:{name}",
                        next_action=(f"If '{name}' is still missing after reinstalling declared "
                                     f"dependencies, add '{name}' to package.json dependencies, "
                                     "commit the lockfile, and retry."))
    if any(m in low for m in ("resolutionimpossible", "no matching distribution",
                               "could not find a version that satisfies")):
        return diag("DEPENDENCY", "USER", 0.95, None,
                    root_cause="The declared dependencies cannot be resolved as committed.",
                    signature="dependency-resolution",
                    next_action="Fix the manifest/lockfile in the project and commit it, then retry.")

    # ── Caddy / proxy configuration ───────────────────────────────────────
    # Positive evidence only: a static app's unit legitimately contains
    # "caddy ... --config ..." and "StandardError=journal"; the loose
    # caddy+config+error match misclassified every such health failure
    # as a proxy config rejection and looped the proxy repair while the
    # app service itself was not answering.
    if any(m in low for m in ("adapting config using caddyfile", "parsing caddyfile",
                               "error: adapting config", "launchforge_caddy_config_invalid",
                               "launchforge_user_caddyfile_invalid",
                               "invalid caddyfile", "unrecognized directive",
                               "caddyfile input is not formatted")) or (
            "caddyfile:" in low and ("error" in low or "invalid" in low)):
        if safe_release:
            return diag("REVERSE_PROXY_FAILURE", "LAUNCHFORGE", 0.88, "REPAIR_CADDY_CONFIG",
                        {"release": safe_release, "slug": slug, "mode": "validate"},
                        root_cause="Caddy rejected its configuration file; the exact config error line is in the journal excerpt.",
                        signature="caddy-config-error",
                        next_action=("AI Doctor validates the generated Caddyfile, "
                                     "regenerates a minimal known-good config if invalid, "
                                     "reloads, verifies health and continues in the same "
                                     "run; no manual action is needed."))
    if "nginx" in low and ("emerg" in low or "configuration file" in low and "test failed" in low):
        if safe_release:
            return diag("REVERSE_PROXY_FAILURE", "LAUNCHFORGE", 0.88, "REPAIR_NGINX_CONFIG",
                        {"release": safe_release, "slug": slug},
                        root_cause="Nginx rejected its configuration; the exact emerg line is in the journal excerpt.",
                        signature="nginx-config-error")
        return diag("REVERSE_PROXY_FAILURE", "USER", 0.88, None,
                    root_cause="Nginx rejected its configuration; the exact emerg line is in the journal excerpt.",
                    signature="nginx-config-error",
                    next_action="Fix the nginx configuration line named in the journal excerpt (nginx -t), then retry.")

    # ── Resource exhaustion ───────────────────────────────────────────────
    if "no space left on device" in low or "disk quota exceeded" in low:
        return diag("FILESYSTEM", "INFRA", 0.92, "CLEAN_DISK", {"path": deployment_path},
                    root_cause="The server ran out of disk space (No space left on device).",
                    signature="disk-full",
                    next_action="Free disk space on the deployment filesystem (old releases, logs, caches), then retry.")
    if any(m in low for m in ("out of memory", "oom-killed", "oom-kill", "cannot allocate memory",
                               "killed process", "memory cgroup out of memory",
                               "status=9/kill", "signal=killed", "signal: killed")):
        return diag("SERVER", "INFRA", 0.88, "ADD_SWAP", {},
                    root_cause="The application process was killed for using too much memory (OOM).",
                    signature="oom-killed",
                    next_action="Resize the server or add swap, reduce the app's memory use, then retry.")

    # ── Missing environment variable (exact name) ─────────────────────────
    # A missing DATABASE_URL/REDIS_URL is an ENVIRONMENT failure with an
    # exact user action - not a database-connection failure and not
    # something the Doctor can invent a value for.
    db_url_match = _DB_URL_ENV.search(text)
    if db_url_match:
        name = next((g for g in db_url_match.groups() if g), "DATABASE_URL").upper()
        example = ("postgresql://user:password@host:5432/database"
                   if name in ("DATABASE_URL", "POSTGRES_URL")
                   else "redis://host:6379/0" if name == "REDIS_URL"
                   else "the connection string for your service")
        return diag("ENVIRONMENT", "USER", 0.95, None,
                    root_cause=f"The application requires {name}, which is not set in its environment.",
                    signature=f"missing-env:{name}",
                    next_action=(f"Set {name} in LaunchForge (Environment section) to "
                                 f"{example} with your real credentials, then retry. "
                                 "LaunchForge cannot invent database credentials."))
    env_match = _ENV_VAR.search(text)
    if env_match or "missing required environment" in low:
        name = next((g for g in (env_match.groups() if env_match else ()) if g), "")
        return diag("ENVIRONMENT", "USER", 0.92, None,
                    root_cause=(f"The application requires the environment variable {name}, which is not set."
                                if name else
                                "The application requires an environment variable that is not set; the journal excerpt names it."),
                    signature=f"missing-env:{name}" if name else "missing-env",
                    next_action=(f"Set {name} in LaunchForge (Environment section), then retry."
                                 if name else
                                 "Set the missing variable named in the journal excerpt in LaunchForge, then retry."))

    # ── Exec format error ─────────────────────────────────────────────────
    if "exec format error" in low:
        if safe_release and any(m in low for m in (".sh", "start.sh", "\\r", "crlf")):
            return diag("SYSTEMD", "LAUNCHFORGE", 0.85, "REPAIR_LAUNCHER",
                        {"release": safe_release},
                        root_cause="Exec format error: the launcher script likely has CRLF line endings, so its shebang does not resolve.",
                        signature="exec-format-crlf",
                        next_action="Convert the launcher script to LF line endings, then retry.")
        return diag("USER_CODE", "USER", 0.88, None,
                    root_cause="Exec format error: the start binary was built for a different CPU architecture than this server.",
                    signature="exec-format-arch",
                    next_action="Rebuild/commit the binary for this server's architecture, or start from source, then retry.")

    # ── DNS / TLS / network ───────────────────────────────────────────────
    if any(m in low for m in ("temporary failure in name resolution", "could not resolve host",
                               "name or service not known", "nxdomain", "getaddrinfo failed",
                               "no such host")):
        return diag("DNS", "INFRA", 0.85, "REPAIR_DNS", {},
                    root_cause="DNS resolution failed on the server (the hostname in the journal excerpt could not be resolved).",
                    signature="dns-failure",
                    next_action=("Check the server's DNS resolver (/etc/resolv.conf) and that the "
                                 "hostname is correct, then retry."))
    if any(m in low for m in ("obtaining certificate", "acme", "too many certificates",
                               "rate limit", "rate-limit")) and any(
            m in low for m in ("certificate", "acme", "tls", "ssl")):
        return diag("TLS", "INFRA", 0.82, "WAIT_AND_RETRY", {},
                    root_cause="TLS certificate issuance (ACME) failed or is rate-limited; the journal excerpt names the domain and reason.",
                    signature="tls-acme",
                    next_action=("Confirm the domain's DNS A/AAAA record points at this server and "
                                 "ports 80/443 are reachable, wait out any ACME rate limit, then retry."))
    if any(m in low for m in ("certificate has expired", "certificate expired", "x509:",
                               "ssl handshake", "tls handshake", "ssl_error", "certificate verify failed")):
        return diag("TLS", "USER", 0.88, None,
                    root_cause="A TLS/SSL certificate problem stopped the application; the journal excerpt names the certificate/host.",
                    signature="tls-certificate",
                    next_action=("Renew/replace the expired or mismatched certificate (or fix the "
                                 "hostname it was issued for), then retry."))
    if any(m in low for m in ("could not get lock", "unable to acquire the dpkg",
                               "another app is currently holding", "resource temporarily unavailable")):
        return diag("ENVIRONMENT", "INFRA", 0.9, "WAIT_AND_RETRY", {},
                    root_cause="Another package operation is holding the system package lock.",
                    signature="package-lock",
                    next_action="Wait for the other package operation to finish, then retry.")
    if any(m in low for m in ("connection reset by peer", "network is unreachable",
                               "tls handshake timeout", "503 service unavailable",
                               "connection timed out", "no route to host")):
        return diag("NETWORK", "INFRA", 0.85, "WAIT_AND_RETRY", {},
                    root_cause="A network connection failed or timed out; the journal excerpt names the endpoint.",
                    signature="network-transient",
                    next_action="Check the server's outbound network access to that endpoint, then retry.")

    # ── Database / cache connection ───────────────────────────────────────
    # No approved remediation installs/starts a database server or invents
    # credentials, so these stay genuine exact user actions - but refused,
    # auth, missing-database and missing-role are distinguished, and a
    # local (127.0.0.1/localhost) target is named as such.  A missing
    # DATABASE_URL was already classified ENVIRONMENT above.
    local_db = any(m in low for m in ("127.0.0.1", "localhost", "::1"))
    if any(m in low for m in ("password authentication failed",
                               "access denied for user",
                               "authentication failed for user",
                               "no password supplied")):
        return diag("DATABASE", "USER", 0.9, None,
                    root_cause="The database rejected the application's credentials (password authentication failed).",
                    signature="database-auth",
                    next_action=("Correct the user/password in DATABASE_URL in LaunchForge "
                                 "(Environment section) to match the database, then retry."))
    missing_db = re.search(r'database "([^"]+)" does not exist', text)
    if missing_db:
        return diag("DATABASE", "USER", 0.92, None,
                    root_cause=f"The database '{missing_db.group(1)}' named in DATABASE_URL does not exist on the server.",
                    signature="database-missing",
                    next_action=(f"Create the database '{missing_db.group(1)}' on the "
                                 "database server (or point DATABASE_URL at an existing "
                                 "database), then retry."))
    missing_role = re.search(r'role "([^"]+)" does not exist', text)
    if missing_role:
        return diag("DATABASE", "USER", 0.92, None,
                    root_cause=f"The database role '{missing_role.group(1)}' named in DATABASE_URL does not exist.",
                    signature="database-role-missing",
                    next_action=(f"Create the role '{missing_role.group(1)}' on the "
                                 "database server or correct DATABASE_URL, then retry."))
    if "econnrefused 127.0.0.1:6379" in low or (
            "redis" in low and "connection refused" in low):
        return diag("CACHE", "USER", 0.9, None,
                    root_cause=("The application could not connect to Redis"
                                + (" on 127.0.0.1:6379 (connection refused): no Redis "
                                   "is listening locally." if local_db else
                                   " (connection refused).")),
                    signature="redis-connection",
                    next_action=("Start Redis on the server (systemctl start redis-server) "
                                 "or set REDIS_URL in LaunchForge to a running Redis, "
                                 "then retry."))
    if any(m in low for m in ("could not connect to server", "connection to server at",
                               "econnrefused 127.0.0.1:5432", "econnrefused 127.0.0.1:3306",
                               "econnrefused 127.0.0.1:27017",
                               "connection refused")) and any(
            m in low for m in ("postgres", "5432", "mysql", "3306", "mongo",
                               "27017", "database", "psycopg", "sqlalchemy",
                               "connection to server", "connect to server")):
        return diag("DATABASE", "USER", 0.9, None,
                    root_cause=("The application could not connect to its database "
                                "(connection refused)"
                                + (" at a local address: no database server is "
                                   "listening there." if local_db else ".")),
                    signature="database-connection",
                    next_action=(
                        ("Start the local database server (e.g. systemctl start "
                         "postgresql) or set DATABASE_URL in LaunchForge to a running "
                         "database, then retry.") if local_db else
                        ("Confirm the database host in DATABASE_URL is reachable from "
                         "this server and the database is running, then retry.")))

    # ── Permission denied (generic, after exec-specific cases) ────────────
    if "permission denied" in low or "operation not permitted" in low or "eacces" in low:
        return diag("PERMISSION", "INFRA", 0.85, "REPAIR_PERMISSIONS",
                    {"path": deployment_path, "release": safe_release, "user": user},
                    root_cause=(f"Permission denied: the service user '{user}' cannot read/write a path "
                                "the application needs (named in the journal excerpt)."),
                    signature="permission-denied",
                    next_action=(f"Grant '{user}' ownership/write access to the deployment data "
                                 "directory, then retry."))

    # ── Static document root missing (pre-start or health) ───────────────
    if "launchforge_static_root_not_found" in low or "launchforge_static_serve_failed" in low:
        if service and _SAFE_SERVICE.match(service) and safe_release and host_port:
            return diag("LAUNCHFORGE_ENGINE", "LAUNCHFORGE", 0.95, "REPAIR_STATIC_ROOT",
                        {"service": service, "release": safe_release, "port": int(host_port)},
                        root_cause=("No index.html was found in the serving document root; "
                                    "the build output is missing, nested, or unreadable by "
                                    "the service user (candidate evidence in the excerpt)."),
                        signature="static-root-not-found",
                        next_action=("AI Doctor searches the whole release for index.html, "
                                     "rebuilds the output if absent, repairs permissions, "
                                     "serves it with SPA fallback and verifies health in "
                                     "the same run; no manual action is needed."))

    # ── Health-check specific: wrong port / wrong path ────────────────────
    if step_id == "VERIFY_HEALTH":
        listening = _LISTENING_PORT.search(text)
        if listening and host_port and int(listening.group(1)) != host_port:
            if service and _SAFE_SERVICE.match(service):
                return diag("SYSTEMD", "LAUNCHFORGE", 0.9,
                            "NORMALIZE_UNIT_PLACEHOLDERS",
                            {"service": service, "release": safe_release,
                             "slug": slug, "port": int(host_port)},
                            root_cause=(f"The application is listening on port {listening.group(1)}, but "
                                        f"LaunchForge assigned host port {host_port} and probes that port."),
                            signature="health-port-mismatch",
                            next_action=(
                                f"AI Doctor pins Environment=PORT={int(host_port)} (the assigned port) in the "
                                "installed unit, restarts the service and retries health "
                                "verification in the same run; no manual action is needed."))
            return diag("USER_CONFIG", "USER", 0.9, None,
                        root_cause=(f"The application is listening on port {listening.group(1)}, but "
                                    f"LaunchForge assigned host port {host_port} and probes that port."),
                        signature="health-port-mismatch",
                        next_action=(f"Make the app listen on the PORT environment variable "
                                     f"({host_port}) instead of hardcoding {listening.group(1)}, then retry."))
        if "launchforge_health_no_route" in low or "no health route was found" in low:
            if service and _SAFE_SERVICE.match(service) and safe_release and host_port:
                return diag("LAUNCHFORGE_ENGINE", "LAUNCHFORGE", 0.95, "REPAIR_STATIC_ROOT",
                            {"service": service, "release": safe_release, "port": int(host_port)},
                            root_cause=("The application is running but every probed route returned 404; "
                                        "the generated serving configuration is pointing at the wrong "
                                        "document root (build output such as dist/build is not being served)."),
                            signature="health-no-working-route",
                            next_action=("AI Doctor locates the real build output, repairs the generated "
                                         "serving configuration with SPA fallback, restarts the service, "
                                         "verifies a working URL and continues in the same run; "
                                         "no manual action is needed."))
        health_status = re.search(r"http/\d(?:\.\d)?\s+(404|405|401|403)\b", low)
        if health_status or '"get /' in low and " 404" in low:
            health_path = str(resources.get("health_check_path") or "/")
            status = health_status.group(1) if health_status else "404"
            return diag("LAUNCHFORGE_ENGINE", "LAUNCHFORGE", 0.95, "WAIT_AND_RETRY", {},
                        root_cause=(f"The application answered the health probe with HTTP {status} for "
                                    f"{health_path}; it is running but that path does not exist "
                                    "or requires authentication."),
                        signature=f"health-path-{status}",
                        next_action=(
                            "AI Doctor auto-discovers the application's health endpoint "
                            "from approved candidate paths, saves it for future deploys, "
                            "and continues the deployment in the same run; if no health "
                            "route exists the running application still deploys with a "
                            "warning. No route needs to be added and no manual action "
                            "is needed."))
    # ── Native dependency (shared library) ────────────────────────────────
    native = _NATIVE_LIB.search(text)
    if native:
        library = next((g for g in native.groups() if g), "")
        package = _NATIVE_LIB_PACKAGES.get(library, "")
        return diag("NATIVE_DEPENDENCY", "USER", 0.9, None,
                    root_cause=(f"A native dependency is missing: {library} cannot be "
                                "loaded, so an imported extension module fails."),
                    signature=f"native-library:{library}",
                    next_action=(
                        (f"Install the system package {package} on the server "
                         f"(apt-get install -y {package}), then retry.")
                        if package else
                        (f"Install the system package providing {library} on the "
                         "server, then retry.")))

    # ── Runtime version mismatch ──────────────────────────────────────────
    if any(m in low for m in ("requires python", "python version",
                               "unsupported python", "requires a different python")) \
            and any(m in low for m in (">=", "not supported", "requires", "version")):
        return diag("RUNTIME", "INFRA", 0.85, "INSTALL_SYSTEM_TOOL",
                    {"tool": "python3"},
                    root_cause="The project requires a different Python version than the server provides.",
                    signature="python-version-mismatch",
                    next_action=("AI Doctor provisions the required Python runtime "
                                 "and retries in the same run."))
    if any(m in low for m in ("unsupported node", "node version",
                               "requires node")) and "npm" not in low:
        return diag("RUNTIME", "INFRA", 0.85, "INSTALL_SYSTEM_TOOL",
                    {"tool": "node"},
                    root_cause="The project requires a different Node version than the server provides.",
                    signature="node-version-mismatch",
                    next_action=("AI Doctor provisions the required Node runtime "
                                 "and retries in the same run."))

    # ── Missing static file the app serves (FileResponse path) ───────────
    missing_file_path = next((m for m in re.finditer(
        r"[Ff]ile at path (\S+) does not exist", text)
        if safe_release and m.group(1).startswith(
            safe_release.rstrip("/") + "/")), None)
    if missing_file_path and service and _SAFE_SERVICE.match(service):
        return diag("LAUNCHFORGE_ENGINE", "LAUNCHFORGE", 0.92,
                    "RESTORE_MISSING_STATIC_FILE",
                    {"service": service, "release": safe_release,
                     "path": missing_file_path.group(1)},
                    root_cause=(f"The application serves "
                                f"{missing_file_path.group(1)}, which is not "
                                "at that path in the release."),
                    signature="missing-static-file",
                    next_action=("AI Doctor restores the file from elsewhere "
                                 "in the release, restarts and verifies "
                                 "health in the same run; no manual action "
                                 "is needed."))

    # ── Missing database table (SQLite schema never created) ─────────────
    if "no such table" in low and service and _SAFE_SERVICE.match(service) \
            and safe_release:
        return diag("LAUNCHFORGE_ENGINE", "LAUNCHFORGE", 0.92,
                    "INITIALIZE_APP_DATABASE",
                    {"service": service, "release": safe_release},
                    root_cause=("The application's database tables do not "
                                "exist yet (the database file is not shipped "
                                "with the repository and the app does not "
                                "create its schema on startup)."),
                    signature="missing-database-table",
                    next_action=("AI Doctor creates the tables through the "
                                 "app's own ORM metadata, restarts the "
                                 "service and verifies health in the same "
                                 "run; no manual action is needed."))

    # ── Missing startup directory inside the release ─────────────────────
    # The traceback source line matches first with a '{directory}'
    # placeholder; scan every match for a real in-release path.
    missing_dir = next((m for m in re.finditer(
        r"[Dd]irectory ['\"]([^'\"]+)['\"] does not exist", text)
        if safe_release and m.group(1).startswith(
            safe_release.rstrip("/") + "/")), None)
    if missing_dir and service and _SAFE_SERVICE.match(service) \
            and safe_release and missing_dir.group(1).startswith(
                safe_release.rstrip("/") + "/"):
        return diag("LAUNCHFORGE_ENGINE", "LAUNCHFORGE", 0.93,
                    "CREATE_MISSING_DIRECTORY",
                    {"service": service, "release": safe_release,
                     "path": missing_dir.group(1)},
                    root_cause=(f"The application requires directory "
                                f"{missing_dir.group(1)} at startup, but it "
                                "is not in the repository."),
                    signature="missing-startup-directory",
                    next_action=("AI Doctor creates the missing directory "
                                 "inside the release, restarts the service "
                                 "and verifies health in the same run; no "
                                 "manual action is needed."))

    # ── File not found: generated file vs user file ───────────────────────
    if "filenotfounderror" in low or "no such file or directory" in low:
        missing_file = next((m.group(1) for m in re.finditer(
            r"(?:filenotfounderror[^\n]*?|no such file or directory[:\s]*)"
            r"['\"]([^'\"]+)['\"]", text, re.I)), "")
        if missing_file and ("deploy/launchforge" in missing_file
                             or "deploy/start.sh" in missing_file) and safe_release:
            return entrypoint_diag(
                f"A LaunchForge-generated launcher file ({missing_file}) is missing.",
                "generated-launcher-missing")
        if missing_file and step_id in {"START_SERVICE", "VERIFY_HEALTH"}:
            return diag("FILE_NOT_FOUND", "USER", 0.88, None,
                        root_cause=f"The application tried to open '{missing_file}', which does not exist in the release.",
                        signature="file-not-found",
                        next_action=(f"Add '{missing_file}' to the repository (check "
                                     ".gitignore and case-sensitive spelling) or fix "
                                     "the path in the code, commit, and retry."))

    # ── Application-code crash (traceback / syntax / panic) ───────────────
    if any(m in low for m in ("traceback (most recent call last)", "syntaxerror",
                               "indentationerror", "nameerror", "typeerror", "valueerror",
                               "attributeerror", "importerror", "cannot import name",
                               "panic:", "exception in thread", "unhandled exception",
                               "segmentation fault", "core dumped")):
        return diag("USER_CODE", "USER", 0.92, None,
                    root_cause="The application's own code crashed at startup; its traceback/error lines are in the diagnostics.",
                    signature="app-crash",
                    next_action=("Fix the file and line named in the traceback/error lines, commit "
                                 "the fix, and retry. LaunchForge never modifies application code."))

    if step_id == "VERIFY_HEALTH" and ("no healthy response" in low
                                       or "launchforge_service_inactive" in low
                                       or "launchforge_service_crash_loop" in low
                                       or "nothing is listening" in low
                                       or "health" in low and "timed out" in low):
        probe = re.search(r"no healthy response from (\S+) after \d+ attempts "
                          r"\(last HTTP (\d+)\)", text)
        probe_url = probe.group(1) if probe else (
            f"http://127.0.0.1:{host_port}{resources.get('health_check_path') or '/'}"
            if host_port else "the health endpoint")
        last_code = probe.group(2) if probe else "000"
        state = ("crash-looping" if "launchforge_service_crash_loop" in low
                 else "inactive/failed" if "launchforge_service_inactive" in low
                 else "not listening on the assigned port"
                 if "nothing is listening" in low else "not answering")
        cause = (f"Health probe {probe_url} got no healthy response "
                 f"(last HTTP {last_code}); service '{service or 'app'}' is {state}. "
                 "This is the application service itself, not the reverse proxy.")
        if service and _SAFE_SERVICE.match(service):
            return diag("APPLICATION_STARTUP_FAILURE", "INFRA", 0.86,
                        "RESTART_OWNED_SERVICE", {"service": service},
                        root_cause=cause, signature="health-service-not-answering",
                        next_action=("AI Doctor restarts the owned service, and if it still "
                                     "does not answer, reinstalls the generated unit and "
                                     "repairs static serving, verifying the health probe "
                                     "after each strategy in the same run; no manual "
                                     "action is needed."))
        return diag("APPLICATION_STARTUP_FAILURE", "INFRA", 0.82, "WAIT_AND_RETRY", {},
                    root_cause=cause, signature="health-timeout",
                    next_action=("AI Doctor retries health verification in the same run; "
                                 "the journal excerpt shows the service state."))


    # ── Generic systemd failure: one bounded restart of the owned service ─
    if step_id in {"START_SERVICE", "VERIFY_HEALTH"} and service and _SAFE_SERVICE.match(service):
        if any(m in low for m in ("failed to start", "entered failed state", "main process exited",
                                   "failed with result", "job for", "is not active")):
            return diag("SYSTEMD", "INFRA", 0.8, "RESTART_OWNED_SERVICE",
                        {"service": service},
                        root_cause=(f"The systemd service '{service}' failed to start; the journal "
                                    "excerpt contains the application's own startup output."),
                        signature="systemd-start-failed",
                        next_action=("Read the journal excerpt for the application's startup error, "
                                     "fix that cause, then retry."))
    return None
