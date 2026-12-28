"""Bounded, read-only diagnostic tool registry for the AI Doctor.

Tool commands are platform-owned constants. The model can request a tool ID in a
future extension, but it can never provide or alter a shell string.

This module also owns start-service diagnostics: when START_SERVICE or
VERIFY_HEALTH fails, :func:`collect_service_diagnostics` automatically runs
the approved read-only probes (journal, systemctl status/show, unit file,
listening sockets for the app port, working-directory listing, app log
tail) over the existing SSH session, and :func:`build_step_diagnostics`
turns them into the structured root-cause contract the dashboard renders.
"""
from __future__ import annotations

import re
import shlex
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class DiagnosticTool:
    id: str
    group: str
    description: str
    command: str
    timeout_seconds: int = 30
    max_output_chars: int = 1600


def _redact_text(text: str) -> str:
    try:
        from .transparency import redact
    except ImportError:
        from transparency import redact
    return str(redact(text or ""))


def diagnostic_tools(plan: dict | None = None) -> tuple[DiagnosticTool, ...]:
    plan = plan or {}
    resources = plan.get("resources") or {}
    strategy = str((plan.get("strategy") or {}).get("strategy") or "NATIVE").strip().upper()
    docker_mode = strategy in {"DOCKER", "DOCKER_COMPOSE"}
    service_raw = str(resources.get("service_name") or "")
    service = shlex.quote(service_raw)
    unit_path = shlex.quote(f"/etc/systemd/system/{service_raw}.service")
    container = shlex.quote(str(resources.get("container_name") or ""))
    release = shlex.quote(str(resources.get("release_directory") or "."))
    port = str(int(resources.get("host_port") or 0))
    common = [
        DiagnosticTool("server_baseline", "OS/server", "OS, kernel, hostname, uptime, timezone, shell and locale", "uname -a; hostname; uptime; date +%Z; printf 'shell=%s\\n' \"$SHELL\"; locale 2>/dev/null | head -n 12"),
        DiagnosticTool("resource_snapshot", "Resources", "CPU, memory, swap, disk, inodes and load", "nproc; free -m; df -h; df -i; cat /proc/loadavg 2>/dev/null; dmesg 2>/dev/null | tail -n 20"),
        DiagnosticTool("network_snapshot", "Network", "Interfaces, routes, DNS configuration and listening ports", "ip -brief address 2>/dev/null; ip route 2>/dev/null; cat /etc/resolv.conf 2>/dev/null; (ss -H -ltnup 2>/dev/null || netstat -ltnup 2>/dev/null)"),
        DiagnosticTool("executable_runtime", "Executables", "PATH names, executable resolution and runtime versions", "printf 'path_names='; printf '%s' \"$PATH\" | tr ':' '\\n' | sed -n '1,20p'; command -v python3 node npm uvicorn gunicorn java go 2>/dev/null || true; python3 --version 2>&1; node --version 2>&1"),
        DiagnosticTool("python_runtime", "Python", "Python path, virtualenv and package metadata without package values", "python3 -c 'import sys,site; print(sys.executable); print(sys.version.split()[0]); print(site.getsitepackages())' 2>&1; python3 -m pip --version 2>&1 || true; test -f pyproject.toml && echo pyproject=present; test -f requirements.txt && echo requirements=present"),
        DiagnosticTool("node_runtime", "Node", "Node/npm/package-manager and dependency tree presence", "node --version 2>&1 || true; npm --version 2>&1 || true; test -f package.json && echo package_json=present; test -f package-lock.json && echo package_lock=present; test -d node_modules && echo node_modules=present"),
        DiagnosticTool("other_runtimes", "Other runtimes", "Extensible Java, Go, Rust, PHP, Ruby, .NET, Elixir, Deno and Bun probes", "for tool in java mvn gradle go rustc cargo php ruby dotnet elixir erl deno bun; do command -v \"$tool\" >/dev/null 2>&1 && \"$tool\" --version 2>&1 | head -n 1 || true; done"),
        DiagnosticTool("tls_certificate", "TLS", "OpenSSL and certificate endpoint capability", "openssl version 2>/dev/null || true; command -v certbot >/dev/null 2>&1 && certbot --version 2>&1 | head -n 1 || true"),
        DiagnosticTool("filesystem_permissions", "Filesystem", "Release existence, symlinks, owner, mode and mount", f"stat -c '%A %U:%G %n' {release} 2>/dev/null || true; readlink -f {release} 2>/dev/null || true; findmnt -T {release} 2>/dev/null || true"),
        DiagnosticTool("database_cache", "Database/cache", "Local database/cache listeners and process names only", "ps -eo comm,args | grep -E 'postgres|mysqld|mariadbd|redis-server|memcached' | grep -v grep | head -n 20 || true"),
        DiagnosticTool("application_health", "Application health", "Expected port and local HTTP response", f"(ss -H -ltn 2>/dev/null || netstat -ltn 2>/dev/null) | grep -E '[:.]{port}\\b' || true; curl -fsS -m 5 -o /dev/null -w 'http_status=%{{http_code}} time=%{{time_total}}\\n' http://127.0.0.1:{port}/ 2>&1 || true"),
        DiagnosticTool("dns_resolution", "DNS", "Resolver and hostname resolution", "getent hosts localhost 2>&1 || true; getent ahosts localhost 2>&1 || true"),
        DiagnosticTool("git_state", "Git", "Repository identity and worktree state", "git --version 2>&1; git rev-parse --show-toplevel 2>/dev/null || true; git branch --show-current 2>/dev/null || true; git status --short 2>/dev/null | head -n 30"),
        DiagnosticTool("security_access", "Security/access", "SSH identity, sudo availability and security enforcement presence", "id; sudo -n true 2>/dev/null && echo sudo=available || echo sudo=unavailable; command -v getenforce && getenforce 2>/dev/null || true; command -v aa-status && aa-status 2>/dev/null | head -n 8 || true"),
        DiagnosticTool("launchforge_deployment", "LaunchForge deployment state", "Plan-owned paths, release and service metadata", f"printf 'release={release}\\nservice={service}\\ncontainer={container}\\nport={port}\\n'; readlink -f {release} 2>/dev/null || true"),
    ]
    if docker_mode:
        common.extend([
            DiagnosticTool("process_service", "Processes/services", "Plan-owned container process and state", f"ps -eo pid,ppid,user,stat,etime,cmd --sort=-pid | head -n 40; docker inspect --format '{{{{.State.Status}}}} {{{{.State.Health.Status}}}} {{{{.HostConfig.RestartPolicy.Name}}}}' {container} 2>/dev/null || true"),
            DiagnosticTool("docker_runtime", "Docker", "Docker daemon, container state, health, ports and restart policy", f"docker version --format '{{{{.Server.Version}}}}' 2>/dev/null || true; docker inspect --format '{{{{.State.Status}}}} {{{{.State.Health.Status}}}} {{{{.HostConfig.RestartPolicy.Name}}}}' {container} 2>/dev/null || true; docker logs --tail 40 {container} 2>&1 || true"),
            DiagnosticTool("logs_kernel_auth", "Logs", "Bounded Docker application log tail", f"docker logs --tail 40 {container} 2>&1 || true"),
        ])
    else:
        common.extend([
            DiagnosticTool("process_service", "Processes/services", "Plan-owned system service and process state", f"ps -eo pid,ppid,user,stat,etime,cmd --sort=-pid | head -n 40; systemctl is-active {service} 2>/dev/null || true; systemctl show {service} --no-pager --property=User,Group,ExecStart,WorkingDirectory,Restart,ActiveState,SubState,ExecMainStatus,ExecMainCode,Result 2>/dev/null || true"),
            DiagnosticTool("systemd_unit", "systemd", "Unit validation, failed units and journal tail", f"systemd-analyze verify {unit_path} 2>&1 || true; systemctl --failed --no-legend 2>/dev/null | head -n 20; journalctl -u {service} -n 100 --no-pager 2>&1 || true", max_output_chars=2000),
            DiagnosticTool("web_servers", "Web servers", "Managed Nginx, Apache, Caddy, Traefik and HAProxy status", "for unit in nginx apache2 caddy traefik haproxy; do systemctl is-active \"$unit\" 2>/dev/null && echo \"$unit=active\" || true; done"),
            DiagnosticTool("logs_kernel_auth", "Logs", "Bounded kernel, service and authentication warning tails", f"journalctl -p warning..alert -n 40 --no-pager 2>&1 || true; journalctl -u {service} -n 100 --no-pager 2>&1 || true", max_output_chars=2000),
        ])
    return tuple(common)


def run_diagnostic_tools(session, plan: dict | None = None) -> dict[str, str]:
    results: dict[str, str] = {}
    for tool in diagnostic_tools(plan):
        try:
            output = session.run(tool.command, timeout=tool.timeout_seconds,
                                 privileged=True).output
            # Redact at the source: process listings can carry credentials
            # in command-line arguments.
            results[tool.id] = _redact_text(output)[-tool.max_output_chars:]
        except Exception as exc:
            results[tool.id] = f"probe unavailable: {type(exc).__name__}"
    return results


# ── Start-service diagnostics ───────────────────────────────────────────────
# Approved read-only probes, run automatically when the service fails to
# start or fails its health check. Every interpolated value is validated
# against a strict pattern *and* shell-quoted; an unsafe plan value skips
# the probe rather than reaching the shell.

_SAFE_SERVICE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]*$")
_SAFE_PATH = re.compile(r"^/[A-Za-z0-9._/-]+$")

# Per-section character bounds for the structured diagnostics contract.
_SECTION_LIMITS = {
    "journal_excerpt": 6000, "service_status": 3000, "unit_file": 3000,
    "port_status": 2000, "directory_listing": 3000, "app_log_tail": 3000,
    "resources": 2000, "step_log_tail": 6000,
}


def _bounded(text: str, limit: int) -> str:
    text = _redact_text(text or "")
    if len(text) <= limit:
        return text
    return f"… {len(text) - limit} earlier characters truncated …\n{text[-limit:]}"


def service_diagnostic_tools(plan: dict | None = None) -> tuple[DiagnosticTool, ...]:
    """The fixed read-only probe library for a failed service start/health."""
    plan = plan or {}
    resources = plan.get("resources") or {}
    strategy = str((plan.get("strategy") or {}).get("strategy") or "NATIVE").strip().upper()
    docker_mode = strategy in {"DOCKER", "DOCKER_COMPOSE"}
    service_raw = str(resources.get("service_name") or "")
    container_raw = str(resources.get("container_name") or "")
    release_raw = str(resources.get("release_directory") or "")
    deployment_raw = str(resources.get("deployment_path") or "")
    ports = [p for p in (resources.get("host_port"), resources.get("app_port"))
             if isinstance(p, int) and 1 <= p <= 65535]
    tools: list[DiagnosticTool] = []

    if docker_mode:
        if _SAFE_SERVICE.match(container_raw):
            container = shlex.quote(container_raw)
            tools.append(DiagnosticTool(
                "journal", "Logs", "Container log tail (read-only)",
                f"docker logs --tail 100 {container} 2>&1 || true",
                timeout_seconds=20, max_output_chars=8000))
            tools.append(DiagnosticTool(
                "service_status", "Processes/services", "Container state",
                f"docker inspect --format 'status={{{{.State.Status}}}} exit={{{{.State.ExitCode}}}} "
                f"error={{{{.State.Error}}}} oom={{{{.State.OOMKilled}}}}' {container} 2>&1 || true",
                timeout_seconds=20, max_output_chars=2000))
    elif _SAFE_SERVICE.match(service_raw):
        service = shlex.quote(service_raw)
        unit_path = shlex.quote(f"/etc/systemd/system/{service_raw}.service")
        tools.extend([
            DiagnosticTool(
                "journal", "Logs", "Journal for the plan's unit, last 100 lines",
                f"journalctl -u {service} -n 100 --no-pager 2>&1 || true",
                timeout_seconds=20, max_output_chars=12000),
            DiagnosticTool(
                "service_status", "Processes/services", "systemctl status for the plan's unit",
                f"systemctl status {service} --no-pager -l 2>&1 || true",
                timeout_seconds=20, max_output_chars=4000),
            DiagnosticTool(
                "service_properties", "systemd", "ExecMainStatus/Result and unit paths",
                f"systemctl show {service} --no-pager --property=LoadState,ActiveState,SubState,"
                "Result,ExecMainCode,ExecMainStatus,ExecStart,WorkingDirectory,User,Group,"
                "EnvironmentFiles 2>&1 || true",
                timeout_seconds=20, max_output_chars=3000),
            DiagnosticTool(
                "unit_file", "systemd", "Installed unit file contents",
                f"cat {unit_path} 2>&1 || systemctl cat {service} --no-pager 2>&1 || true",
                timeout_seconds=20, max_output_chars=4000),
        ])

    if ports:
        pattern = "|".join(str(p) for p in dict.fromkeys(ports))
        tools.append(DiagnosticTool(
            "port_status", "Network", "Listening sockets for the app/host port",
            f"(ss -ltnp 2>/dev/null || ss -ltn 2>/dev/null || netstat -ltnp 2>/dev/null) "
            f"| grep -E '[:.]({pattern})\\b' || echo 'nothing is listening on port(s) {pattern}'; "
            "command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | head -n 5 || true",
            timeout_seconds=20, max_output_chars=3000))

    if _SAFE_PATH.match(release_raw):
        release = shlex.quote(release_raw)
        listing = f"ls -ld {release} 2>&1; ls -la {release} 2>&1 | head -n 60"
        if _SAFE_PATH.match(deployment_raw):
            listing += (f"; ls -ld {shlex.quote(deployment_raw)} "
                        f"{shlex.quote(deployment_raw + '/data')} "
                        f"{shlex.quote(deployment_raw + '/shared')} 2>&1")
        tools.append(DiagnosticTool(
            "directory_listing", "Filesystem", "Working directory existence, owner and contents",
            listing, timeout_seconds=20, max_output_chars=4000))
        # App log files the project itself writes, bounded tails only.
        log_dirs = [release_raw + "/logs", release_raw]
        if _SAFE_PATH.match(deployment_raw):
            log_dirs.append(deployment_raw + "/shared/logs")
        globs = " ".join(shlex.quote(d) + "/*.log" for d in log_dirs)
        tools.append(DiagnosticTool(
            "app_logs", "Logs", "Tail of application log files, when present",
            f"for f in {globs}; do if [ -f \"$f\" ]; then echo \"== $f ==\"; "
            "tail -n 50 \"$f\" 2>&1; fi; done; true",
            timeout_seconds=20, max_output_chars=6000))
    return tuple(tools)


def collect_service_diagnostics(session, plan: dict | None = None) -> dict[str, str]:
    """Run the approved read-only probes; never raises, never mutates.

    Each probe has its own timeout so a hung journal cannot stall the
    deployment, and a failed probe is reported in-band instead of hiding
    the rest of the evidence.
    """
    sections: dict[str, str] = {}
    for tool in service_diagnostic_tools(plan):
        try:
            result = session.run(tool.command, timeout=tool.timeout_seconds, privileged=True)
            output = result.output if hasattr(result, "output") else str(result)
            sections[tool.id] = _bounded(output, tool.max_output_chars)
        except Exception as exc:  # transport drop, timeout, fake sessions
            sections[tool.id] = f"diagnostic probe {tool.id} unavailable: {type(exc).__name__}: {exc}"
    return sections


def collect_step_diagnostics(session, plan: dict | None = None,
                             step_id: str = "", log_path: str = "") -> dict[str, str]:
    """Approved read-only evidence for ANY failed step, before classifying.

    Reads the step's own log tail (the evidence that was previously named
    in the failure message but never read), kernel OOM lines, and a
    resource snapshot. Bounded, redacted, never raises, never mutates.
    Service steps additionally get the service probes.
    """
    sections: dict[str, str] = {}
    probes: list[DiagnosticTool] = []
    if log_path and _SAFE_PATH.match(log_path):
        lp = shlex.quote(log_path)
        probes.append(DiagnosticTool(
            "step_log", "Logs", "Tail of the failed step's own log file",
            f"ls -l {lp} 2>&1; tail -n 200 {lp} 2>&1 || true",
            timeout_seconds=20, max_output_chars=12000))
    probes.extend([
        DiagnosticTool(
            "kernel_oom", "Logs", "Kernel OOM-killer evidence",
            "(dmesg 2>/dev/null | grep -iE 'out of memory|oom|killed process' | tail -n 20) "
            "|| (journalctl -k -n 200 --no-pager 2>/dev/null | "
            "grep -iE 'out of memory|oom|killed process' | tail -n 20) || true",
            timeout_seconds=20, max_output_chars=3000),
        DiagnosticTool(
            "resources", "Resources", "Memory, swap and disk snapshot",
            "free -m 2>/dev/null; swapon --show 2>/dev/null; df -h / /opt 2>/dev/null | head -n 5",
            timeout_seconds=20, max_output_chars=2000),
    ])
    for tool in probes:
        try:
            result = session.run(tool.command, timeout=tool.timeout_seconds, privileged=True)
            output = result.output if hasattr(result, "output") else str(result)
            sections[tool.id] = _bounded(output, tool.max_output_chars)
        except Exception as exc:
            sections[tool.id] = f"diagnostic probe {tool.id} unavailable: {type(exc).__name__}: {exc}"
    if step_id in {"START_SERVICE", "VERIFY_HEALTH", "INSTALL_SERVICE_UNIT"}:
        sections.update(collect_service_diagnostics(session, plan))
        # Deeper evidence for the general Doctor loop: what actually exists
        # in the release (entrypoint/layout truth) before any hypothesis.
        # Read-only, bounded, generated dirs excluded.
        resources = (plan or {}).get("resources") or {}
        release_raw = str(resources.get("release_directory") or "")
        if _SAFE_PATH.match(release_raw):
            release = shlex.quote(release_raw)
            deep = [
                DiagnosticTool(
                    "release_tree", "Filesystem",
                    "Release file tree (bounded, dependency dirs excluded)",
                    f"find {release} -maxdepth 3 "
                    "\\( -name .venv -o -name node_modules -o -name .git "
                    "-o -name __pycache__ \\) -prune -o -type f -print 2>/dev/null "
                    f"| sed 's|^{release_raw}/||' | sort | head -n 200",
                    timeout_seconds=20, max_output_chars=6000),
                DiagnosticTool(
                    "entrypoint_candidates", "Entrypoint",
                    "Files declaring a web app instance (names only)",
                    f"grep -rlE 'FastAPI\\(|Flask\\(|Starlette\\(|get_wsgi_application|"
                    f"get_asgi_application' {release} --include='*.py' "
                    "--exclude-dir=.venv --exclude-dir=node_modules 2>/dev/null "
                    f"| sed 's|^{release_raw}/||' | head -n 30; "
                    f"ls {release}/package.json {release}/server.js {release}/index.js "
                    f"{release}/app.js {release}/main.py {release}/app.py 2>/dev/null || true",
                    timeout_seconds=20, max_output_chars=3000),
            ]
            for tool in deep:
                try:
                    result = session.run(tool.command, timeout=tool.timeout_seconds,
                                         privileged=True)
                    output = result.output if hasattr(result, "output") else str(result)
                    sections[tool.id] = _bounded(output, tool.max_output_chars)
                except Exception as exc:
                    sections[tool.id] = (
                        f"diagnostic probe {tool.id} unavailable: "
                        f"{type(exc).__name__}: {exc}")
    return sections


def journal_segment(journal: str) -> str:
    """The journal from the most recent start attempt, so stale errors from
    a previous deployment do not masquerade as this failure's root cause."""
    lines = (journal or "").splitlines()
    start = 0
    for index, line in enumerate(lines):
        if re.search(r"\b(Starting|Started)\b.*\.service", line) or "scheduled restart job" in line.lower():
            start = index
    segment = lines[start:]
    if len(segment) < 5:
        segment = lines[-50:]
    return "\n".join(segment)


def parse_service_properties(text: str) -> dict[str, str]:
    properties: dict[str, str] = {}
    for line in (text or "").splitlines():
        if "=" in line:
            key, _, value = line.partition("=")
            key = key.strip()
            if re.match(r"^[A-Za-z]+$", key) and key not in properties:
                properties[key] = value.strip()[:500]
    return properties


_ERROR_LINE = re.compile(
    r"error|exception|traceback|failed|failure|denied|not found|no module|"
    r"cannot|can't|refused|killed|panic|emerg|invalid|missing|timed out|"
    r"address already|no space|certificate|resolution|syntaxerror|"
    r"status=\d+/|result '|exit-code|core dump|segfault", re.I)
_HEADER_LINE = re.compile(r"^=+\s.*\s=+$")
_CONFIG_LINE = re.compile(r"^(ExecStart|WorkingDirectory|Environment|User|Group|Restart|"
                          r"Description|After|Wants|Type|EnvironmentFile|StandardOutput|"
                          r"StandardError|SyslogIdentifier)=")

# Lines that are evidence *context*, never the exact error. A resource
# snapshot sits at the end of the combined diagnostics text, so without
# this filter its last row (e.g. "/dev/sda 79G 3.8G 71G 6% /") was shown
# to the user as the "Exact error" of a vanished install step. The raw
# snapshot still travels in the separate ``resources`` diagnostics field.
_NON_EVIDENCE_LINE = re.compile(
    r"^(?:"
    # df header + filesystem table rows (any mount source)
    r"Filesystem\s+.*(?:Size|1K-blocks|Used).*|"
    r"\S+\s+[\d.]+[KMGTPE]?\s+[\d.]+[KMGTPE]?\s+[\d.]+[KMGTPE]?\s+\d+%\s+\S+|"
    r"/dev/\S+\s+.*\d+%\s+\S+|"
    # free header/rows
    r"(?:total\s+used\s+free\b.*|Mem:\s+[\d\s]+|Swap:\s+[\d\s]+|"
    r"-/\+ buffers/cache:.*)|"
    # swapon header/rows
    r"(?:NAME\s+TYPE\s+SIZE\s+USED\s+PRIO|"
    r"\S+\s+(?:file|partition)\s+[\d.]+[KMGT]\s+[\d.]+[KMGTB]?\s+-?\d+)|"
    # /proc/loadavg row
    r"\d+\.\d+\s+\d+\.\d+\s+\d+\.\d+\s+\d+/\d+\s+\d+|"
    # ls -l rows and their total line
    r"(?:[dlcbps-][rwxStTs-]{9}[.+@]?\s+\d+\s+\S+\s+\S+\s+\d+\b.*|total\s+\d+)|"
    # LaunchForge's own notices/heartbeats are progress, not errors
    r"\[launchforge\].*|"
    # Caddy info-level JSON (tls.cache.maintenance etc.) is routine
    # background noise, never the exact error.
    r".*\"level\"\s*:\s*\"(?:info|debug)\"|"
    r".*tls\.cache\.maintenance.*|"
    r".*started background certificate maintenance.*|"
    r".*\binstall heartbeat\b.*"
    r")$", re.I)

# Lines that name the actual failure of an install/long step. When one of
# these exists it is the exact error, ahead of generic error-looking lines
# and ahead of any snapshot/context line.
_PREFERRED_ERROR_LINE = re.compile(
    r"npm (?:ERR!|error\b)|gyp ERR!|yarn error\b|pnpm (?:ERR!|error\b)|"
    r"^\s*ERROR[:\s]|pip.*\bERROR\b|"
    r"out of memory|oom[- ]?kill|killed process|memory cgroup out of memory|"
    r"cannot allocate memory|ENOMEM\b|JavaScript heap out of memory|"
    r"\"level\"\s*:\s*\"(?:error|fatal)\"|adapting config.*error|"
    r"LAUNCHFORGE_CADDY_(?:CONFIG|MAIN)_INVALID|LAUNCHFORGE_USER_CADDYFILE_INVALID", re.I)

EMPTY_STEP_LOG_LINE = (
    "The step log was empty: the process produced no error output before "
    "it stopped (it may have been killed, e.g. by the OOM killer on a "
    "low-memory server)."
)


def is_evidence_line(line: str) -> bool:
    stripped = line.strip()
    return bool(stripped) and not _HEADER_LINE.match(stripped) \
        and not _CONFIG_LINE.match(stripped) \
        and not _NON_EVIDENCE_LINE.match(stripped) \
        and not re.match(
            r"^(Result|ExecMainStatus|ExecMainCode|ActiveState|SubState|LoadState)=",
            stripped)


def meaningful_error_line(text: str) -> str:
    """The single best exact-error line in ``text``, or "" if none exists.

    Preferred install/OOM error lines win; resource-snapshot, heartbeat
    and [launchforge] notice lines never qualify.
    """
    lines = [line.strip() for line in (text or "").splitlines()
             if is_evidence_line(line)]
    preferred = [line for line in lines if _PREFERRED_ERROR_LINE.search(line)]
    if preferred:
        return _redact_text(preferred[-1])[:300]
    errors = [line for line in lines if _ERROR_LINE.search(line)]
    if errors:
        return _redact_text(errors[-1])[:300]
    return ""


def root_cause_lines(text: str, limit: int = 15) -> list[str]:
    """The exact error lines a classification rests on, redacted.

    A Python traceback is preserved as a block (its tail names the file,
    line and exception); otherwise the most recent error-looking lines win.
    Section headers, unit-file config lines, resource-snapshot rows,
    heartbeats and [launchforge] notices are never root causes. Preferred
    install/OOM error lines (npm ERR!, pip ERROR, killed process) are
    placed last so ``[-1]`` is the exact error shown to the user.
    """
    lines = [line.rstrip() for line in (text or "").splitlines()
             if is_evidence_line(line)]
    traceback_at = [i for i, line in enumerate(lines)
                    if "Traceback (most recent call last)" in line]
    chosen: list[str] = []
    if traceback_at:
        # The traceback block ends at its exception line; everything after
        # it is other evidence sections, not part of the traceback.
        block = []
        for line in lines[traceback_at[-1]:traceback_at[-1] + 30]:
            block.append(line)
            if len(block) > 1 and re.search(
                    r"(?:Error|Exception|Interrupt|Exit|Failure)(?::|$)", line):
                break
        chosen = block[-limit:]
    errors = [line for line in lines if _ERROR_LINE.search(line)]
    preferred = [line for line in lines if _PREFERRED_ERROR_LINE.search(line)]
    for line in errors[-limit:]:
        if line not in chosen and line not in preferred:
            chosen.append(line)
    for line in preferred[-limit:]:
        if line not in chosen:
            chosen.append(line)
    if not chosen:
        chosen = lines[-3:]
    return [_redact_text(line.strip())[:300] for line in chosen[-limit:]]


def diagnostics_text(step_output: str, sections: dict[str, str] | None) -> str:
    """Combined classification input: step output + labeled evidence."""
    parts = [step_output or ""]
    sections = sections or {}
    if sections.get("journal"):
        parts.append("=== JOURNAL ===\n" + journal_segment(sections["journal"]))
    for key in ("step_log", "kernel_oom", "resources",
                "service_status", "service_properties", "unit_file",
                "port_status", "directory_listing", "app_logs",
                "release_tree", "entrypoint_candidates"):
        if sections.get(key):
            parts.append(f"=== {key.upper()} ===\n{sections[key]}")
    return "\n".join(part for part in parts if part)


def build_step_diagnostics(plan: dict, step_id: str, step_output: str,
                           sections: dict[str, str] | None = None,
                           tried_fixes: list[dict] | None = None) -> dict[str, Any]:
    """Assemble the structured diagnostics contract for a failed step.

    Classification comes from the deterministic signature KB over the step
    output plus the collected journal/evidence, so the root cause shown to
    the user is the journal's own error line - never a bare exit code or a
    section header.
    """
    try:
        from .command_policy import classify_failure
    except ImportError:
        from command_policy import classify_failure
    sections = sections or {}
    tried = list(tried_fixes or [])
    combined = diagnostics_text(step_output, sections)
    diagnosis = classify_failure(step_id, combined, plan)

    journal = journal_segment(sections.get("journal") or "")
    properties = parse_service_properties(sections.get("service_properties") or "")
    unit_file = sections.get("unit_file") or ""
    exec_start = ""
    match = re.search(r"^ExecStart=(.+)$", unit_file, re.M)
    if match:
        exec_start = match.group(1).strip()
    elif properties.get("ExecStart"):
        argv = re.search(r"argv\[\]=([^;]+)", properties["ExecStart"])
        exec_start = (argv.group(1) if argv else properties["ExecStart"]).strip()
    workdir_match = re.search(r"^WorkingDirectory=(.+)$", unit_file, re.M)
    working_directory = (workdir_match.group(1).strip() if workdir_match
                         else properties.get("WorkingDirectory", ""))

    lines = root_cause_lines(combined)
    # Exact health evidence first: probe URL/result, service state,
    # listening socket, and positive serving lines - never only
    # "logs name no specific error".
    exact_health = []
    for line in combined.splitlines():
        low_line = line.lower()
        if any(k in low_line for k in (
                "no healthy response from", "launchforge_service_inactive",
                "launchforge_service_crash_loop", "launchforge_health_no_route",
                "nothing is listening on port", "caddy serving static files",
                "server running", "active: ", "main pid:")):
            clean = line.strip()[:200]
            if clean and clean not in exact_health:
                exact_health.append(clean)
    if exact_health:
        lines = exact_health[-4:] + [ln for ln in lines if ln not in exact_health]
    # Why each repair failed is evidence, verbatim from its output.
    for fix in tried:
        if str(fix.get("result") or "") == "FAILED" and fix.get("detail"):
            detail_lines = [ln.strip()[:200] for ln in str(fix["detail"]).splitlines()
                            if any(k in ln for k in (
                                "LAUNCHFORGE_", "candidate:", "found:",
                                "document root:", "not found", "FAILED"))]
            for ln in detail_lines[-4:]:
                entry = f"{fix.get('remediation_id')} failed: {ln}"
                if entry not in lines:
                    lines.append(entry)
    # The step's own log tail and the resource snapshot travel as their
    # own bounded fields: context for the dashboard/Doctor, never mixed
    # into root_cause_lines where a df row once posed as the exact error.
    step_log_raw = sections.get("step_log") or ""
    step_log_tail = "\n".join(
        line for line in step_log_raw.splitlines()
        if not re.match(r"^[dlcbps-][rwxStTs-]{9}[.+@]?\s+\d+\s+\S+\s+\S+\s+\d+\b",
                        line.strip()))
    step_log_empty = "step_log" in sections and not any(
        is_evidence_line(line) for line in step_log_raw.splitlines())
    if step_log_empty:
        # Say so explicitly instead of inventing an error from context
        # lines; a real preferred line (e.g. kernel OOM) stays last.
        if meaningful_error_line(combined):
            lines = [EMPTY_STEP_LOG_LINE] + [
                line for line in lines if line != EMPTY_STEP_LOG_LINE]
        else:
            lines = [EMPTY_STEP_LOG_LINE]
    elif not lines:
        lines = [EMPTY_STEP_LOG_LINE]
    if diagnosis is not None:
        classification, owner = diagnosis.classification, diagnosis.owner
        confidence, signature = diagnosis.confidence, diagnosis.signature
        remediation_id = diagnosis.remediation_id or ""
        root_cause = diagnosis.root_cause or (lines[-1] if lines else "The step failed.")
        tried_ids = {str(fix.get("remediation_id") or "") for fix in tried}
        if remediation_id and remediation_id not in tried_ids and len(tried) < 2:
            next_action = (f"LaunchForge will apply the approved fix {remediation_id} "
                           "and retry the step automatically.")
        elif remediation_id and remediation_id in tried_ids and diagnosis.exhausted_action:
            # Approved fix already tried and the same cause remains: now
            # (and only now) surface the exact genuine next action.
            next_action = diagnosis.exhausted_action
        else:
            next_action = diagnosis.action or (
                "AI Doctor read the step log evidence above; the exact error lines are shown in the excerpt.")
    else:
        classification, owner, confidence, signature, remediation_id = (
            "UNKNOWN", "INFRA", 0.3, "unknown", "")
        root_cause = lines[-1] if lines else (
            "The step failed without printing an error; the journal excerpt "
            "below is the evidence collected from the server.")
        next_action = (
            "AI Doctor read the step log and server evidence above and tried "
            "every approved automatic fix for this signature; the exact error "
            "lines are shown in the evidence excerpt. Deployment stopped only "
            "because no approved fix remained for this cause.")
    if any("LAUNCHFORGE_RELEASE_MISSING" in str(fix.get("detail") or "") for fix in tried):
        next_action = ("The release directory is missing on the server; LaunchForge "
                       "re-transfers the project once and retries the steps. " + next_action)

    return {
        "root_cause": _redact_text(root_cause)[:600],
        "classification": classification,
        "owner": owner,
        "confidence": confidence,
        "signature": signature,
        "root_cause_lines": lines,
        "journal_excerpt": _bounded(journal, _SECTION_LIMITS["journal_excerpt"]),
        "service_status": _bounded(sections.get("service_status") or "",
                                   _SECTION_LIMITS["service_status"]),
        "service_properties": {k: _redact_text(v) for k, v in properties.items()},
        "exec_main_status": properties.get("ExecMainStatus", ""),
        "result": properties.get("Result", ""),
        "unit_file": _bounded(unit_file, _SECTION_LIMITS["unit_file"]),
        "exec_start": _redact_text(exec_start)[:500],
        "working_directory": working_directory[:500],
        "port_status": _bounded(sections.get("port_status") or "",
                                _SECTION_LIMITS["port_status"]),
        "directory_listing": _bounded(sections.get("directory_listing") or "",
                                      _SECTION_LIMITS["directory_listing"]),
        "app_log_tail": _bounded(sections.get("app_logs") or "",
                                 _SECTION_LIMITS["app_log_tail"]),
        "resources": _bounded(sections.get("resources") or "",
                              _SECTION_LIMITS["resources"]),
        "step_log_tail": _bounded(step_log_tail,
                                  _SECTION_LIMITS["step_log_tail"]),
        "tried_fixes": tried,
        "remediation_id": remediation_id,
        "next_action": _redact_text(next_action)[:800],
    }
