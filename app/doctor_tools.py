"""Bounded, read-only diagnostic tool registry for the AI Doctor.

Tool commands are platform-owned constants. The model can request a tool ID in a
future extension, but it can never provide or alter a shell string.
"""
from __future__ import annotations

import shlex
from dataclasses import dataclass


@dataclass(frozen=True)
class DiagnosticTool:
    id: str
    group: str
    description: str
    command: str
    timeout_seconds: int = 30
    max_output_chars: int = 1600


def diagnostic_tools(plan: dict | None = None) -> tuple[DiagnosticTool, ...]:
    plan = plan or {}
    resources = plan.get("resources") or {}
    strategy = str((plan.get("strategy") or {}).get("strategy") or "NATIVE").strip().upper()
    docker_mode = strategy in {"DOCKER", "DOCKER_COMPOSE"}
    service = shlex.quote(str(resources.get("service_name") or ""))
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
            DiagnosticTool("process_service", "Processes/services", "Plan-owned system service and process state", f"ps -eo pid,ppid,user,stat,etime,cmd --sort=-pid | head -n 40; systemctl is-active {service} 2>/dev/null || true; systemctl show {service} --no-pager 2>/dev/null | grep -E '^(User|Group|ExecStart|WorkingDirectory|Restart|ActiveState)=' || true"),
            DiagnosticTool("systemd_unit", "systemd", "Unit validation, failed units and journal tail", f"systemd-analyze verify /etc/systemd/system/{service}.service 2>&1 || true; systemctl --failed --no-legend 2>/dev/null | head -n 20; journalctl -u {service} -n 40 --no-pager 2>&1 || true"),
            DiagnosticTool("web_servers", "Web servers", "Managed Nginx, Apache, Caddy, Traefik and HAProxy status", "for unit in nginx apache2 caddy traefik haproxy; do systemctl is-active \"$unit\" 2>/dev/null && echo \"$unit=active\" || true; done"),
            DiagnosticTool("logs_kernel_auth", "Logs", "Bounded kernel, service and authentication warning tails", f"journalctl -p warning..alert -n 40 --no-pager 2>&1 || true; journalctl -u {service} -n 40 --no-pager 2>&1 || true"),
        ])
    return tuple(common)


def run_diagnostic_tools(session, plan: dict | None = None) -> dict[str, str]:
    results: dict[str, str] = {}
    for tool in diagnostic_tools(plan):
        try:
            results[tool.id] = session.run(tool.command, timeout=tool.timeout_seconds, privileged=True).output[-tool.max_output_chars:]
        except Exception as exc:
            results[tool.id] = f"probe unavailable: {type(exc).__name__}"
    return results
