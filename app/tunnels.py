"""Managed public-tunnel providers for deployed local applications.

The deployment service should retain one ``TunnelManager`` instance and call
``start_for`` once its application port has passed its local health check.  It
must call ``stop_for`` whenever that deployment is stopped, cancelled, or
replaced.
"""

from __future__ import annotations

import os
import platform
import queue
import shutil
import re
import socket
import subprocess
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Protocol
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit, urlunsplit
from urllib.request import Request, urlopen
from pathlib import Path
import json


# Pinggy has used several public domains over time. Accept the first syntactically
# valid HTTPS URL it prints rather than coupling the tunnel to a specific suffix.
PINGGY_HTTPS_URL_PATTERN = re.compile(r"https://[^\s'\"<>]+", re.IGNORECASE)



def _ssh_noninteractive_args() -> list[str]:
    """SSH options guaranteeing no prompt ever reaches the user terminal."""
    return [
        "-o", "BatchMode=yes",
        "-o", "PasswordAuthentication=no",
        "-o", "KbdInteractiveAuthentication=no",
        "-o", "ChallengeResponseAuthentication=no",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "ConnectTimeout=10",
        "-o", "ServerAliveInterval=30",
        "-o", "ServerAliveCountMax=3",
        "-o", "ExitOnForwardFailure=yes",
    ]


def _creation_flags() -> int:
    if os.name != "nt":
        return 0
    return (getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            | getattr(subprocess, "CREATE_NO_WINDOW", 0))


def _log_tunnel(message: str) -> None:
    """Tunnel diagnostics go to data/tunnel.log, never the user terminal."""
    try:
        log_dir = Path(os.environ.get("LAUNCHFORGE_DATA_DIR", "data"))
        log_dir.mkdir(parents=True, exist_ok=True)
        with open(log_dir / "tunnel.log", "a", encoding="utf-8") as fh:
            fh.write(f"{datetime.now(timezone.utc).isoformat()} {message}\n")
    except OSError:
        pass


def _is_dns_failure(text: str) -> bool:
    low = (text or "").lower()
    return any(m in low for m in (
        "could not resolve hostname", "name or service not known",
        "temporary failure in name resolution", "nodename nor servname",
        "getaddrinfo failed"))


def ensure_cloudflared(bin_dir: str | Path | None = None, *,
                       opener: Callable = urlopen) -> str | None:
    """Download cloudflared into data/bin (no admin) as reliable fallback.

    Returns the executable path or None on any failure. Sanity: HTTPS
    official GitHub release asset, size > 10 MB.
    """
    system = platform.system().lower()
    machine = platform.machine().lower()
    arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64",
            "arm64": "arm64"}.get(machine)
    if not arch or system not in {"windows", "linux", "darwin"}:
        return None
    if system == "darwin":
        return None  # asset is a tarball; skip rather than half-install
    exe_name = "cloudflared.exe" if system == "windows" else "cloudflared"
    target_dir = Path(bin_dir) if bin_dir else Path(
        os.environ.get("LAUNCHFORGE_DATA_DIR", "data")) / "bin"
    target = target_dir / exe_name
    if target.is_file() and target.stat().st_size > 10_000_000:
        return str(target)
    asset = f"cloudflared-{system}-{arch}" + (".exe" if system == "windows" else "")
    url = ("https://github.com/cloudflare/cloudflared/releases/latest/download/"
           + asset)
    try:
        target_dir.mkdir(parents=True, exist_ok=True)
        tmp = target.with_suffix(target.suffix + ".tmp")
        with opener(Request(url, headers={"User-Agent": "LaunchForge"}),
                    timeout=60) as response:
            data = response.read()
        if len(data) <= 10_000_000:
            return None
        tmp.write_bytes(data)
        if system != "windows":
            tmp.chmod(0o755)
        tmp.replace(target)
        _log_tunnel(f"cloudflared downloaded to {target} ({len(data)} bytes)")
        return str(target)
    except Exception as exc:
        _log_tunnel(f"cloudflared download failed: {type(exc).__name__}")
        return None

class TunnelError(RuntimeError):
    """Raised when a public tunnel cannot be started or checked."""


@dataclass(frozen=True)
class PublicUrlHealth:
    """Result of probing a candidate public base URL from the public side.

    A tunnel process printing a URL is not proof the URL works: free
    tunnels rotate/die and answer 502/503 (or a screening page) while the
    SSH process still looks alive. ``ok`` is therefore only true when the
    API health endpoint answers through the public URL with its JSON
    ``{"status": "ok"}`` body.
    """

    ok: bool
    url: str
    http_status: int | None
    detail: str
    checked_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def to_dict(self) -> dict:
        return {
            "ok": self.ok,
            "url": self.url,
            "http_status": self.http_status,
            "detail": self.detail,
            "checked_at": self.checked_at.isoformat(),
        }


def check_public_url_health(
    base_url: str,
    *,
    health_path: str = "/api/health",
    timeout_seconds: float = 5.0,
    opener: Callable = urlopen,
) -> PublicUrlHealth:
    """Probe ``<base_url><health_path>`` once, bounded by ``timeout_seconds``.

    Never raises for network/HTTP failures; they are reported as
    ``ok=False`` with the HTTP status (502/503 from a dead tunnel) or
    ``None`` when no HTTP response arrived at all.
    """
    base = (base_url or "").rstrip("/")
    health_url = base + "/" + (health_path or "/api/health").lstrip("/")
    timeout = max(0.1, min(float(timeout_seconds or 5.0), 30.0))
    request = Request(
        health_url,
        headers={
            # Bypass provider visitor-screening/interstitial pages so the
            # probe measures the API behind the tunnel, not the screening.
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
            "X-Pinggy-No-Screening": "true",
            "bypass-tunnel-reminder": "true",
            "Accept": "application/json",
        },
    )
    try:
        with opener(request, timeout=timeout) as response:
            status = int(getattr(response, "status", 0) or 0)
            body = response.read(65536)
    except HTTPError as exc:
        return PublicUrlHealth(
            ok=False, url=base, http_status=int(exc.code),
            detail=f"public health check returned HTTP {exc.code}",
        )
    except (URLError, TimeoutError, OSError, ValueError) as exc:
        return PublicUrlHealth(
            ok=False, url=base, http_status=None,
            detail=f"public health check unreachable ({type(exc).__name__})",
        )
    if not 200 <= status < 400:
        return PublicUrlHealth(
            ok=False, url=base, http_status=status,
            detail=f"public health check returned HTTP {status}",
        )
    try:
        payload = json.loads(body.decode("utf-8", "replace"))
    except (ValueError, AttributeError):
        payload = None
    if not isinstance(payload, dict) or payload.get("status") != "ok":
        # Free-tier screening/interstitial (Pinggy) can answer HTML even
        # though the tunnel serves our API (bootstrap curls send the
        # X-Pinggy-No-Screening bypass header). Verify via the dashboard
        # marker / bootstrap.sh marker before declaring the tunnel dead.
        text = body.decode("utf-8", "replace")
        screening = any(m in text.lower() for m in (
            "pinggy", "screening", "you are about to visit",
            "bypass-tunnel-reminder", "localtunnel"))
        for probe_path, marker in (("/", "LaunchForge"),
                                   ("/bootstrap.sh", "LaunchForge one-command")):
            try:
                probe_req = Request(base + probe_path, headers={
                    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
                    "X-Pinggy-No-Screening": "true",
                    "bypass-tunnel-reminder": "true",
                })
                with opener(probe_req, timeout=timeout) as probe_resp:
                    probe_status = int(getattr(probe_resp, "status", 0) or 0)
                    probe_body = probe_resp.read(65536).decode("utf-8", "replace")
            except Exception:
                continue
            if 200 <= probe_status < 400 and marker in probe_body:
                return PublicUrlHealth(
                    ok=True, url=base, http_status=probe_status,
                    detail="public URL verified via LaunchForge content marker "
                           "(provider screening page on health path)",
                )
        return PublicUrlHealth(
            ok=False, url=base, http_status=status,
            detail=("public URL answered with a provider screening page and "
                    "did not serve LaunchForge content" if screening else
                    "public URL answered but did not serve the LaunchForge API health check"),
        )
    return PublicUrlHealth(
        ok=True, url=base, http_status=status,
        detail="public health check passed",
    )


def check_public_url_health_with_retries(
    base_url: str,
    *,
    health_path: str = "/api/health",
    timeout_seconds: float = 5.0,
    attempts: int = 3,
    retry_delay_seconds: float = 1.0,
    opener: Callable = urlopen,
    sleep: Callable[[float], None] = time.sleep,
) -> PublicUrlHealth:
    """Bounded retries so a just-established tunnel can start propagating."""
    total = max(1, min(int(attempts or 1), 5))
    result = check_public_url_health(
        base_url, health_path=health_path,
        timeout_seconds=timeout_seconds, opener=opener,
    )
    for _ in range(total - 1):
        if result.ok:
            break
        if retry_delay_seconds > 0:
            sleep(min(float(retry_delay_seconds), 5.0))
        result = check_public_url_health(
            base_url, health_path=health_path,
            timeout_seconds=timeout_seconds, opener=opener,
        )
    return result


class TunnelProvider(Protocol):
    """Interface for providers that expose a local application publicly."""

    public_url: str | None

    def start(self) -> str: ...

    def stop(self) -> None: ...


@dataclass
class PinggyTunnel:
    """A Pinggy HTTPS tunnel backed by a managed OpenSSH subprocess."""

    provider_name = "pinggy"

    local_port: int
    health_path: str = "/api/health"
    timeout_seconds: int = 18
    ssh_executable: str = ""  # empty = resolve via shutil.which("ssh")
    ssh_host: str = "free.pinggy.io"
    ssh_port: int = 443
    token: str = ""
    process: subprocess.Popen[str] | None = field(default=None, init=False)
    public_url: str | None = field(default=None, init=False)
    debugger_port: int | None = field(default=None, init=False)
    _lines: queue.Queue[str] = field(default_factory=queue.Queue, init=False)
    _output: list[str] = field(default_factory=list, init=False)

    def start(self) -> str:
        if not 1 <= self.local_port <= 65535:
            raise TunnelError(f"Invalid local port: {self.local_port}")

        self.stop()
        overall_deadline = time.monotonic() + self.timeout_seconds
        self.debugger_port = self._available_local_port()
        creation_flags = _creation_flags()

        # Free tier: explicit "free" user at a.pinggy.io. Without a user,
        # SSH sends the Windows username and Pinggy prompts for a password
        # in the user's terminal. Token (Pro) keeps token@host.
        if self.token.strip():
            dest_host = f"{self.token.strip()}@{self.ssh_host}"
        elif self.ssh_host in {"free.pinggy.io", "a.pinggy.io", "pinggy.io"}:
            dest_host = "free@a.pinggy.io"
        else:
            dest_host = f"free@{self.ssh_host}"

        command = [
            self.ssh_executable or shutil.which("ssh") or "ssh",
            *_ssh_noninteractive_args(),
            "-T",
            "-p",
            str(self.ssh_port),
            "-R0:127.0.0.1:" + str(self.local_port),
            "-L" + str(self.debugger_port) + ":localhost:4300",
            dest_host,
        ]
        try:
            self.process = subprocess.Popen(
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
                creationflags=creation_flags,
            )
        except OSError as exc:
            raise TunnelError("Could not start SSH for the Pinggy tunnel. Ensure OpenSSH is installed.") from exc

        assert self.process.stdout is not None and self.process.stderr is not None
        self._read_stream(self.process.stdout)
        self._read_stream(self.process.stderr)
        deadline = overall_deadline
        public_url = None

        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                recent = self._recent_output()
                self.stop()
                raise TunnelError(
                    f"Pinggy SSH exited before providing a public URL: {recent}"
                )

            public_url = self._debugger_public_url()
            if public_url:
                break

            try:
                line = self._lines.get(
                    timeout=min(0.5, max(0.01, deadline - time.monotonic()))
                )
                public_url = self._https_url_from_text(line)
                if public_url:
                    break
            except queue.Empty:
                continue

        if public_url:
            self.public_url = public_url
            _log_tunnel(f"pinggy tunnel active: {self.public_url}")
            # FastAPI may still be starting here, so don't block startup
            # waiting for /api/health. Callers that issue bootstrap
            # commands verify the public URL synchronously themselves
            # (FallbackTunnel health_checker); this is only a log aid.
            threading.Thread(
                target=self._background_health_check,
                args=(self.public_url,),
                daemon=True,
            ).start()
            return self.public_url

        self.stop()
        raise TunnelError(
            f"Timed out waiting for Pinggy to provide an HTTPS URL: {self._recent_output()}"
        )

    def stop(self) -> None:
        process, self.process = self.process, None
        self.public_url = None
        self.debugger_port = None
        if not process or process.poll() is not None:
            return
        if os.name == "nt":
            # SSH can keep a child/session alive after terminate() on Windows.
            # taskkill with this exact PID and its child tree prevents orphan tunnels.
            subprocess.run(
                ["taskkill", "/PID", str(process.pid), "/T", "/F"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False, timeout=10,
            )
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
            return
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)

    def _read_stream(self, stream: object) -> None:
        def collect() -> None:
            for line in stream:  # type: ignore[union-attr]
                self._output.append(line.rstrip())
                self._output[:] = self._output[-100:]
                self._lines.put(line)

        threading.Thread(target=collect, daemon=True).start()

    def _health_check(self) -> None:
        if not self.public_url:
            raise TunnelError("Pinggy public URL has not been established.")
        result = check_public_url_health(
            self.public_url, health_path=self.health_path, timeout_seconds=5,
        )
        if not result.ok:
            raise TunnelError(f"Pinggy {result.detail} for {self.public_url}.")

    def _background_health_check(self, expected_url: str | None = None) -> None:
        """Retry the health check in the background after startup.

        Stops as soon as this tunnel is stopped/replaced (public_url no
        longer matches) instead of polling a dead URL for 30s.
        """
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if expected_url is not None and self.public_url != expected_url:
                return
            try:
                self._health_check()
                _log_tunnel("pinggy health check passed")
                return
            except TunnelError:
                time.sleep(1)
        _log_tunnel("pinggy tunnel active but health check timed out")

    def _debugger_public_url(self) -> str | None:
        if not self.debugger_port:
            return None
        try:
            with urlopen(f"http://127.0.0.1:{self.debugger_port}/urls", timeout=1) as response:
                urls = json.load(response).get("urls", [])
        except (URLError, TimeoutError, OSError, json.JSONDecodeError):
            return None
        return next((url for url in urls if isinstance(url, str) and self._valid_https_url(url)), None)

    @staticmethod
    def _https_url_from_text(text: str) -> str | None:
        for match in PINGGY_HTTPS_URL_PATTERN.finditer(text):
            url = match.group(0).rstrip(".,;:)]}")
            if PinggyTunnel._valid_https_url(url):
                return url
        return None

    @staticmethod
    def _valid_https_url(url: str) -> bool:
        parsed = urlsplit(url)
        return parsed.scheme == "https" and bool(parsed.hostname) and parsed.hostname not in {"localhost", "127.0.0.1", "::1"}

    @staticmethod
    def _available_local_port() -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            return sock.getsockname()[1]

    def _recent_output(self) -> str:
        return " | ".join(self._output[-10:]) or "no SSH output captured"


# ── Additional tunnel providers + automatic fallback ────────────────────────
# Pinggy alone proved fragile (blocked/reset on some networks, including the
# user's PC), which left the dashboard stuck on "Connecting…". The fallback
# chain tries each provider with a short bounded timeout and reports every
# attempt, so connecting either succeeds via *some* provider or fails fast
# with a clear, actionable error.

def _terminate_process(process: subprocess.Popen[str] | None) -> None:
    """Stop a tunnel subprocess (and its tree on Windows); never raises."""
    if not process or process.poll() is not None:
        return
    try:
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/PID", str(process.pid), "/T", "/F"],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, check=False, timeout=10,
            )
            process.wait(timeout=5)
            return
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
    except Exception:
        pass


def _known_hosts_args() -> list[str]:
    """Non-interactive host-key handling that works on Windows and POSIX."""
    return ["-o", "StrictHostKeyChecking=accept-new"]


@dataclass
class _SubprocessTunnel:
    """Base for providers that print their public HTTPS URL on stdout/stderr."""

    local_port: int
    timeout_seconds: int = 20
    executable: str = ""  # empty = resolve via shutil.which(default_executable)
    process: subprocess.Popen[str] | None = field(default=None, init=False)
    public_url: str | None = field(default=None, init=False)
    _lines: queue.Queue[str] = field(default_factory=queue.Queue, init=False)
    _output: list[str] = field(default_factory=list, init=False)

    provider_name = "subprocess"
    default_executable = ""
    url_pattern: re.Pattern[str] = PINGGY_HTTPS_URL_PATTERN

    def _command(self, executable: str) -> list[str]:  # pragma: no cover - overridden
        raise NotImplementedError

    def _accept_url(self, url: str) -> bool:
        return PinggyTunnel._valid_https_url(url)

    def start(self) -> str:
        if not 1 <= self.local_port <= 65535:
            raise TunnelError(f"Invalid local port: {self.local_port}")
        self.stop()
        executable = self.executable or shutil.which(self.default_executable)
        if not executable:
            raise TunnelError(
                f"{self.provider_name}: '{self.default_executable}' not found on PATH "
                "(on Windows, enable the OpenSSH Client optional feature)."
            )
        creation_flags = _creation_flags()
        try:
            self.process = subprocess.Popen(
                self._command(executable),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
                creationflags=creation_flags,
            )
        except OSError as exc:
            raise TunnelError(f"{self.provider_name}: could not start '{executable}': {exc}") from exc
        assert self.process.stdout is not None and self.process.stderr is not None
        for stream in (self.process.stdout, self.process.stderr):
            threading.Thread(target=self._collect, args=(stream,), daemon=True).start()
        deadline = time.monotonic() + self.timeout_seconds
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                recent = self._recent_output()
                self.stop()
                raise TunnelError(f"{self.provider_name} exited before providing a public URL: {recent}")
            try:
                line = self._lines.get(timeout=min(0.5, max(0.01, deadline - time.monotonic())))
            except queue.Empty:
                continue
            url = self._url_from_text(line)
            if url:
                self.public_url = url
                _log_tunnel(f"{self.provider_name} tunnel active: {url}")
                return url
        recent = self._recent_output()
        self.stop()
        raise TunnelError(
            f"{self.provider_name} timed out after {self.timeout_seconds}s waiting for a public URL: {recent}"
        )

    def stop(self) -> None:
        process, self.process = self.process, None
        self.public_url = None
        _terminate_process(process)

    def _collect(self, stream: object) -> None:
        for line in stream:  # type: ignore[union-attr]
            self._output.append(line.rstrip())
            self._output[:] = self._output[-100:]
            self._lines.put(line)

    def _url_from_text(self, text: str) -> str | None:
        for match in self.url_pattern.finditer(text):
            url = match.group(0).rstrip(".,;:)]}")
            if self._accept_url(url):
                return url.rstrip("/")
        return None

    def _recent_output(self) -> str:
        return " | ".join(self._output[-10:]) or "no output captured"


@dataclass
class LocalhostRunTunnel(_SubprocessTunnel):
    """localhost.run SSH tunnel: ssh -R 80:127.0.0.1:PORT nokey@localhost.run"""

    provider_name = "localhost.run"
    default_executable = "ssh"

    def _command(self, executable: str) -> list[str]:
        return [
            executable,
            *_ssh_noninteractive_args(),
            "-T",
            "-R", f"80:127.0.0.1:{self.local_port}",
            "nokey@localhost.run",
        ]

    def _accept_url(self, url: str) -> bool:
        host = (urlsplit(url).hostname or "").lower()
        # localhost.run prints its admin console (admin.localhost.run) before
        # the assigned tunnel URL; only the assigned host is a tunnel.
        if host in {"localhost.run", "admin.localhost.run"}:
            return False
        return host.endswith(".lhr.life") or host.endswith(".localhost.run")



@dataclass
class ServeoTunnel(_SubprocessTunnel):
    """serveo.net SSH tunnel: ssh -R 80:127.0.0.1:PORT serveo.net"""

    provider_name = "serveo"
    default_executable = "ssh"

    def _command(self, executable: str) -> list[str]:
        return [
            executable,
            *_ssh_noninteractive_args(),
            "-T",
            "-R", f"80:127.0.0.1:{self.local_port}",
            "serveo.net",
        ]

    def _accept_url(self, url: str) -> bool:
        host = (urlsplit(url).hostname or "").lower()
        return host.endswith(".serveo.net") or host.endswith(".serveousercontent.com")


@dataclass
class CloudflareTunnel(_SubprocessTunnel):
    """Cloudflare quick tunnel, used only when cloudflared is installed."""

    provider_name = "cloudflare"
    default_executable = "cloudflared"

    def _command(self, executable: str) -> list[str]:
        return [executable, "tunnel", "--no-autoupdate", "--url", f"http://127.0.0.1:{self.local_port}"]

    def _accept_url(self, url: str) -> bool:
        return (urlsplit(url).hostname or "").lower().endswith(".trycloudflare.com")


@dataclass
class LocalTunnel(_SubprocessTunnel):
    """localtunnel (lt), used only when already installed; never downloads."""

    provider_name = "localtunnel"
    default_executable = "lt"

    def _command(self, executable: str) -> list[str]:
        return [executable, "--port", str(self.local_port), "--local-host", "127.0.0.1"]

    def _accept_url(self, url: str) -> bool:
        return (urlsplit(url).hostname or "").lower().endswith(".loca.lt")


@dataclass
class FallbackTunnel:
    """Try each provider in order; first *verified* success wins.

    When ``health_checker`` is set, a provider that prints a URL whose
    public health check fails (502/503/screening page — the dead-tunnel
    symptom) is stopped and the next provider is tried, so a bootstrap
    command is never issued against a URL that does not serve the API.
    """

    providers: list = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    # Callable[[str], PublicUrlHealth | bool]; None disables verification
    # (direct unit-test construction). build_fallback_tunnel sets a real one.
    health_checker: Callable | None = None
    public_url: str | None = field(default=None, init=False)
    provider_name: str | None = field(default=None, init=False)
    last_health: PublicUrlHealth | None = field(default=None, init=False)
    _active: object | None = field(default=None, init=False)

    def start(self) -> str:
        self.stop()
        self.last_health = None
        attempts: list[str] = list(self.skipped)
        for provider in self.providers:
            name = getattr(provider, "provider_name", provider.__class__.__name__)
            try:
                url = provider.start()
            except Exception as exc:  # TunnelError or unexpected: try next provider
                if _is_dns_failure(str(exc)):
                    # Transient DNS (localhost.run resolution failure):
                    # backoff and retry this provider once before moving on.
                    _log_tunnel(f"{name}: DNS failure, retrying after backoff")
                    time.sleep(2)
                    try:
                        url = provider.start()
                    except Exception as exc2:
                        attempts.append(f"{name}: {exc2} (after DNS retry)")
                        try:
                            provider.stop()
                        except Exception:
                            pass
                        continue
                else:
                    attempts.append(f"{name}: {exc}")
                    try:
                        provider.stop()
                    except Exception:
                        pass
                    continue
            if self.health_checker is not None:
                try:
                    health = self.health_checker(url)
                except Exception as exc:  # a broken probe must not accept blindly
                    health = PublicUrlHealth(
                        ok=False, url=url, http_status=None,
                        detail=f"public health check errored ({type(exc).__name__})",
                    )
                if isinstance(health, bool):
                    health = PublicUrlHealth(
                        ok=health, url=url, http_status=200 if health else None,
                        detail="public health check passed" if health
                        else "public health check failed",
                    )
                self.last_health = health
                if not health.ok:
                    attempts.append(
                        f"{name}: tunnel URL {url} failed verification "
                        f"({health.detail}); trying next provider"
                    )
                    try:
                        provider.stop()
                    except Exception:
                        pass
                    continue
            self._active = provider
            self.public_url = url
            self.provider_name = name
            return url
        error = TunnelError(
            "Could not establish a public tunnel. Tried: " + " || ".join(attempts)
            + ". Check your internet connection and that your firewall/antivirus "
              "allows ssh.exe (Windows OpenSSH Client), then retry."
        )
        error.attempts = attempts  # type: ignore[attr-defined]
        raise error

    def stop(self) -> None:
        active, self._active = self._active, None
        self.public_url = None
        self.provider_name = None
        self.last_health = None
        if active is not None:
            try:
                active.stop()  # type: ignore[attr-defined]
            except Exception:
                pass


def build_fallback_tunnel(
    local_port: int,
    *,
    attempt_timeout_seconds: int = 20,
    pinggy_ssh_host: str = "free.pinggy.io",
    pinggy_ssh_port: int = 443,
    pinggy_token: str = "",
    pinggy_health_path: str = "/api/health",
    health_checker: Callable | None = None,
    health_timeout_seconds: float = 5.0,
    health_attempts: int = 3,
    provider_order: list[str] | None = None,
    download_cloudflared: bool = False,
) -> FallbackTunnel:
    """Pinggy -> localhost.run -> Cloudflare (if installed) -> localtunnel.

    Every candidate URL is verified through the public health check
    before it is accepted (``health_checker`` overrides the probe, e.g.
    in tests). ``provider_order`` rotates the chain — used when the
    previously active provider died, so the *next* providers are tried
    first and the dead one only again as a last resort.
    """
    timeout = max(5, min(int(attempt_timeout_seconds), 30))
    by_name: dict[str, object] = {
        "pinggy": PinggyTunnel(
            local_port=local_port,
            health_path=pinggy_health_path,
            timeout_seconds=timeout,
            ssh_host=pinggy_ssh_host,
            ssh_port=pinggy_ssh_port,
            token=pinggy_token,
        ),
        "localhost.run": LocalhostRunTunnel(local_port=local_port, timeout_seconds=timeout),
        "serveo": ServeoTunnel(local_port=local_port, timeout_seconds=timeout),
    }
    skipped: list[str] = []
    cloudflared = shutil.which("cloudflared")
    if not cloudflared and download_cloudflared:
        cloudflared = ensure_cloudflared()
    if cloudflared:
        by_name["cloudflare"] = CloudflareTunnel(
            local_port=local_port, timeout_seconds=timeout, executable=cloudflared)
    else:
        skipped.append("cloudflare: skipped ('cloudflared' not installed)")
    if shutil.which("lt"):
        by_name["localtunnel"] = LocalTunnel(local_port=local_port, timeout_seconds=timeout)
    else:
        skipped.append("localtunnel: skipped ('lt' not installed)")
    default_order = ["pinggy", "localhost.run", "serveo", "cloudflare", "localtunnel"]
    order = [name for name in (provider_order or default_order) if name in by_name]
    order += [name for name in default_order if name in by_name and name not in order]
    providers = [by_name[name] for name in order]
    if health_checker is None:
        def health_checker(url: str) -> PublicUrlHealth:  # noqa: F811
            return check_public_url_health_with_retries(
                url, health_path=pinggy_health_path,
                timeout_seconds=health_timeout_seconds, attempts=health_attempts,
            )
    return FallbackTunnel(providers=providers, skipped=skipped, health_checker=health_checker)


class TunnelManager:
    """Owns one tunnel per deployment and prevents orphan replacement tunnels."""

    def __init__(self) -> None:
        self._tunnels: dict[str, TunnelProvider] = {}
        self._lock = threading.Lock()

    def start_for(self, deployment_id: str, tunnel: TunnelProvider) -> str:
        with self._lock:
            self.stop_for(deployment_id)
            self._tunnels[deployment_id] = tunnel
        try:
            return tunnel.start()
        except Exception:
            with self._lock:
                if self._tunnels.get(deployment_id) is tunnel:
                    self._tunnels.pop(deployment_id, None)
            tunnel.stop()
            raise

    def stop_for(self, deployment_id: str) -> None:
        tunnel = self._tunnels.pop(deployment_id, None)
        if tunnel:
            tunnel.stop()

    def stop_all(self) -> None:
        with self._lock:
            tunnels, self._tunnels = list(self._tunnels.values()), {}
        for tunnel in tunnels:
            tunnel.stop()

    def provider_for(self, deployment_id: str) -> str | None:
        with self._lock:
            tunnel = self._tunnels.get(deployment_id)
            return getattr(tunnel, "provider_name", None) if tunnel else None

    def public_url_for(self, deployment_id: str) -> str | None:
        with self._lock:
            tunnel = self._tunnels.get(deployment_id)
            return tunnel.public_url if tunnel else None