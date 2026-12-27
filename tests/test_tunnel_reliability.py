"""Tunnel reliability: non-interactive SSH, screening, DNS retry, providers."""
from __future__ import annotations
import io, json
from app import tunnels
from app.tunnels import (FallbackTunnel, LocalhostRunTunnel, PinggyTunnel,
                         ServeoTunnel, TunnelError, check_public_url_health,
                         ensure_cloudflared)

class FakeProcess:
    def __init__(self, lines):
        self.stdout = iter(lines); self.stderr = iter(()); self.pid = 4242
        self._exit = None; self.terminated = False
    def poll(self): return self._exit
    def terminate(self): self.terminated = True; self._exit = -15
    def kill(self): self.terminated = True; self._exit = -9
    def wait(self, timeout=None): return self._exit

def mock_popen(monkeypatch, process):
    calls = []
    def fake(command, **kwargs):
        calls.append((command, kwargs)); return process
    monkeypatch.setattr(tunnels.subprocess, "Popen", fake)
    return calls

def test_pinggy_command_noninteractive_free_user(monkeypatch):
    proc = FakeProcess(["https://abc.a.pinggy.link\n"])
    calls = mock_popen(monkeypatch, proc)
    monkeypatch.setattr(tunnels.shutil, "which", lambda n: "/usr/bin/ssh")
    monkeypatch.setattr(PinggyTunnel, "_debugger_public_url", lambda self: None)
    t = PinggyTunnel(local_port=8000, timeout_seconds=5)
    assert t.start() == "https://abc.a.pinggy.link"
    cmd, kwargs = calls[0]
    assert "free@a.pinggy.io" in cmd
    assert "BatchMode=yes" in cmd and "PasswordAuthentication=no" in cmd
    assert "KbdInteractiveAuthentication=no" in cmd
    assert kwargs["stdin"] is tunnels.subprocess.DEVNULL
    assert not any("PreferredAuthentications=password" in c for c in cmd)
    t.stop()

def test_localhost_run_noninteractive(monkeypatch):
    proc = FakeProcess(["https://x9.lhr.life\n"])
    calls = mock_popen(monkeypatch, proc)
    monkeypatch.setattr(tunnels.shutil, "which", lambda n: "/usr/bin/ssh")
    t = LocalhostRunTunnel(local_port=8000, timeout_seconds=5)
    assert t.start() == "https://x9.lhr.life"
    cmd, kwargs = calls[0]
    assert "BatchMode=yes" in cmd and kwargs["stdin"] is tunnels.subprocess.DEVNULL
    t.stop()

def test_serveo_url_and_command(monkeypatch):
    proc = FakeProcess(["Forwarding HTTP traffic from https://abc.serveo.net\n"])
    calls = mock_popen(monkeypatch, proc)
    monkeypatch.setattr(tunnels.shutil, "which", lambda n: "/usr/bin/ssh")
    t = ServeoTunnel(local_port=8000, timeout_seconds=5)
    assert t.start() == "https://abc.serveo.net"
    assert "serveo.net" in calls[0][0]
    t.stop()

class Resp:
    def __init__(self, body, status=200): self._b = body.encode(); self.status = status
    def read(self, n=-1): return self._b
    def __enter__(self): return self
    def __exit__(self, *a): return False

def test_screening_page_verified_via_marker():
    def opener(req, timeout=None):
        if req.full_url.endswith("/api/health"):
            return Resp("<html>Pinggy screening: you are about to visit</html>")
        return Resp("<html><title>LaunchForge</title></html>")
    h = check_public_url_health("https://x.a.pinggy.link", opener=opener)
    assert h.ok and "marker" in h.detail

def test_screening_without_marker_not_ok():
    def opener(req, timeout=None):
        return Resp("<html>Pinggy screening page</html>")
    h = check_public_url_health("https://x.a.pinggy.link", opener=opener)
    assert not h.ok and "screening" in h.detail

class DnsFlaky:
    provider_name = "localhost.run"; public_url = None
    def __init__(self): self.calls = 0
    def start(self):
        self.calls += 1
        if self.calls == 1:
            raise TunnelError("ssh: Could not resolve hostname localhost.run")
        return "https://x9.lhr.life"
    def stop(self): pass

def test_dns_failure_retried(monkeypatch):
    monkeypatch.setattr(tunnels.time, "sleep", lambda s: None)
    p = DnsFlaky()
    fb = FallbackTunnel(providers=[p])
    assert fb.start() == "https://x9.lhr.life" and p.calls == 2

def test_ensure_cloudflared_download(tmp_path, monkeypatch):
    monkeypatch.setattr(tunnels.platform, "system", lambda: "Linux")
    monkeypatch.setattr(tunnels.platform, "machine", lambda: "x86_64")
    payload = b"x" * 11_000_000
    def opener(req, timeout=None): return Resp(payload.decode("latin1"))
    # Resp encodes utf8; use raw instead
    class Raw(Resp):
        def read(self, n=-1): return payload
    path = ensure_cloudflared(tmp_path, opener=lambda r, timeout=None: Raw(""))
    assert path and (tmp_path / "cloudflared").stat().st_size == len(payload)
    # cached second call does not re-download
    assert ensure_cloudflared(tmp_path, opener=lambda r, timeout=None: (_ for _ in ()).throw(AssertionError())) == path
