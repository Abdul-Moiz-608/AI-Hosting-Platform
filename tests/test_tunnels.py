"""Tunnel provider fallback tests (all subprocesses mocked, no network)."""

from __future__ import annotations

import pytest

from app import tunnels
from app.tunnels import (
    CloudflareTunnel,
    FallbackTunnel,
    LocalTunnel,
    LocalhostRunTunnel,
    PinggyTunnel,
    TunnelError,
    build_fallback_tunnel,
)


class FakeProcess:
    def __init__(self, lines, *, exit_code=None):
        self.stdout = iter(lines)
        self.stderr = iter(())
        self.stdin = None
        self.pid = 4242
        self._exit_code = exit_code
        self.terminated = False

    def poll(self):
        return self._exit_code

    def terminate(self):
        self.terminated = True
        self._exit_code = -15

    def kill(self):
        self.terminated = True
        self._exit_code = -9

    def wait(self, timeout=None):
        return self._exit_code


def mock_popen(monkeypatch, process):
    calls = []

    def fake_popen(command, **kwargs):
        calls.append(command)
        return process

    monkeypatch.setattr(tunnels.subprocess, "Popen", fake_popen)
    return calls


class FailingProvider:
    provider_name = "pinggy"
    public_url = None

    def __init__(self):
        self.stopped = False

    def start(self):
        raise TunnelError("Pinggy SSH exited before providing a public URL: reset")

    def stop(self):
        self.stopped = True


def test_pinggy_failure_falls_back_to_localhost_run(monkeypatch):
    process = FakeProcess([
        "Welcome to localhost.run\n",
        "tunneled with tls termination, https://abc123.lhr.life\n",
    ])
    calls = mock_popen(monkeypatch, process)
    monkeypatch.setattr(tunnels.shutil, "which", lambda name: "/usr/bin/ssh")
    failing = FailingProvider()
    fallback = FallbackTunnel(providers=[
        failing,
        LocalhostRunTunnel(local_port=8000, timeout_seconds=5),
    ])
    assert fallback.start() == "https://abc123.lhr.life"
    assert fallback.provider_name == "localhost.run"
    assert fallback.public_url == "https://abc123.lhr.life"
    assert failing.stopped is True
    command = calls[0]
    assert "nokey@localhost.run" in command
    assert "80:127.0.0.1:8000" in command
    assert "StrictHostKeyChecking=accept-new" in command
    fallback.stop()
    assert process.terminated is True


def test_all_providers_fail_with_clear_error():
    fallback = FallbackTunnel(
        providers=[FailingProvider()],
        skipped=["cloudflare: skipped ('cloudflared' not installed)"],
    )
    with pytest.raises(TunnelError) as excinfo:
        fallback.start()
    message = str(excinfo.value)
    assert "pinggy" in message and "cloudflare" in message
    assert "firewall" in message and "ssh.exe" in message
    assert len(excinfo.value.attempts) == 2


def test_localhost_run_url_parsing_rejects_bare_domain():
    tunnel = LocalhostRunTunnel(local_port=8000)
    assert tunnel._url_from_text("see https://localhost.run/docs") is None
    # Admin console URL is printed before the assigned tunnel URL.
    assert tunnel._url_from_text("admin: https://admin.localhost.run/") is None
    assert tunnel._url_from_text("https://x9.lhr.life") == "https://x9.lhr.life"
    assert tunnel._url_from_text("https://x9.localhost.run") == "https://x9.localhost.run"


def test_cloudflare_and_localtunnel_url_parsing():
    cf = CloudflareTunnel(local_port=8000)
    assert cf._url_from_text("| https://foo-bar.trycloudflare.com |") == "https://foo-bar.trycloudflare.com"
    assert cf._url_from_text("https://example.com") is None
    lt = LocalTunnel(local_port=8000)
    assert lt._url_from_text("your url is: https://tidy-cat.loca.lt") == "https://tidy-cat.loca.lt"
    assert lt._url_from_text("https://example.com") is None


def test_pinggy_url_parsing():
    assert PinggyTunnel._https_url_from_text(
        "https://abc.a.pinggy.link") == "https://abc.a.pinggy.link"
    assert PinggyTunnel._https_url_from_text("https://127.0.0.1:8000") is None


def test_timeout_cleans_up_process(monkeypatch):
    process = FakeProcess([])  # never prints, never exits
    mock_popen(monkeypatch, process)
    monkeypatch.setattr(tunnels.shutil, "which", lambda name: "/usr/bin/ssh")
    tunnel = LocalhostRunTunnel(local_port=8000, timeout_seconds=1)
    with pytest.raises(TunnelError, match="timed out"):
        tunnel.start()
    assert process.terminated is True
    assert tunnel.process is None
    assert tunnel.public_url is None


def test_early_exit_cleans_up_and_reports_output(monkeypatch):
    process = FakeProcess(["Connection reset by peer\n"], exit_code=255)
    mock_popen(monkeypatch, process)
    monkeypatch.setattr(tunnels.shutil, "which", lambda name: "/usr/bin/ssh")
    tunnel = LocalhostRunTunnel(local_port=8000, timeout_seconds=5)
    with pytest.raises(TunnelError, match="Connection reset"):
        tunnel.start()
    assert tunnel.process is None


def test_missing_executable_is_clear_error(monkeypatch):
    monkeypatch.setattr(tunnels.shutil, "which", lambda name: None)
    tunnel = LocalhostRunTunnel(local_port=8000, timeout_seconds=5)
    with pytest.raises(TunnelError, match="OpenSSH"):
        tunnel.start()


def test_build_fallback_order_and_skips(monkeypatch):
    monkeypatch.setattr(tunnels.shutil, "which", lambda name: None)
    fallback = build_fallback_tunnel(8000, attempt_timeout_seconds=15)
    names = [p.provider_name for p in fallback.providers]
    assert names == ["pinggy", "localhost.run", "serveo"]
    assert all(p.timeout_seconds == 15 for p in fallback.providers)
    assert any("cloudflare" in s for s in fallback.skipped)
    assert any("localtunnel" in s for s in fallback.skipped)

    monkeypatch.setattr(tunnels.shutil, "which", lambda name: f"/usr/bin/{name}")
    fallback = build_fallback_tunnel(8000)
    names = [p.provider_name for p in fallback.providers]
    assert names == ["pinggy", "localhost.run", "serveo", "cloudflare", "localtunnel"]
    assert fallback.skipped == []
