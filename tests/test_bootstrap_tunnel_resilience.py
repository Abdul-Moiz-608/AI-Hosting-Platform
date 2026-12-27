"""Bootstrap tunnel 502 resilience: verify before issuing, restart if dead.

Regression context: after rebuilding the Linode, SSH was fine but the
bootstrap curl to the localhost.run tunnel got HTTP 502 twice — the
tunnel URL was dead/rotated while the platform kept issuing commands
against it. All network/subprocess access here is mocked.
"""
from __future__ import annotations

import os
import stat
import subprocess
import threading
from datetime import datetime, timedelta
from urllib.error import HTTPError, URLError

import pytest
from fastapi import HTTPException

import app.main as main
from app import tunnels
from app.models import Server
from app.tunnels import (
    FallbackTunnel,
    PinggyTunnel,
    PublicUrlHealth,
    TunnelError,
    build_fallback_tunnel,
    check_public_url_health,
)

DEAD_URL = "https://dead123.lhr.life"
NEW_URL = "https://fresh456.trycloudflare.com"
CONFIGURED_URL = "https://launchforge.example.com"


def health(ok, url, code=200, detail=None):
    return PublicUrlHealth(
        ok=ok, url=url, http_status=code,
        detail=detail or ("public health check passed" if ok
                           else f"public health check returned HTTP {code}"),
    )


@pytest.fixture(autouse=True)
def clean_tunnel_state(monkeypatch):
    initial = {
        "status": "unknown", "public_url": None, "previous_public_url": None,
        "provider": None, "checked_at": None, "http_status": None,
        "detail": None, "version": 0, "requires_regenerate": False,
    }
    with main._tunnel_state_lock:
        saved = dict(main._tunnel_state)
        main._tunnel_state.clear()
        main._tunnel_state.update(initial)
    monkeypatch.setattr(main.settings, "public_api_base_url", "")
    monkeypatch.setattr(main.settings, "allow_local_bootstrap_base_url", False)
    monkeypatch.setattr(main.settings, "tunnel_health_check_attempts", 1)
    monkeypatch.setattr(main, "_has_awaiting_bootstrap", lambda: True)
    yield
    with main._tunnel_state_lock:
        main._tunnel_state.clear()
        main._tunnel_state.update(saved)


class FakeTunnel:
    def __init__(self, url=NEW_URL, provider="cloudflare", error=None):
        self.url = url
        self.provider_name = provider
        self.public_url = None
        self.last_health = health(True, url)
        self.error = error
        self.stopped = False

    def start(self):
        if self.error:
            raise self.error
        self.public_url = self.url
        return self.url

    def stop(self):
        self.stopped = True
        self.public_url = None


class FakeTunnelManager:
    def __init__(self, url=None, provider=None):
        self.url = url
        self.provider = provider
        self.stopped = []

    def public_url_for(self, _id):
        return self.url

    def provider_for(self, _id):
        return self.provider

    def stop_for(self, _id):
        self.stopped.append(self.url)
        self.url = None
        self.provider = None

    def start_for(self, _id, tunnel):
        url = tunnel.start()
        self.url = url
        self.provider = tunnel.provider_name
        return url


def install_manager(monkeypatch, manager):
    monkeypatch.setattr(main, "tunnel_manager", manager)
    return manager


def install_probe(monkeypatch, mapping):
    calls = []

    def fake_probe(url, **_kwargs):
        calls.append(url)
        return mapping[url]

    monkeypatch.setattr(main, "check_public_url_health_with_retries", fake_probe)
    return calls


def install_build(monkeypatch, tunnel):
    captured = {}

    def fake_build(port, **kwargs):
        captured["port"] = port
        captured.update(kwargs)
        return tunnel

    monkeypatch.setattr(main, "build_fallback_tunnel", fake_build)
    return captured


def make_server(status="AWAITING_BOOTSTRAP", expires_in_minutes=10):
    return Server(
        id="server-1", label="Linode server", host="203.0.113.10",
        status=status, public_key="ssh-ed25519 AAAA",
        encrypted_private_key="x", token_digest="original-digest",
        token_expires_at=datetime.utcnow() + timedelta(minutes=expires_in_minutes),
        created_at=datetime.utcnow(),
    )


# ── Public health probe ──────────────────────────────────────────────────────

class _Response:
    def __init__(self, status, body):
        self.status = status
        self._body = body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, _n=-1):
        return self._body


def test_probe_accepts_only_real_api_health_json():
    ok = check_public_url_health(
        "https://x.example.com",
        opener=lambda req, timeout: _Response(200, b'{"status": "ok"}'))
    assert ok.ok and ok.http_status == 200

    screening = check_public_url_health(
        "https://x.example.com",
        opener=lambda req, timeout: _Response(200, b"<html>checking your browser</html>"))
    assert not screening.ok
    assert "did not serve" in screening.detail


def test_probe_classifies_502_and_unreachable():
    def raise_502(req, timeout):
        raise HTTPError(req.full_url, 502, "Bad Gateway", None, None)

    dead = check_public_url_health("https://x.example.com", opener=raise_502)
    assert not dead.ok and dead.http_status == 502

    def raise_url_error(req, timeout):
        raise URLError("connection refused")

    unreachable = check_public_url_health(
        "https://x.example.com", opener=raise_url_error)
    assert not unreachable.ok and unreachable.http_status is None


# ── Fallback chain verification ──────────────────────────────────────────────

class _Provider:
    def __init__(self, name, url):
        self.provider_name = name
        self.url = url
        self.public_url = None
        self.stopped = False

    def start(self):
        self.public_url = self.url
        return self.url

    def stop(self):
        self.stopped = True
        self.public_url = None


def test_fallback_rejects_unverified_url_and_tries_next_provider():
    dead = _Provider("localhost.run", DEAD_URL)
    fresh = _Provider("cloudflare", NEW_URL)
    fallback = FallbackTunnel(
        providers=[dead, fresh],
        health_checker=lambda url: health(url == NEW_URL, url,
                                          200 if url == NEW_URL else 502),
    )
    assert fallback.start() == NEW_URL
    assert fallback.provider_name == "cloudflare"
    assert dead.stopped is True
    assert fallback.last_health.ok


def test_build_fallback_rotates_provider_order_and_verifies(monkeypatch):
    monkeypatch.setattr(tunnels.shutil, "which", lambda name: f"/usr/bin/{name}")
    fallback = build_fallback_tunnel(
        8000, provider_order=["cloudflare", "localtunnel", "pinggy", "localhost.run", "serveo"])
    assert [p.provider_name for p in fallback.providers] == [
        "cloudflare", "localtunnel", "pinggy", "localhost.run", "serveo"]
    assert fallback.health_checker is not None


def test_pinggy_start_returns_url(monkeypatch):
    """Regression: Pinggy start referenced an undefined deadline name."""
    class FakeProcess:
        stdout = iter(["https://abc.a.pinggy.link\n"])
        stderr = iter(())
        class _Stdin:
            def write(self, _data):
                pass

            def flush(self):
                pass

        stdin = _Stdin()
        pid = 4242

        def poll(self):
            return None

        def terminate(self):
            pass

        def kill(self):
            pass

        def wait(self, timeout=None):
            return 0

    monkeypatch.setattr(tunnels.subprocess, "Popen",
                        lambda command, **kwargs: FakeProcess())
    monkeypatch.setattr(tunnels.shutil, "which", lambda name: "/usr/bin/ssh")
    monkeypatch.setattr(PinggyTunnel, "_debugger_public_url", lambda self: None)
    monkeypatch.setattr(PinggyTunnel, "_background_health_check",
                        lambda self, expected_url=None: None)
    tunnel = PinggyTunnel(local_port=8000, timeout_seconds=5, token="tok")
    assert tunnel.start() == "https://abc.a.pinggy.link"


# ── Verify-before-issue / restart on death ───────────────────────────────────

def test_dead_existing_tunnel_restarts_with_new_url(monkeypatch):
    manager = install_manager(
        monkeypatch, FakeTunnelManager(url=DEAD_URL, provider="localhost.run"))
    install_probe(monkeypatch, {DEAD_URL: health(False, DEAD_URL, 502)})
    captured = install_build(monkeypatch, FakeTunnel())

    assert main.start_public_tunnel() == NEW_URL
    # Next providers after the dead one are tried first.
    assert captured["provider_order"] == [
        "serveo", "cloudflare", "localtunnel", "pinggy", "localhost.run"]
    assert callable(captured["health_checker"])
    assert DEAD_URL in manager.stopped
    payload = main.tunnel_status_payload()
    assert payload["status"] == "healthy"
    assert payload["public_url"] == NEW_URL
    assert payload["provider"] == "cloudflare"
    assert payload["previous_public_url"] == DEAD_URL
    assert payload["version"] >= 2
    # A command was already shown against the dead URL.
    assert payload["requires_regenerate"] is True
    assert payload["checked_at"]


def test_healthy_existing_tunnel_is_reused_after_verification(monkeypatch):
    install_manager(
        monkeypatch, FakeTunnelManager(url=NEW_URL, provider="cloudflare"))
    calls = install_probe(monkeypatch, {NEW_URL: health(True, NEW_URL)})
    monkeypatch.setattr(main, "build_fallback_tunnel",
                        lambda *a, **k: pytest.fail("must not restart a live tunnel"))
    assert main.start_public_tunnel() == NEW_URL
    assert calls == [NEW_URL]
    assert main.tunnel_status_payload()["requires_regenerate"] is False


def test_configured_dead_url_falls_back_to_verified_tunnel(monkeypatch):
    install_manager(monkeypatch, FakeTunnelManager())
    monkeypatch.setattr(main.settings, "public_api_base_url", CONFIGURED_URL)
    install_probe(monkeypatch, {CONFIGURED_URL: health(False, CONFIGURED_URL, 503)})
    install_build(monkeypatch, FakeTunnel())

    assert main.start_public_tunnel() == NEW_URL
    payload = main.tunnel_status_payload()
    assert payload["provider"] == "cloudflare"
    assert "PUBLIC_API_BASE_URL" in payload["detail"]
    assert payload["previous_public_url"] == CONFIGURED_URL


def test_configured_dead_and_tunnel_fails_is_clear_error(monkeypatch):
    install_manager(monkeypatch, FakeTunnelManager())
    monkeypatch.setattr(main.settings, "public_api_base_url", CONFIGURED_URL)
    install_probe(monkeypatch, {CONFIGURED_URL: health(False, CONFIGURED_URL, 502)})
    install_build(monkeypatch, FakeTunnel(error=TunnelError("all providers failed")))

    with pytest.raises(TunnelError) as excinfo:
        main.start_public_tunnel()
    message = str(excinfo.value)
    assert CONFIGURED_URL in message and "502" in message
    assert "all providers failed" in message
    payload = main.tunnel_status_payload()
    assert payload["status"] == "error"
    assert payload["requires_regenerate"] is True


def test_local_bootstrap_url_exception_skips_public_probe(monkeypatch):
    install_manager(monkeypatch, FakeTunnelManager())
    monkeypatch.setattr(main.settings, "public_api_base_url", "http://127.0.0.1:8000")
    monkeypatch.setattr(main.settings, "allow_local_bootstrap_base_url", True)
    monkeypatch.setattr(
        main, "check_public_url_health_with_retries",
        lambda *a, **k: pytest.fail("local test URL must not be probed publicly"))
    assert main.start_public_tunnel() == "http://127.0.0.1:8000"
    payload = main.tunnel_status_payload()
    assert payload["status"] == "healthy" and payload["provider"] == "configured"


def test_no_token_issued_when_tunnel_dead_and_restart_fails(monkeypatch):
    install_manager(
        monkeypatch, FakeTunnelManager(url=DEAD_URL, provider="localhost.run"))
    install_probe(monkeypatch, {DEAD_URL: health(False, DEAD_URL, 502)})
    install_build(monkeypatch, FakeTunnel(error=TunnelError("no provider worked")))

    server = make_server()
    with pytest.raises(HTTPException) as excinfo:
        main.reconnect_server(server.id, db=None)
    assert excinfo.value.status_code == 502
    assert server.token_digest == "original-digest"

    with pytest.raises(HTTPException) as excinfo:
        main.register_server(main.ServerCreate(host="203.0.113.10"), db=None)
    assert excinfo.value.status_code == 502


def test_post_tunnel_verifies_and_returns_state_fields(monkeypatch):
    from fastapi.testclient import TestClient

    install_manager(monkeypatch, FakeTunnelManager())

    def fake_start():
        main._record_tunnel_state(
            status="healthy", public_url=NEW_URL, provider="cloudflare",
            detail="public health check passed", http_status=200)
        return NEW_URL

    monkeypatch.setattr(main, "start_public_tunnel", fake_start)
    client = TestClient(main.app)
    response = client.post("/api/tunnel")
    assert response.status_code == 200
    body = response.json()
    assert body["public_url"] == NEW_URL
    assert body["provider"] == "cloudflare"
    assert body["status"] == "healthy" and body["healthy"] is True
    assert body["checked_at"] and body["version"] >= 1
    assert body["requires_regenerate"] is False

    # GET is poll-safe: it must not probe the network.
    monkeypatch.setattr(
        main, "check_public_url_health_with_retries",
        lambda *a, **k: pytest.fail("GET /api/tunnel must not probe"))
    assert client.get("/api/tunnel").json()["public_url"] == NEW_URL


# ── Payload expiry / regenerate fields ───────────────────────────────────────

def test_bootstrap_payload_expiry_and_tunnel_fields(monkeypatch):
    install_manager(
        monkeypatch, FakeTunnelManager(url=NEW_URL, provider="cloudflare"))
    main._record_tunnel_state(
        status="healthy", public_url=NEW_URL, provider="cloudflare",
        detail="public health check passed", http_status=200)
    server = make_server()
    payload = main.bootstrap_payload(server, "secret-token", NEW_URL)
    assert payload["token_expires_at"] == server.token_expires_at.isoformat()
    assert payload["bootstrap_expires_at"] == payload["token_expires_at"]
    assert 0 < payload["bootstrap_expires_in_seconds"] <= 600
    assert payload["tunnel_provider"] == "cloudflare"
    assert payload["tunnel_url"] == NEW_URL
    assert payload["tunnel_status"] == "healthy"
    assert payload["tunnel_checked_at"]
    assert payload["tunnel_version"] >= 1
    assert payload["requires_regenerate"] is False
    assert payload["bootstrap"]["requires_regenerate"] is False
    assert payload["tunnel"]["requires_regenerate"] is False
    # Download step retries and classifies instead of a bare curl 502.
    assert "--retry 3" in payload["bootstrap_command"]
    assert "tunnel/API is unreachable" in payload["bootstrap_command"]


def test_serialize_awaiting_server_exposes_expiry_and_regenerate(monkeypatch):
    install_manager(monkeypatch, FakeTunnelManager())
    expired = make_server(expires_in_minutes=-1)
    data = main.serialize(expired)
    assert data["bootstrap"]["expired"] is True
    assert data["bootstrap"]["requires_regenerate"] is True
    assert data["tunnel"]["version"] == 0

    ready = make_server(status="READY")
    assert main.serialize(ready)["bootstrap"] is None


# ── Background monitor ───────────────────────────────────────────────────────

def test_monitor_tick_only_checks_while_awaiting():
    calls = []
    monitor = main.TunnelHealthMonitor(
        interval_seconds=0.01,
        check_callback=lambda: calls.append(1),
        awaiting_callback=lambda: False,
    )
    with main._tunnel_state_lock:
        main._tunnel_state["requires_regenerate"] = True
    assert monitor.tick() is False
    assert calls == []
    assert main.tunnel_status_payload()["requires_regenerate"] is False

    monitor._awaiting = lambda: True
    assert monitor.tick() is True
    assert calls == [1]


def test_monitor_thread_starts_and_stops_without_leaking():
    checked = threading.Event()
    monitor = main.TunnelHealthMonitor(
        interval_seconds=0.01, initial_delay_seconds=0,
        check_callback=checked.set, awaiting_callback=lambda: True,
    )
    monitor.start()
    try:
        assert checked.wait(timeout=5)
        assert monitor.running
    finally:
        monitor.stop(timeout=5)
    assert not monitor.running


def test_monitor_once_restarts_only_when_awaiting(monkeypatch):
    calls = []
    monkeypatch.setattr(main, "start_public_tunnel",
                        lambda: calls.append(1) or NEW_URL)
    monkeypatch.setattr(main, "_has_awaiting_bootstrap", lambda: False)
    assert main._monitor_tunnel_once() is False
    assert calls == []

    monkeypatch.setattr(main, "_has_awaiting_bootstrap", lambda: True)
    assert main._monitor_tunnel_once() is True
    assert calls == [1]


# ── Bootstrap script failure classification ──────────────────────────────────

def _run_bootstrap_script(tmp_path, responses):
    """Run bootstrap.sh with a stub curl. responses: key -> [(code, body)]."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    cases = []
    for key, sequence in responses.items():
        for index, (code, body) in enumerate(sequence, start=1):
            safe_body = body.replace("'", "'\\''")
            cases.append(f"  {key}:{index}) code={code}; body='{safe_body}' ;;")
    stub = bindir / "curl"
    stub.write_text(
        "#!/bin/sh\n"
        "out=''; url=''; prev=''\n"
        "for a in \"$@\"; do\n"
        "  case \"$prev\" in -o) out=\"$a\" ;; esac\n"
        "  case \"$a\" in http*) url=\"$a\" ;; esac\n"
        "  prev=\"$a\"\n"
        "done\n"
        "echo \"$url\" >> \"$CURL_LOG\"\n"
        "case \"$url\" in\n"
        "  */api/health) key=health ;;\n"
        "  *bootstrap-config) key=config ;;\n"
        "  *handshake) key=handshake ;;\n"
        "  *) key=other ;;\n"
        "esac\n"
        "count_file=\"$CURL_STATE.$key\"\n"
        "count=0; [ -f \"$count_file\" ] && count=$(cat \"$count_file\")\n"
        "count=$((count + 1)); echo \"$count\" > \"$count_file\"\n"
        "code=599; body='{}'\n"
        "case \"$key:$count\" in\n"
        + "\n".join(cases) + "\n"
        "esac\n"
        "[ -n \"$out\" ] && printf '%s' \"$body\" > \"$out\"\n"
        "printf '%s' \"$code\"\n"
        "[ \"$code\" = \"000\" ] && exit 7\n"
        "exit 0\n"
    )
    stub.chmod(stub.stat().st_mode | stat.S_IEXEC)
    script = tmp_path / "bootstrap.sh"
    script.write_text(main.bootstrap_script_content())
    log = tmp_path / "curl.log"
    env = {
        **os.environ,
        "PATH": f"{bindir}:{os.environ['PATH']}",
        "API_BASE": "https://tunnel.example.com",
        "SERVER_ID": "server-1",
        "BOOTSTRAP_TOKEN": "super-secret-token-value",
        "BOOTSTRAP_RETRY_DELAY_SECONDS": "0",
        "CURL_LOG": str(log),
        "CURL_STATE": str(tmp_path / "state"),
    }
    result = subprocess.run(
        ["bash", str(script)], capture_output=True, text=True,
        timeout=30, env=env)
    urls = log.read_text().splitlines() if log.exists() else []
    assert "super-secret-token-value" not in result.stdout + result.stderr
    return result, urls


@pytest.mark.skipif(os.name != "posix", reason="bootstrap script is bash")
def test_script_dead_tunnel_retries_then_clear_message_token_unused(tmp_path):
    result, urls = _run_bootstrap_script(tmp_path, {
        "health": [(502, "")] * 4,
    })
    assert result.returncode != 0
    assert "tunnel/API is unreachable" in result.stderr
    assert "token was not used" in result.stderr
    assert len([u for u in urls if u.endswith("/api/health")]) == 4
    assert not any("bootstrap-config" in u for u in urls)


@pytest.mark.skipif(os.name != "posix", reason="bootstrap script is bash")
def test_script_token_invalid_401_not_retried(tmp_path):
    result, urls = _run_bootstrap_script(tmp_path, {
        "health": [(200, '{"status":"ok"}')],
        "config": [(401, '{"detail":"Invalid or expired bootstrap token"}')],
    })
    assert result.returncode != 0
    assert "invalid or expired" in result.stderr
    assert "Regenerate" in result.stderr
    assert len([u for u in urls if "bootstrap-config" in u]) == 1


@pytest.mark.skipif(os.name != "posix", reason="bootstrap script is bash")
def test_script_token_already_used_409_not_retried(tmp_path):
    result, urls = _run_bootstrap_script(tmp_path, {
        "health": [(200, '{"status":"ok"}')],
        "config": [(409, '{"detail":"already used"}')],
    })
    assert result.returncode != 0
    assert "already used" in result.stderr
    assert len([u for u in urls if "bootstrap-config" in u]) == 1


@pytest.mark.skipif(os.name != "posix", reason="bootstrap script is bash")
def test_script_recovers_from_transient_502s(tmp_path):
    result, urls = _run_bootstrap_script(tmp_path, {
        "health": [(503, ""), ("000", ""), (200, '{"status":"ok"}')],
        # Invalid key stops the script before it touches ~/.ssh, after
        # proving the config fetch also retried through a 502.
        "config": [(502, ""), (200, '{"public_key":"bogus"}')],
    })
    assert result.returncode != 0
    assert "does not look like an SSH public key" in result.stderr
    assert len([u for u in urls if u.endswith("/api/health")]) == 3
    assert len([u for u in urls if "bootstrap-config" in u]) == 2


@pytest.mark.skipif(os.name != "posix", reason="bootstrap script is bash")
def test_script_server_error_classified_separately(tmp_path):
    result, _urls = _run_bootstrap_script(tmp_path, {
        "health": [(500, "")] * 4,
    })
    assert result.returncode != 0
    assert "server error (HTTP 500)" in result.stderr
    assert "tunnel/API is unreachable" not in result.stderr


def test_script_content_classification_messages():
    script = main.bootstrap_script_content()
    for fragment in ("HTTP 401", "HTTP 409", "502|503|504|000",
                     "tunnel/API is unreachable", "already used",
                     "invalid or expired"):
        assert fragment in script
    # Token is only ever sent as a header, never echoed.
    assert 'echo "$BOOTSTRAP_TOKEN"' not in script
    assert "set -x" not in script


# ── Duplicate server entries / reconnect ─────────────────────────────────────

def _mock_registration(monkeypatch, base_urls=None):
    """Mock tunnel verification, reachability and provider detection."""
    from types import SimpleNamespace

    urls = list(base_urls or [NEW_URL])
    calls = {"ensure": 0}

    def fake_ensure():
        calls["ensure"] += 1
        return urls[min(calls["ensure"] - 1, len(urls) - 1)]

    monkeypatch.setattr(main, "ensure_public_base_url", fake_ensure)
    monkeypatch.setattr(main, "host_reachable", lambda host, port: True)
    monkeypatch.setattr(main.settings, "admin_token", "")
    monkeypatch.setattr(main, "detect_provider", lambda host: SimpleNamespace(
        provider="linode", label="Linode", status="DETECTED",
        to_dict=lambda: {"provider": "linode", "label": "Linode"}))
    return calls


def _delete_servers(host):
    from app.database import SessionLocal

    with SessionLocal() as db:
        for server in db.query(Server).filter(Server.host == host).all():
            db.delete(server)
        db.commit()


def _server_count(host, port=None):
    from app.database import SessionLocal

    with SessionLocal() as db:
        query = db.query(Server).filter(Server.host == host)
        if port is not None:
            query = query.filter(Server.ssh_port == port)
        return query.count()


def test_normalize_server_host():
    assert main.normalize_server_host(" Node.Example.COM. ") == "node.example.com"
    assert main.normalize_server_host("203.0.113.10") == "203.0.113.10"
    assert main.normalize_server_host("[2001:0DB8:0000::0001]") == "2001:db8::1"


def test_duplicate_create_reuses_existing_server(monkeypatch):
    from fastapi.testclient import TestClient

    host = "node-dedupe.example.com"
    _delete_servers(host)
    calls = _mock_registration(
        monkeypatch, base_urls=[NEW_URL, "https://second.example.com"])
    client = TestClient(main.app)
    try:
        first = client.post(
            "/api/servers", json={"host": "Node-Dedupe.Example.COM.", "ssh_port": 2222})
        assert first.status_code == 201, first.text
        first_body = first.json()
        assert first_body["reused"] is False and first_body["deduped"] is False

        second = client.post(
            "/api/servers", json={"host": host, "ssh_port": 2222})
        assert second.status_code == 201, second.text
        second_body = second.json()
        # Same entry reused, no second row, fresh command on the newly
        # verified URL with a rotated token.
        assert second_body["id"] == first_body["id"]
        assert second_body["reused"] is True and second_body["deduped"] is True
        assert _server_count(host, 2222) == 1
        assert second_body["public_url"] == "https://second.example.com"
        assert second_body["bootstrap_command"] != first_body["bootstrap_command"]
        assert second_body["status"] == "AWAITING_BOOTSTRAP"
        assert calls["ensure"] == 2
    finally:
        _delete_servers(host)


def test_different_port_or_host_creates_new_server(monkeypatch):
    from fastapi.testclient import TestClient

    hosts = ["node-a.example.com", "node-b.example.com"]
    for host in hosts:
        _delete_servers(host)
    _mock_registration(monkeypatch)
    client = TestClient(main.app)
    try:
        a = client.post("/api/servers",
                        json={"host": hosts[0], "ssh_port": 22}).json()
        other_port = client.post(
            "/api/servers", json={"host": hosts[0], "ssh_port": 2222}).json()
        other_host = client.post(
            "/api/servers", json={"host": hosts[1], "ssh_port": 22}).json()
        assert len({a["id"], other_port["id"], other_host["id"]}) == 3
        assert other_port["reused"] is False and other_host["reused"] is False
        assert _server_count(hosts[0]) == 2
        assert _server_count(hosts[1]) == 1
    finally:
        for host in hosts:
            _delete_servers(host)


def test_existing_duplicates_are_reused_not_deleted(monkeypatch):
    from fastapi.testclient import TestClient

    from app.database import SessionLocal

    host = "node-legacy-dupes.example.com"
    _delete_servers(host)
    _mock_registration(monkeypatch)
    older = make_server()
    older.id, older.host, older.ssh_port = "legacy-older", host, 22
    older.token_digest = "legacy-older-digest"
    older.created_at = datetime.utcnow() - timedelta(days=1)
    newer = make_server()
    newer.id, newer.host, newer.ssh_port = "legacy-newer", host, 22
    newer.token_digest = "legacy-newer-digest"
    with SessionLocal() as db:
        db.add_all([older, newer])
        db.commit()
    client = TestClient(main.app)
    try:
        body = client.post(
            "/api/servers", json={"host": host, "ssh_port": 22}).json()
        assert body["id"] == "legacy-newer"  # most recently active reused
        assert body["reused"] is True
        assert _server_count(host, 22) == 2  # nothing silently deleted
    finally:
        _delete_servers(host)


def test_reconnect_always_generates_new_command_and_rotates_token(monkeypatch):
    from fastapi.testclient import TestClient

    from app.database import SessionLocal

    host = "node-reconnect.example.com"
    _delete_servers(host)
    calls = _mock_registration(
        monkeypatch,
        base_urls=[NEW_URL, "https://reconnect1.example.com",
                   "https://reconnect2.example.com"])
    client = TestClient(main.app)
    try:
        created = client.post(
            "/api/servers", json={"host": host, "ssh_port": 22}).json()
        server_id = created["id"]
        with SessionLocal() as db:
            first_digest = db.get(Server, server_id).token_digest

        first = client.post(f"/api/servers/{server_id}/reconnect")
        assert first.status_code == 200, first.text
        first_body = first.json()
        with SessionLocal() as db:
            second_digest = db.get(Server, server_id).token_digest
            expires_at = db.get(Server, server_id).token_expires_at

        second = client.post(f"/api/servers/{server_id}/reconnect")
        assert second.status_code == 200, second.text
        second_body = second.json()
        with SessionLocal() as db:
            third_digest = db.get(Server, server_id).token_digest

        # Every reconnect verifies the tunnel again and rotates the token,
        # so the command is always new.
        assert calls["ensure"] == 3
        assert len({first_digest, second_digest, third_digest}) == 3
        assert first_body["public_url"] == "https://reconnect1.example.com"
        assert second_body["public_url"] == "https://reconnect2.example.com"
        assert first_body["bootstrap_command"] != second_body["bootstrap_command"]
        assert first_body["reconnected"] is True
        assert first_body["status"] == "AWAITING_BOOTSTRAP"
        assert expires_at > datetime.utcnow()
        assert _server_count(host, 22) == 1
    finally:
        _delete_servers(host)


def test_regenerate_flag_clears_after_fresh_command_for_only_awaiting(monkeypatch):
    from fastapi.testclient import TestClient

    host = "node-regen-clear.example.com"
    _delete_servers(host)
    _mock_registration(monkeypatch)
    client = TestClient(main.app)
    try:
        created = client.post(
            "/api/servers", json={"host": host, "ssh_port": 22}).json()
        with main._tunnel_state_lock:
            main._tunnel_state["requires_regenerate"] = True
        assert client.get("/api/tunnel").json()["requires_regenerate"] is True
        client.post(f"/api/servers/{created['id']}/reconnect")
        assert client.get("/api/tunnel").json()["requires_regenerate"] is False
    finally:
        _delete_servers(host)
