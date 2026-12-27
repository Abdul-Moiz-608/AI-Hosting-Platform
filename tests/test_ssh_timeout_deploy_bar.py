"""30s SSH timeout must retry in-run; no deployment-method/confirm step."""
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from app import execution_transport as transport
from app.execution_transport import CommandTimeout, TransportError, connect

ROOT = Path(__file__).resolve().parents[1]


def _server():
    return SimpleNamespace(host="203.0.113.10", ssh_port=22, host_key_fingerprint="")


def test_connect_retries_after_identity_timeout_then_succeeds(monkeypatch):
    calls = {"n": 0}
    retries = []

    def fake_once(server, timeout, trusted):
        calls["n"] += 1
        if calls["n"] < 3:
            raise CommandTimeout("The command exceeded its 30s timeout.")
        return SimpleNamespace(user="root")

    monkeypatch.setattr(transport, "_connect_once", fake_once)
    monkeypatch.setattr(transport.time, "sleep", lambda *_: None)
    session = connect(_server(), on_retry=lambda attempt, exc: retries.append(attempt))
    assert session.user == "root"
    assert calls["n"] == 3
    assert retries == [1, 2]


def test_connect_timeout_exhaustion_is_transport_error_not_bare_timeout(monkeypatch):
    monkeypatch.setattr(
        transport, "_connect_once",
        lambda *a: (_ for _ in ()).throw(CommandTimeout("The command exceeded its 30s timeout.")),
    )
    monkeypatch.setattr(transport.time, "sleep", lambda *_: None)
    with pytest.raises(TransportError, match="after 3 attempts"):
        connect(_server())


def test_connect_auth_failure_not_retried(monkeypatch):
    calls = {"n": 0}

    def fake_once(server, timeout, trusted):
        calls["n"] += 1
        raise TransportError("The deployment key was rejected by every candidate login.")

    monkeypatch.setattr(transport, "_connect_once", fake_once)
    with pytest.raises(TransportError, match="rejected"):
        connect(_server())
    assert calls["n"] == 1


def test_no_30s_probe_timeouts_remain():
    for path in (ROOT / "app").glob("*.py"):
        text = path.read_text()
        assert "timeout=30," not in text and "timeout=30)" not in text, path.name


def test_deployment_method_confirm_step_removed():
    html = (ROOT / "app/static/index.html").read_text()
    js = (ROOT / "app/static/app.js").read_text()
    assert "Choose deployment method" not in html
    assert "selection-confirmed" not in html and "selection-confirmed" not in js
    assert "I confirm deploying" not in html
    # Compact deploy bar keeps branch, server, one-click Deploy, Docker soon.
    assert 'id="deploy-now"' in html and 'data-strategy="native"' in html
    assert "Coming Soon" in html
    assert 'id="deploy-branch"' in html and 'id="deploy-server"' in html
    # READY server auto-selected; Deploy click sends confirmed=true.
    assert "find(s => (s.connection_status || s.status) === 'READY')" in js
    assert "confirmed:           true" in js
    # Duplicate gate still prompts.
    assert "DUPLICATE_PROJECT" in js and "redeploy_existing" in js
