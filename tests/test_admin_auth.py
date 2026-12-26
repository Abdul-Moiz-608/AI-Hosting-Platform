"""Admin-token middleware: protected when configured, open for local dev."""
import os

os.environ.setdefault("VAULT_MASTER_KEY", "test")
from fastapi.testclient import TestClient
import app.main as main


def test_health_is_public_and_api_requires_token_when_configured(monkeypatch):
    monkeypatch.setattr(main.settings, "admin_token", "secret-token")
    client = TestClient(main.app)
    assert client.get("/api/health").status_code == 200
    assert client.get("/api/servers").status_code == 401
    ok = client.get("/api/servers", headers={"Authorization": "Bearer secret-token"})
    assert ok.status_code == 200


def test_api_open_when_no_admin_token(monkeypatch):
    monkeypatch.setattr(main.settings, "admin_token", "")
    client = TestClient(main.app)
    assert client.get("/api/servers").status_code == 200
