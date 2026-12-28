"""Regressions from the live 2026-12-28 mission (3 real repos, VM target).

Each test pins a failure that actually blocked a deployment that day:
auto-generatable secrets, runtime env names, missing startup directory
classification (traceback placeholder match), pip proxy errors blamed on
the project, and stale-heartbeat DISCONNECTED refusing deploys.
"""
import base64

from app.command_policy import classify_failure, validate_request, PolicyViolation
from app.environment_stage import _GENERATABLE_SECRET, _generate_secret
from app.project_validation import classify_failure as classify_preflight

import pytest


def test_generatable_secrets_are_platform_mintable_only():
    for name in ("VAULT_MASTER_KEY", "SECRET_KEY", "SESSION_SECRET",
                 "JWT_SECRET", "FERNET_KEY"):
        assert _GENERATABLE_SECRET.match(name)
    for name in ("OPENAI_API_KEY", "DATABASE_URL", "DB_PASSWORD",
                 "GROQ_API_KEY", "SMTP_PASSWORD"):
        assert not _GENERATABLE_SECRET.match(name)


def test_generated_vault_key_is_fernet_shaped():
    value = _generate_secret("VAULT_MASTER_KEY")
    assert len(base64.urlsafe_b64decode(value)) == 32
    assert _generate_secret("VAULT_MASTER_KEY") != value


_JOURNAL = """Traceback (most recent call last):
  File "main.py", line 10, in <module>
    app.mount("/static", StaticFiles(directory="static"), name="static")
  File "starlette/staticfiles.py", line 57, in __init__
    raise RuntimeError(f"Directory '{directory}' does not exist")
RuntimeError: Directory '/opt/launchforge/app/releases/abc123/static' does not exist
"""

_PLAN = {"resources": {
    "release_directory": "/opt/launchforge/app/releases/abc123",
    "deployment_path": "/opt/launchforge/app",
    "service_name": "launchforge-app", "app_slug": "app",
    "host_port": 30219}}


def test_missing_startup_directory_classifies_despite_placeholder():
    diagnosis = classify_failure("VERIFY_HEALTH", _JOURNAL, _PLAN)
    assert diagnosis is not None
    assert diagnosis.remediation_id == "CREATE_MISSING_DIRECTORY"
    assert diagnosis.params["path"].endswith("/static")
    assert diagnosis.owner != "USER"


def test_create_missing_directory_rejects_paths_outside_release():
    from app.command_policy import render_command
    spec, params = validate_request({
        "remediation_id": "CREATE_MISSING_DIRECTORY", "confidence": 0.95,
        "owner": "LAUNCHFORGE",
        "params": {"service": "launchforge-app",
                   "release": "/opt/launchforge/app/releases/abc123",
                   "path": "/etc/launchforge-escape"}})
    with pytest.raises(PolicyViolation):
        render_command(spec, params, _PLAN)


def test_pip_proxy_failure_is_infrastructure_not_project():
    output = ("ERROR: Could not install packages due to an OSError: "
              "HTTPSConnectionPool(host='files.pythonhosted.org', port=443): "
              "Max retries exceeded (Caused by ProxyError('Cannot connect "
              "to proxy.', TimeoutError('timed out')))")
    assert classify_preflight(output) == "infrastructure"


def test_stale_heartbeat_revived_by_reachable_ssh_port(monkeypatch):
    from datetime import datetime, timedelta
    from types import SimpleNamespace

    from app import main

    server = SimpleNamespace(
        status="READY", host="127.0.0.1", ssh_port=2222,
        last_seen_at=datetime.utcnow() - timedelta(hours=2),
        bootstrapped_at=None, created_at=datetime.utcnow())

    class _Conn:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def settimeout(self, value):
            pass

        def recv(self, size):
            return b"SSH-"

    monkeypatch.setattr(main.socket, "create_connection",
                        lambda addr, timeout=3: _Conn())
    db = SimpleNamespace(commit=lambda: None)
    assert main.refresh_server_contact(db, server) == "READY"
    assert datetime.utcnow() - server.last_seen_at < timedelta(minutes=1)


def test_stale_heartbeat_stays_disconnected_when_ssh_unreachable(monkeypatch):
    from datetime import datetime, timedelta
    from types import SimpleNamespace

    from app import main

    server = SimpleNamespace(
        status="READY", host="127.0.0.1", ssh_port=2222,
        last_seen_at=datetime.utcnow() - timedelta(hours=2),
        bootstrapped_at=None, created_at=datetime.utcnow())

    def _refuse(addr, timeout=3):
        raise OSError("connection refused")

    monkeypatch.setattr(main.socket, "create_connection", _refuse)
    db = SimpleNamespace(commit=lambda: None)
    assert main.refresh_server_contact(db, server) == "DISCONNECTED"


def test_missing_database_table_classifies_to_initialize():
    journal = ("sqlalchemy.exc.OperationalError: (sqlite3.OperationalError) "
               "no such table: todo")
    diagnosis = classify_failure("VERIFY_HEALTH", journal, _PLAN)
    assert diagnosis.remediation_id == "INITIALIZE_APP_DATABASE"
    assert diagnosis.owner != "USER"


def test_missing_static_file_classifies_to_restore():
    journal = ("RuntimeError: File at path "
               "/opt/launchforge/app/releases/abc123/static/index.html "
               "does not exist.")
    diagnosis = classify_failure("VERIFY_HEALTH", journal, _PLAN)
    assert diagnosis.remediation_id == "RESTORE_MISSING_STATIC_FILE"
    assert diagnosis.params["path"].endswith("static/index.html")
