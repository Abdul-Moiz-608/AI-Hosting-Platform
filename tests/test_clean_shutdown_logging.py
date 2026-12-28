"""Clean Ctrl+C shutdown + polling log-noise suppression."""
import asyncio
import logging
from pathlib import Path

import pytest

from app.logging_config import (
    PollingAccessLogFilter,
    configure_logging,
    normalize_log_level,
)

ROOT = Path(__file__).resolve().parent.parent


def _access_record(method="GET", path="/api/health", status=200):
    record = logging.LogRecord(
        "uvicorn.access", logging.INFO, __file__, 1,
        '%s - "%s %s HTTP/%s" %s',
        ("127.0.0.1:1234", method, path, "1.1", status), None)
    return record


@pytest.mark.parametrize("path", [
    "/api/health", "/api/tunnel", "/api/servers",
    "/api/projects?verify=true",
])
def test_successful_polling_gets_suppressed(path):
    assert PollingAccessLogFilter().filter(_access_record(path=path)) is False


@pytest.mark.parametrize("method,path,status", [
    ("POST", "/api/deployment-jobs", 201),   # deployment events visible
    ("POST", "/api/servers", 200),
    ("GET", "/api/health", 500),             # errors visible
    ("GET", "/api/projects", 429),
    ("GET", "/api/servers/abc", 200),        # non-polling GET visible
    ("GET", "/", 200),
])
def test_meaningful_requests_stay_visible(method, path, status):
    record = _access_record(method=method, path=path, status=status)
    assert PollingAccessLogFilter().filter(record) is True


def test_debug_shows_polling():
    record = _access_record()
    assert PollingAccessLogFilter(show_polling=True).filter(record) is True
    assert normalize_log_level("DEBUG") == "debug"
    assert normalize_log_level("nonsense") == "info"
    assert normalize_log_level(None) == "info"


def test_configure_logging_installs_single_filter():
    configure_logging("info")
    configure_logging("info")
    filters = [f for f in logging.getLogger("uvicorn.access").filters
               if isinstance(f, PollingAccessLogFilter)]
    assert len(filters) == 1 and filters[0].show_polling is False
    configure_logging("debug")
    filters = [f for f in logging.getLogger("uvicorn.access").filters
               if isinstance(f, PollingAccessLogFilter)]
    assert len(filters) == 1 and filters[0].show_polling is True
    configure_logging("info")


def test_middleware_cancellation_is_quiet_503():
    from app.main import require_admin_token

    class Req:
        class url:
            path = "/api/projects"

    async def cancelled(_request):
        raise asyncio.CancelledError

    response = asyncio.run(require_admin_token(Req(), cancelled))
    assert response.status_code == 503


def test_lifespan_cancellation_does_not_raise(monkeypatch):
    import app.main as main

    monkeypatch.setattr(main.settings, "tunnel_auto_start", False)
    monkeypatch.setattr(main.settings, "tunnel_health_monitor_enabled", False)
    stopped = []
    monkeypatch.setattr(main.tunnel_manager, "stop_all",
                        lambda: stopped.append(True))

    async def run():
        async with main.lifespan(main.app):
            raise asyncio.CancelledError

    asyncio.run(run())  # must not propagate
    assert stopped == [True]


def test_start_scripts_graceful_and_quiet():
    sh = (ROOT / "start.sh").read_text()
    ps1 = (ROOT / "start.ps1").read_text()
    for text in (sh, ps1):
        assert "--timeout-graceful-shutdown 5" in text
        assert "--log-level" in text
        assert "stopped cleanly" in text
    assert "SHUTDOWN_REQUESTED=1; exit 0" in sh
    assert "PipelineStoppedException" in ps1
    assert "exit 0" in ps1
    doctor = (ROOT / "ai-deployment-doctor/src/index.ts").read_text()
    assert "SIGTERM" in doctor and "server.close" in doctor
