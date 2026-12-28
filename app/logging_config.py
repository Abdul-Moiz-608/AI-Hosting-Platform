"""Quiet-by-default logging for the local LaunchForge dashboard.

The dashboard polls a handful of endpoints every few seconds; uvicorn's
access log turned that into a terminal flood that buried deployment
events. Successful polling GETs are suppressed at INFO (still visible
with LOG_LEVEL=debug); POSTs, errors and everything else stay visible.
"""
from __future__ import annotations

import logging

POLLING_PATHS = {
    "/api/health",
    "/api/tunnel",
    "/api/servers",
    "/api/projects",
}

_VALID_LEVELS = {"critical", "error", "warning", "info", "debug", "trace"}


def normalize_log_level(value: str | None) -> str:
    level = (value or "info").strip().lower()
    return level if level in _VALID_LEVELS else "info"


class PollingAccessLogFilter(logging.Filter):
    """Drop successful dashboard-polling GETs from uvicorn's access log.

    Uvicorn access records carry args (client, method, full_path,
    http_version, status_code). Anything that does not match that shape,
    any non-GET, and any error status always passes through.
    """

    def __init__(self, *, show_polling: bool = False):
        super().__init__()
        self.show_polling = show_polling

    def filter(self, record: logging.LogRecord) -> bool:
        if self.show_polling:
            return True
        args = record.args
        if not isinstance(args, tuple) or len(args) < 5:
            return True
        _client, method, full_path, _version, status = args[:5]
        if str(method).upper() != "GET":
            return True
        try:
            if int(status) >= 400:
                return True
        except (TypeError, ValueError):
            return True
        path = str(full_path).split("?", 1)[0]
        return path not in POLLING_PATHS


def configure_logging(log_level: str | None = "info") -> str:
    """Apply LOG_LEVEL and the polling filter; returns normalized level."""
    level_name = normalize_log_level(log_level)
    numeric = logging.DEBUG if level_name in ("debug", "trace") else getattr(
        logging, level_name.upper(), logging.INFO)
    logging.getLogger("app").setLevel(numeric)
    access = logging.getLogger("uvicorn.access")
    # Replace any filter we installed earlier (reloads/tests) instead of
    # stacking duplicates.
    access.filters = [f for f in access.filters
                      if not isinstance(f, PollingAccessLogFilter)]
    access.addFilter(PollingAccessLogFilter(
        show_polling=level_name in ("debug", "trace")))
    return level_name
