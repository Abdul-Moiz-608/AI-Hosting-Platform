"""Part E.5 - the transparency spine.

Every byte produced by the execution phase passes through :func:`redact` before
it is stored or displayed.  Redacted events are then appended - never updated,
never deleted - to the ``deployment_events`` table, and fanned out to any live
SSE subscriber:

    redact -> append-only events -> { live SSE stream, permanent audit log }

Nothing in this module executes anything on a server.
"""
from __future__ import annotations

import json
import logging
import queue
import re
import threading
from datetime import datetime
from typing import Any, Iterator
from uuid import uuid4

from sqlalchemy.exc import SQLAlchemyError

try:
    from .database import SessionLocal
    from .execution_models import EventLevel
    from .models import DeploymentEvent
except ImportError:  # Supports the existing direct `python main.py` entrypoint.
    from database import SessionLocal
    from execution_models import EventLevel
    from models import DeploymentEvent

logger = logging.getLogger(__name__)

# Single events are capped so one runaway build log cannot fill the audit table.
MAX_EVENT_MESSAGE_CHARS = 8_000
REDACTED = "[REDACTED]"

# Ordered most-specific first: a private key block must be collapsed before the
# generic key=value rule gets a chance to partially match inside it.
_REDACTIONS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL), f"{REDACTED}-private-key"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*", re.DOTALL), f"{REDACTED}-private-key"),
    # Consume the rest of the header line: the scheme *and* the credential.
    (re.compile(r"(?i)\b(authorization|proxy-authorization)(\s*:\s*).+"), r"\1\2" + REDACTED),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}"), "Bearer " + REDACTED),
    (re.compile(r"(?i)\bbasic\s+[A-Za-z0-9+/=]{8,}"), "Basic " + REDACTED),
    # key=value / key: value credentials, including the shell and env-file forms.
    (re.compile(
        r"(?i)\b([A-Z0-9_]*(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|auth)[A-Z0-9_]*)"
        r"(\s*[:=]\s*)([\"']?)([^\s\"'&,;]{4,})\3"
    ), lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}{REDACTED}{m.group(3)}"),
    # Common vendor token shapes that carry no key name at all.
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{16,}"), REDACTED),
    (re.compile(r"\bAKIA[0-9A-Z]{12,}"), REDACTED),
    (re.compile(r"\bsk-[A-Za-z0-9]{16,}"), REDACTED),
    (re.compile(r"\bgsk_[A-Za-z0-9]{16,}"), REDACTED),
    (re.compile(r"\bAIza[A-Za-z0-9_-]{16,}"), REDACTED),
    (re.compile(r"\bglpat-[A-Za-z0-9_-]{16,}"), REDACTED),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{8,}"), REDACTED),
    # URL userinfo: https://user:pass@host -> https://user:[REDACTED]@host
    (re.compile(r"(://[^/\s:@]+:)([^/\s@]+)(@)"), r"\1" + REDACTED + r"\3"),
)


# A mapping key with one of these in its name means the *value* is a secret,
# whatever the value happens to look like.
_SECRET_KEY_NAMES = re.compile(
    r"(?i)(password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|auth)"
)


def redact(value: Any) -> Any:
    """Return ``value`` with every recognised credential replaced.

    Strings are scrubbed and truncated; dicts and lists are scrubbed
    recursively so a nested payload cannot smuggle a secret into the log. A dict
    value is replaced outright when its *key* names a credential, because a bare
    token carries no pattern of its own to match.
    """
    if isinstance(value, str):
        text = value
        for pattern, replacement in _REDACTIONS:
            text = pattern.sub(replacement, text)
        if len(text) > MAX_EVENT_MESSAGE_CHARS:
            # Keep head and tail: for a failing step the root cause is at
            # the end of the journal/output, and head-only truncation hid it.
            dropped = len(text) - MAX_EVENT_MESSAGE_CHARS
            half = MAX_EVENT_MESSAGE_CHARS // 2
            text = (f"{text[:half]}\n… {dropped} characters truncated from the middle …\n"
                    f"{text[-half:]}")
        return text
    if isinstance(value, dict):
        return {
            key: (REDACTED if isinstance(key, str) and _SECRET_KEY_NAMES.search(key) else redact(item))
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [redact(item) for item in value]
    return value


class _Broker:
    """Fan-out of redacted events to live SSE subscribers.

    Subscribers are bounded queues. A browser that stops reading is dropped
    rather than allowed to grow without limit, and the audit log is unaffected
    because persistence happens before fan-out.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._subscribers: dict[str, list[queue.Queue]] = {}

    def subscribe(self, run_id: str) -> queue.Queue:
        listener: queue.Queue = queue.Queue(maxsize=512)
        with self._lock:
            self._subscribers.setdefault(run_id, []).append(listener)
        return listener

    def unsubscribe(self, run_id: str, listener: queue.Queue) -> None:
        with self._lock:
            listeners = self._subscribers.get(run_id) or []
            if listener in listeners:
                listeners.remove(listener)
            if not listeners:
                self._subscribers.pop(run_id, None)

    def publish(self, run_id: str, payload: dict) -> None:
        with self._lock:
            listeners = list(self._subscribers.get(run_id) or [])
        for listener in listeners:
            try:
                listener.put_nowait(payload)
            except queue.Full:
                logger.debug("Dropping event for a stalled subscriber on run %s", run_id)


_BROKER = _Broker()
_SEQ_LOCK = threading.Lock()
_SEQ: dict[str, int] = {}


def _next_seq(run_id: str) -> int:
    with _SEQ_LOCK:
        value = _SEQ.get(run_id, 0) + 1
        _SEQ[run_id] = value
        return value


def reset_sequence(run_id: str, start: int = 0) -> None:
    """Seed the in-process sequence counter, used when resuming a run."""
    with _SEQ_LOCK:
        _SEQ[run_id] = start


def emit(
    run_id: str,
    event_type: str,
    message: str,
    *,
    phase: str | None = None,
    step_id: str | None = None,
    level: EventLevel | str = EventLevel.INFO,
    data: dict | None = None,
) -> dict:
    """Redact, append, and broadcast one lifecycle event.

    The append is committed on its own short-lived session so an event is never
    lost to a rollback in the caller's transaction, and a logging failure never
    aborts the deployment it is describing.
    """
    level_value = level.value if isinstance(level, EventLevel) else str(level)
    payload = {
        "id": str(uuid4()),
        "run_id": run_id,
        "seq": _next_seq(run_id),
        "type": event_type,
        "phase": phase,
        "step_id": step_id,
        "level": level_value,
        "message": redact(message or ""),
        "data": redact(data) if data else None,
        "created_at": datetime.utcnow().isoformat(),
    }

    db = SessionLocal()
    try:
        db.add(DeploymentEvent(
            id=payload["id"], run_id=run_id, seq=payload["seq"], type=event_type,
            phase=phase, step_id=step_id, level=level_value,
            message=payload["message"], data=payload["data"],
        ))
        db.commit()
    except SQLAlchemyError:
        db.rollback()
        logger.exception("Could not append deployment event for run %s", run_id)
    finally:
        db.close()

    _BROKER.publish(run_id, payload)
    return payload


def events_for_run(run_id: str, after_seq: int = 0) -> list[dict]:
    """Return the persisted audit trail for one run, in order."""
    db = SessionLocal()
    try:
        rows = (
            db.query(DeploymentEvent)
            .filter(DeploymentEvent.run_id == run_id, DeploymentEvent.seq > after_seq)
            .order_by(DeploymentEvent.seq.asc())
            .all()
        )
        return [{
            "id": row.id, "run_id": row.run_id, "seq": row.seq, "type": row.type,
            "phase": row.phase, "step_id": row.step_id, "level": row.level,
            "message": row.message, "data": row.data,
            "created_at": row.created_at.isoformat() if row.created_at else None,
        } for row in rows]
    except SQLAlchemyError:
        logger.exception("Could not read deployment events for run %s", run_id)
        return []
    finally:
        db.close()


def stream_run(run_id: str, after_seq: int = 0, poll_seconds: float = 15.0) -> Iterator[str]:
    """Yield SSE frames for one run: the backlog first, then live events.

    Subscribing happens *before* the backlog is read, so an event emitted while
    the backlog query runs is delivered by the live path instead of being lost.
    """
    listener = _BROKER.subscribe(run_id)
    try:
        seen = after_seq
        for event in events_for_run(run_id, after_seq):
            seen = max(seen, event["seq"])
            yield _frame(event)
        terminal = False
        while not terminal:
            try:
                event = listener.get(timeout=poll_seconds)
            except queue.Empty:
                # Comment frame keeps proxies from closing an idle connection.
                yield ": keep-alive\n\n"
                continue
            if event["seq"] <= seen:
                continue
            seen = event["seq"]
            terminal = event["type"] in {"done", "error", "blocked"}
            yield _frame(event)
    finally:
        _BROKER.unsubscribe(run_id, listener)


def _frame(event: dict) -> str:
    return f"id: {event['seq']}\nevent: {event['type']}\ndata: {json.dumps(event)}\n\n"
