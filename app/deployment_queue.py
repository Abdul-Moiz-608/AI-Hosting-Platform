from __future__ import annotations

import importlib
import logging
import queue
import threading
import time
from urllib.parse import urlsplit

try:
    from .config import get_settings
except ImportError:
    from config import get_settings

logger = logging.getLogger(__name__)

# Producer and worker must agree on this exact key.
QUEUE_NAME = "deployment-jobs"

# "localhost" resolves to both ::1 and 127.0.0.1 on a dual-stack host, so a
# refused connection costs one attempt per family. A 2s budget expired before
# the real ECONNREFUSED surfaced, and redis-py reported the far more confusing
# "Timeout connecting to server" instead.
_CONNECT_TIMEOUT_SECONDS = 5

# Server-side faults do not clear on their own. A wedged server (MISCONF after a
# failed RDB snapshot, for instance, which blocks BLPOP because it pops) used to
# cost one full traceback per second forever, which buried every other log line.
# Back off geometrically instead, and print the traceback only when the error
# changes.
_RETRY_BACKOFF_SECONDS = (1, 2, 5, 15, 30, 60)

# MISCONF clears only when an operator repairs persistence, so walking up from 1s
# just adds noise. Start these retries near the slow end of the ladder.
_MISCONF_BACKOFF_FLOOR = 4


def _safe_target(redis_url: str) -> str:
    """Describe the configured Redis target for logs without leaking credentials.

    Renders only what REDIS_URL actually contains -- no host, port, or database
    is assumed here, so the log always reflects the configured value.
    """
    try:
        parsed = urlsplit(redis_url)
    except ValueError:
        return "<unparsable REDIS_URL>"
    if parsed.scheme == "unix":
        return f"unix://{parsed.path}"
    host = parsed.hostname or "?"
    port = f":{parsed.port}" if parsed.port else ""
    return f"{parsed.scheme}://{host}{port}{parsed.path}"

_MEMORY_QUEUE: queue.Queue[str] = queue.Queue()
_WORKER_STARTED = False
_WORKER_LOCK = threading.Lock()
_REDIS_WORKER_STARTED = False


class QueueUnavailable(RuntimeError):
    pass


def _process_job(job_id: str) -> None:
    deploy_job = None
    module_names = ["code_deployment", "deployer", "services"]
    if __package__:
        module_names = [f"{__package__}.{m}" for m in module_names] + module_names
    for module_name in module_names:
        try:
            mod = importlib.import_module(module_name)
            deploy_job = getattr(mod, "process_deployment_job", None) or getattr(mod, "deploy_job", None)
            if deploy_job:
                break
        except (ImportError, ModuleNotFoundError):
            continue
    if deploy_job is None:
        logger.warning("No deployment processor module found. Job %s queued in dry-run mode.", job_id)
        return
    deploy_job(job_id)


def _memory_queue_worker() -> None:
    """Processes enqueued deployment jobs in the background."""
    while True:
        job_id = _MEMORY_QUEUE.get()
        try:
            _process_job(job_id)
        except Exception:
            logger.exception("Failed to process deployment job %s", job_id)
        finally:
            _MEMORY_QUEUE.task_done()


def _redis_queue_worker(redis_url: str) -> None:
    # The worker owns its own connection. Sharing the producer's client meant a
    # blocking BLPOP and a producer RPUSH competed for one socket, and the
    # producer's 1s socket_timeout aborted the worker's blocking read.
    import redis

    # No socket_timeout here on purpose: it would abort the blocking BLPOP below.
    client = redis.Redis.from_url(
        redis_url, socket_connect_timeout=_CONNECT_TIMEOUT_SECONDS, decode_responses=True
    )
    logger.info(
        "Redis deployment worker started; consuming %s from %s", QUEUE_NAME, _safe_target(redis_url)
    )
    failures = 0
    last_error: tuple[str, str] | None = None
    while True:
        try:
            item = client.blpop(QUEUE_NAME, timeout=1)
        except Exception as exc:
            # MISCONF is not a connection fault: the socket is fine and the
            # server is answering, it is refusing writes until persistence is
            # repaired. Reconnecting cannot help, so treat it separately.
            misconf = isinstance(exc, redis.exceptions.ResponseError) and "MISCONF" in str(exc)
            step = max(failures, _MISCONF_BACKOFF_FLOOR) if misconf else failures
            delay = _RETRY_BACKOFF_SECONDS[min(step, len(_RETRY_BACKOFF_SECONDS) - 1)]
            failures += 1
            error = (type(exc).__name__, str(exc))
            first_sight = error != last_error
            last_error = error

            if misconf and first_sight:
                logger.error(
                    "Redis is refusing writes on %s because it cannot persist to disk "
                    "(BLPOP pops, so it counts as a write). Queued jobs are preserved and new "
                    "ones fall back to the in-memory queue, but this needs a server-side fix. "
                    "Retrying every %ss. Detail: %s",
                    QUEUE_NAME, delay, error[1],
                )
            elif first_sight:
                logger.exception("Redis deployment worker failed; retrying in %ss", delay)
            else:
                # Same fault as last time: one throttled line, no traceback.
                logger.warning(
                    "Redis deployment worker still failing after %s attempts (%s: %s); "
                    "retrying in %ss",
                    failures, error[0], error[1], delay,
                )

            if not misconf:
                # Drop the pool so recovery reconnects instead of reusing a
                # socket the server may already have torn down.
                try:
                    client.connection_pool.disconnect()
                except Exception:
                    logger.debug("Ignoring error while resetting the Redis connection pool")

            time.sleep(delay)
            continue

        if failures:
            logger.info("Redis deployment worker recovered after %s failed attempts", failures)
            failures = 0
            last_error = None

        if item:
            logger.info("Redis worker received job %s from queue %s", item[1], QUEUE_NAME)
            # A job that raises is not an outage: it must not trip the backoff
            # above, or one bad job would stall every job behind it.
            try:
                _process_job(item[1])
            except Exception:
                logger.exception("Failed to process deployment job %s", item[1])


def _ensure_redis_worker_started(redis_url: str) -> None:
    global _REDIS_WORKER_STARTED
    if not _REDIS_WORKER_STARTED:
        with _WORKER_LOCK:
            if not _REDIS_WORKER_STARTED:
                threading.Thread(target=_redis_queue_worker, args=(redis_url,), daemon=True).start()
                _REDIS_WORKER_STARTED = True
                logger.info("Redis worker thread spawned (once per process)")


def _ensure_worker_started() -> None:
    global _WORKER_STARTED
    if not _WORKER_STARTED:
        with _WORKER_LOCK:
            if not _WORKER_STARTED:
                thread = threading.Thread(target=_memory_queue_worker, daemon=True)
                thread.start()
                _WORKER_STARTED = True


def enqueue_job(job_id: str) -> None:
    redis_url = get_settings().redis_url.strip()

    # 1. If REDIS_URL is explicitly empty, use in-memory queue
    if not redis_url:
        logger.info("REDIS_URL is empty; using the in-memory queue for job %s", job_id)
        _enqueue_memory(job_id)
        return

    # 2. Attempt Redis queueing with graceful fallback if Redis server is down/timing out
    try:
        import redis

        # The producer keeps its own short-lived client. socket_timeout bounds
        # only the non-blocking PING/RPUSH below; the worker's blocking BLPOP
        # runs on a separate connection that must not inherit it.
        client = redis.Redis.from_url(
            redis_url,
            socket_connect_timeout=_CONNECT_TIMEOUT_SECONDS,
            socket_timeout=_CONNECT_TIMEOUT_SECONDS,
            decode_responses=True,
        )
        # Confirm reachability before claiming the job is queued.
        client.ping()
        logger.debug("Redis reachable at %s", _safe_target(redis_url))
        # Push first: the job must be durably queued before a consumer is
        # started, otherwise a failed RPUSH left the job with no worker at all.
        depth = client.rpush(QUEUE_NAME, job_id)
        _ensure_redis_worker_started(redis_url)
        logger.info(
            "Enqueued job %s to Redis queue %s at %s (depth=%s)",
            job_id, QUEUE_NAME, _safe_target(redis_url), depth,
        )
    except Exception as exc:
        # Log the concrete class and message: ConnectionError means the port is
        # closed, TimeoutError means the host swallowed the SYN. Conflating the
        # two is what made this failure hard to read.
        logger.warning(
            "Redis unavailable at %s (%s: %s). Falling back to in-memory queue for job %s",
            _safe_target(redis_url), type(exc).__name__, exc, job_id,
        )
        _enqueue_memory(job_id)


def _enqueue_memory(job_id: str) -> None:
    """Helper to enqueue jobs into the local thread worker."""
    _ensure_worker_started()
    _MEMORY_QUEUE.put(job_id)
    logger.info("Enqueued job %s to local background queue", job_id)
