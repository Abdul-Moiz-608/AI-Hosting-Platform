#!/usr/bin/env python3
"""Container entrypoint for LaunchForge's existing deployment worker.

This file adds no queue, job, or deployment logic. It exists only so the
consumer that app/deployment_queue.py already implements can own a process (and
therefore a container) instead of only ever running as a thread inside the API
process.

It calls app.deployment_queue._redis_queue_worker() unchanged, which BLPOPs the
"deployment-jobs" list and hands each job to app.services.process_deployment_job
-- exactly what happens today in the in-process worker thread. Redis stays the
queue; nothing here substitutes an in-memory queue.
"""
from __future__ import annotations

import logging
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import get_settings  # noqa: E402
from app.deployment_queue import QUEUE_NAME, _redis_queue_worker, _safe_target  # noqa: E402


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
    )
    log = logging.getLogger("launchforge.worker")

    redis_url = get_settings().redis_url.strip()
    if not redis_url:
        # REDIS_URL is empty, which app/deployment_queue.py reads as "use the
        # in-memory queue". That queue lives inside the producer process and has
        # nothing for a separate container to consume, so idle here rather than
        # crash-looping or silently pretending to work.
        log.error(
            "REDIS_URL is empty, which selects the in-process in-memory queue. "
            "A standalone worker container has no queue to consume. Set REDIS_URL "
            "to run this worker."
        )
        while True:
            time.sleep(3600)
    log.info("LaunchForge deployment worker starting: queue=%s target=%s", QUEUE_NAME, _safe_target(redis_url))
    _redis_queue_worker(redis_url)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
