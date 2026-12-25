#!/usr/bin/env python3
"""Reset repository/queue state only.

Deletes deployment jobs, repository analyses, deployment plans, and the Redis
deployment queue. Users, servers, SSH keys, bootstrap tokens, and settings are
never touched. Safe to re-run.

Usage:
    python reset_repository_state.py
"""
from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from app.config import get_settings  # noqa: E402
from app.database import DATABASE_URL  # noqa: E402
from app.deployment_queue import QUEUE_NAME, _safe_target  # noqa: E402

# Repository/queue state only. Never add 'servers' here.
REPOSITORY_TABLES = ("deployment_plans", "repository_analyses", "deployment_jobs")
PRESERVED_TABLES = ("servers",)


def sqlite_path() -> Path | None:
    prefix = "sqlite:///"
    if not DATABASE_URL.startswith(prefix):
        print(f"Non-SQLite database ({DATABASE_URL.split('://')[0]}); "
              "delete repository rows with the equivalent SQL.")
        return None
    return Path(DATABASE_URL[len(prefix):])


def clean_sql() -> None:
    path = sqlite_path()
    if path is None:
        return
    print(f"Database: {path}")
    if not path.exists():
        print("  database does not exist yet; nothing to clean")
        return

    conn = sqlite3.connect(path)
    cur = conn.cursor()
    existing = {r[0] for r in cur.execute(
        "SELECT name FROM sqlite_master WHERE type='table'"
    )}

    for table in REPOSITORY_TABLES:
        if table not in existing:
            print(f"  {table}: absent, skipped")
            continue
        cur.execute(f"DELETE FROM {table}")
        print(f"  {table}: deleted {cur.rowcount} rows")

    conn.commit()

    for table in PRESERVED_TABLES:
        if table in existing:
            count = cur.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            print(f"  {table}: {count} rows PRESERVED")

    conn.close()
    # VACUUM must run outside a transaction.
    vacuum = sqlite3.connect(path)
    vacuum.execute("VACUUM")
    vacuum.close()
    print("  vacuumed")


def clean_redis() -> None:
    redis_url = get_settings().redis_url.strip()
    if not redis_url:
        print("REDIS_URL is empty; the in-memory queue holds no state across restarts.")
        return
    try:
        import redis
    except ImportError:
        print("redis package not installed; skipping Redis cleanup")
        return

    client = redis.Redis.from_url(
        redis_url, socket_connect_timeout=2, socket_timeout=2, decode_responses=True
    )
    try:
        client.ping()
    except Exception as exc:
        print(f"Redis unreachable ({exc}); no queue state to clean.")
        return

    print(f"Redis: connected to {_safe_target(redis_url)}")
    removed = client.delete(QUEUE_NAME)
    print(f"  {QUEUE_NAME}: {'deleted' if removed else 'already empty'}")

    # Legacy/BullMQ-style leftovers from earlier builds, if any exist.
    stale = [k for k in client.scan_iter(match="bull:*", count=500)]
    stale += [k for k in client.scan_iter(match="deployment-jobs:*", count=500)]
    if stale:
        client.delete(*stale)
        print(f"  removed {len(stale)} stale queue keys")
    else:
        print("  no stale queue keys found")


if __name__ == "__main__":
    print("=" * 60)
    print("Repository state reset (users/servers/auth preserved)")
    print("=" * 60)
    clean_redis()
    print()
    clean_sql()
    print("\nDone. Repository state is empty.")
