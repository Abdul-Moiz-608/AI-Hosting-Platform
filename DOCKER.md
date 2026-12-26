# Running LaunchForge in Docker

This containerises **the LaunchForge platform itself**. It does not change how
LaunchForge deploys customer applications: customers still choose **Docker** or
**Native** in the dashboard, and that choice is decided exactly as before by
`app/deployment_strategy.py`.

## Files

| File | Purpose |
| --- | --- |
| `Dockerfile` | Runtime image for the API and the worker (one image, two commands). |
| `compose.yml` | The `redis`, `api`, and `worker` services. |
| `.dockerignore` | Keeps `.env`, venvs, and the SQLite database out of the build context. |
| `docker/worker.py` | Entrypoint that runs the existing Redis consumer in its own process. |

## Start

```bash
docker compose up -d --build
docker compose ps
```

Dashboard and API: <http://localhost:8000> · health: <http://localhost:8000/api/health>

```bash
docker compose logs -f api
docker compose logs -f worker
docker compose down          # stop; the database and Redis volume survive
```

## Configuration

Secrets stay in `.env` and are injected at runtime by compose (`env_file`).
`.env` is listed in `.dockerignore`, so it is never baked into an image layer.
Nothing is hardcoded.

`REDIS_URL` is the **only** value compose overrides, and only because Docker
networking requires it: `.env` says `redis://127.0.0.1:6379/0`, which inside a
container means the container itself, so compose sets `redis://redis:6379/0` to
address the `redis` service. Redis/BullMQ-style queueing is preserved; it is not
replaced with an in-memory queue.

`DATABASE_URL` is untouched. `app/config.py` anchors the relative SQLite path to
the project root, which is `/app` in the image, and compose bind-mounts the
host's `./data` to `/app/data`. The existing `data/onboarding.db` is therefore
used in place — no data is copied, migrated, or deleted.

To point at an external or managed database instead, set `DATABASE_URL` in `.env`
as usual; nothing in the Docker setup assumes SQLite.

## Why there is no Docker socket mount

LaunchForge never executes `docker` locally. The only subprocesses it spawns are
`git` (shallow clone during repository analysis, `app/repository_analysis.py`)
and `ssh` (the Pinggy tunnel, `app/tunnels.py`). Deployment artifacts such as
Dockerfiles and compose files are *generated as text* and planned — nothing is
executed on a host by the platform.

So this stack intentionally uses **no `/var/run/docker.sock` mount, no
docker-in-docker, and no privileged containers**. Both containers run as the
unprivileged `launchforge` user. If a future change makes LaunchForge execute Docker
commands for customer deployments, do not reach for DinD or `privileged: true` —
run those commands on the target server over the existing SSH path, which is
where customer deployments already belong.

## Notes

- `git` and `openssh-client` are installed in the image because repository
  analysis and the Pinggy tunnel need them.
- The `api` container keeps its existing in-process worker thread (unchanged
  code, spawned on first enqueue). With the `worker` service also running, a job
  is handled by whichever consumer pops it; `BLPOP` is atomic, so a job is never
  processed twice. To run the worker only in the API process, stop the worker
  service: `docker compose up -d --scale worker=0`.
- Both containers write to the same SQLite file. SQLite serialises writers with a
  busy timeout, and LaunchForge's writes are small and short. If you move to
  Postgres, set `DATABASE_URL` and this concern disappears.
