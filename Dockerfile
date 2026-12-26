# Runtime image for the LaunchForge platform itself (API + deployment worker).
#
# This image runs LaunchForge. It has nothing to do with how LaunchForge deploys a
# customer's application: that stays a planning-only concern owned by
# app/deployment_strategy.py and app/deployment_artifacts.py, and the customer's
# Docker / Native choice is unaffected by anything in this file.
#
# Deliberately NOT installed here: the Docker CLI. LaunchForge never executes
# `docker` locally -- the only subprocesses it spawns are `git` (shallow clone
# for repository analysis) and `ssh` (the Pinggy tunnel). So this container
# needs no Docker socket, no docker-in-docker, and no privileged mode.
FROM python:3.11-slim

# git      -> app/repository_analysis.py shallow_clone()
# openssh-client -> app/tunnels.py PinggyTunnel (ssh -p 443 -R ...)
# curl     -> container healthcheck against /api/health
# procps   -> pgrep, used by the worker container's healthcheck (absent from slim)
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      git \
      openssh-client \
      curl \
      procps \
      ca-certificates \
 && rm -rf /var/lib/apt/lists/*

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# /app is the project root, so app/config.py's PROJECT_ROOT resolves to /app and
# the default DATABASE_URL (sqlite:///./data/onboarding.db) lands on /app/data --
# the path compose bind-mounts to the existing ./data directory.
WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Unprivileged runtime user. HOME must be writable because ssh writes
# ~/.ssh/known_hosts under StrictHostKeyChecking=accept-new.
RUN useradd --create-home --shell /bin/bash --uid 10001 launchforge \
 && install -d -m 700 -o launchforge -g launchforge /home/launchforge/.ssh \
 && install -d -m 755 -o launchforge -g launchforge /app/data

COPY --chown=launchforge:launchforge app ./app
COPY --chown=launchforge:launchforge docker/worker.py ./docker/worker.py

USER launchforge
ENV HOME=/home/launchforge

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=5 \
  CMD curl -fsS "http://127.0.0.1:${API_PORT:-8000}/api/health" > /dev/null || exit 1

# Same entrypoint the README documents for a native run. API_HOST/API_PORT are
# honoured so the existing environment variables keep their meaning.
CMD ["sh", "-c", "exec uvicorn app.main:app --host \"${API_HOST:-0.0.0.0}\" --port \"${API_PORT:-8000}\""]
