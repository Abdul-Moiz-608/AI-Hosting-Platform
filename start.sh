#!/usr/bin/env bash
# LaunchForge one-click local start (Linux/macOS)
# Starts the AI Deployment Doctor (Node, ai-deployment-doctor/) alongside the
# API, and stops it again when the API exits. The Doctor is optional: if Node
# is missing or the Doctor fails to build/start, the API still starts and the
# dashboard shows exactly why the Doctor is unavailable.
set -euo pipefail
cd "$(dirname "$0")"
command -v python3 >/dev/null || { echo "Python 3.11+ is required."; exit 1; }
[ -d .venv ] || python3 -m venv .venv
./.venv/bin/python -m pip install --upgrade pip >/dev/null
./.venv/bin/python -m pip install -r requirements.txt
if [ ! -f .env ]; then
  VAULT=$(./.venv/bin/python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())")
  ADMIN=$(./.venv/bin/python -c "import secrets; print(secrets.token_urlsafe(32))")
  DOCTOR=$(./.venv/bin/python -c "import secrets; print(secrets.token_urlsafe(32))")
  cat > .env <<ENV
APP_NAME=LaunchForge
ENVIRONMENT=development
API_HOST=127.0.0.1
API_PORT=8000
PUBLIC_API_BASE_URL=
TUNNEL_AUTO_START=true
VAULT_MASTER_KEY=$VAULT
ADMIN_TOKEN=$ADMIN
DOCTOR_SHARED_TOKEN=$DOCTOR
DATABASE_URL=sqlite:///./data/launchforge.db
REDIS_URL=
CORS_ORIGINS=http://localhost:8000,http://127.0.0.1:8000
GROQ_API_KEY=
DOCTOR_URL=http://127.0.0.1:8010
ENV
  echo "Created .env with generated secrets. Dashboard admin token: ADMIN_TOKEN in .env"
fi
mkdir -p data

# --- AI Deployment Doctor ---------------------------------------------------
# Older .env files may predate the Doctor: add the missing keys (with a
# generated shared token) so the API and the Doctor agree on URL + token.
ensure_env_key() { # $1=key $2=value; no-op when the key already has a value
  grep -qE "^$1=.+" .env && return 0
  if grep -qE "^$1=" .env; then # present but empty: fill it in place
    awk -v k="$1" -v v="$2" 'BEGIN { done = 0 }
      $0 ~ "^" k "=" && !done { print k "=" v; done = 1; next }
      { print }' .env > .env.tmp && mv .env.tmp .env
  else
    [ -n "$(tail -c 1 .env)" ] && echo >> .env # keep the new key on its own line
    printf '%s=%s\n' "$1" "$2" >> .env
  fi
  echo "Added $1 to .env (was missing)."
}
ensure_env_key DOCTOR_URL "http://127.0.0.1:8010"
if ! grep -qE '^DOCTOR_SHARED_TOKEN=.+' .env; then
  ensure_env_key DOCTOR_SHARED_TOKEN "$(./.venv/bin/python -c "import secrets; print(secrets.token_urlsafe(32))")"
fi

env_value() { # last KEY=value in .env, quotes/CR stripped; never printed
  grep -E "^$1=" .env | tail -n 1 | cut -d= -f2- | tr -d '\r' \
    | sed -e 's/^"//' -e 's/"$//' -e "s/^'//" -e "s/'$//"
}
DOCTOR_URL=$(env_value DOCTOR_URL)
DOCTOR_URL=${DOCTOR_URL%/}
DOCTOR_TOKEN=$(env_value DOCTOR_SHARED_TOKEN)
read -r DOCTOR_HOST DOCTOR_PORT <<EOF
$(./.venv/bin/python -c "
import sys
from urllib.parse import urlparse
u = urlparse(sys.argv[1])
print(u.hostname or '127.0.0.1', u.port or 8010)
" "$DOCTOR_URL" 2>/dev/null || echo "127.0.0.1 8010")
EOF

DOCTOR_PID=""
API_PID=""
stop_doctor() {
  local status=$?
  # uvicorn runs in the background under `wait` so INT/TERM traps fire
  # immediately instead of being deferred until the foreground child exits.
  if [ -n "$API_PID" ] && kill -0 "$API_PID" 2>/dev/null; then
    kill "$API_PID" 2>/dev/null || true
    wait "$API_PID" 2>/dev/null || true
  fi
  if [ -n "$DOCTOR_PID" ] && kill -0 "$DOCTOR_PID" 2>/dev/null; then
    echo "Stopping AI Doctor (pid $DOCTOR_PID)..."
    kill "$DOCTOR_PID" 2>/dev/null || true
    wait "$DOCTOR_PID" 2>/dev/null || true
  fi
  exit "$status"
}
trap stop_doctor EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

doctor_healthy() { # GET /health is unauthenticated on the Doctor service
  if command -v curl >/dev/null; then
    curl -fsS --max-time 2 "$DOCTOR_URL/health" >/dev/null 2>&1
  else
    ./.venv/bin/python -c "
import sys, urllib.request
urllib.request.urlopen(sys.argv[1] + '/health', timeout=2)
" "$DOCTOR_URL" >/dev/null 2>&1
  fi
}

start_doctor() {
  case "$DOCTOR_HOST" in
    127.0.0.1 | localhost | ::1) ;;
    *)
      echo "AI Doctor: DOCTOR_URL points at $DOCTOR_HOST, so no local Doctor is started."
      echo "           Make sure a Doctor is running at $DOCTOR_URL, or set DOCTOR_URL=http://127.0.0.1:8010 in .env and rerun ./start.sh."
      return 0
      ;;
  esac
  if doctor_healthy; then
    echo "AI Doctor already running at $DOCTOR_URL - leaving it as is."
    return 0
  fi
  if ! command -v node >/dev/null || ! command -v npm >/dev/null; then
    echo "AI Doctor unavailable: Node.js/npm not found on PATH."
    echo "  Fix (one step): install Node.js 18+ LTS from https://nodejs.org, then rerun ./start.sh."
    echo "  LaunchForge will start without the Doctor; deployments still work."
    return 0
  fi
  local node_major
  node_major=$(node -p "process.versions.node.split('.')[0]" 2>/dev/null || echo 0)
  if [ "$node_major" -lt 18 ] 2>/dev/null; then
    echo "AI Doctor unavailable: Node.js $(node --version 2>/dev/null) is too old (18+ required)."
    echo "  Fix (one step): install Node.js 18+ LTS from https://nodejs.org, then rerun ./start.sh."
    echo "  LaunchForge will start without the Doctor; deployments still work."
    return 0
  fi

  local dist="ai-deployment-doctor/dist/index.js"
  if [ ! -f "$dist" ] || [ -n "$(find ai-deployment-doctor/src ai-deployment-doctor/package.json ai-deployment-doctor/tsconfig.json -newer "$dist" -print -quit 2>/dev/null)" ]; then
    echo "Building AI Doctor (first run or sources changed)..."
    if [ ! -d ai-deployment-doctor/node_modules ]; then
      (cd ai-deployment-doctor && npm install) || {
        echo "AI Doctor unavailable: 'npm install' failed in ai-deployment-doctor/ (see output above)."
        echo "  Fix: check your network, then rerun ./start.sh. LaunchForge will start without the Doctor."
        return 0
      }
    fi
    (cd ai-deployment-doctor && npm run build) || {
      echo "AI Doctor unavailable: 'npm run build' failed in ai-deployment-doctor/ (see output above)."
      echo "  LaunchForge will start without the Doctor; deployments still work."
      return 0
    }
  fi

  echo "Starting AI Doctor at $DOCTOR_URL (log: data/doctor.log)..."
  DOCTOR_HOST="$DOCTOR_HOST" DOCTOR_PORT="$DOCTOR_PORT" DOCTOR_SHARED_TOKEN="$DOCTOR_TOKEN" \
    node ai-deployment-doctor/dist/index.js > data/doctor.log 2>&1 &
  DOCTOR_PID=$!

  local waited=0
  while [ "$waited" -lt 30 ]; do # ~15s bounded health wait
    if doctor_healthy; then
      echo "AI Doctor ready at $DOCTOR_URL"
      return 0
    fi
    if ! kill -0 "$DOCTOR_PID" 2>/dev/null; then
      echo "AI Doctor unavailable: the Doctor process exited during startup. Last log lines:"
      tail -n 20 data/doctor.log 2>/dev/null | sed 's/^/  /' || true
      echo "  Common cause: port $DOCTOR_PORT already in use - free it or change DOCTOR_URL in .env, then rerun ./start.sh."
      DOCTOR_PID=""
      return 0
    fi
    sleep 0.5
    waited=$((waited + 1))
  done
  echo "AI Doctor unavailable: no answer from $DOCTOR_URL/health within 15s. Last log lines:"
  tail -n 20 data/doctor.log 2>/dev/null | sed 's/^/  /' || true
  echo "  Check that port $DOCTOR_PORT is free and DOCTOR_URL in .env is correct, then rerun ./start.sh."
  kill "$DOCTOR_PID" 2>/dev/null || true
  wait "$DOCTOR_PID" 2>/dev/null || true
  DOCTOR_PID=""
}
start_doctor

echo "LaunchForge starting at http://127.0.0.1:8000"
./.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 &
API_PID=$!
wait "$API_PID"
