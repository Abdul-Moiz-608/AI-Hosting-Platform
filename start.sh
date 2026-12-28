#!/usr/bin/env bash
# LaunchForge one-click local start (Linux/macOS)
# Starts the AI Deployment Doctor (Node, ai-deployment-doctor/) alongside the
# API, and stops it again when the API exits. The Doctor is optional: if Node
# is missing or the Doctor fails to build/start, the API still starts and the
# dashboard shows exactly why the Doctor is unavailable.
set -euo pipefail
cd "$(dirname "$0")"
command -v python3 >/dev/null || {
  echo "Python 3.11+ is required. Install it (https://www.python.org/downloads/ or your package manager), then rerun ./start.sh."
  exit 1
}
python3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)" 2>/dev/null || {
  echo "Python 3.11+ is required; found: $(python3 --version 2>&1). Install a newer Python, then rerun ./start.sh."
  exit 1
}
# If the API port is already taken, an old LaunchForge is almost certainly
# still running in another terminal. Say so plainly; kill nothing.
if python3 -c "
import socket, sys
s = socket.socket()
s.settimeout(0.4)
sys.exit(0 if s.connect_ex(('127.0.0.1', 8000)) == 0 else 1)
" 2>/dev/null; then
  echo "Port 8000 is already in use - an old LaunchForge is probably still running."
  echo "Stop it first: go to its terminal and press Ctrl+C, then rerun ./start.sh."
  echo "Or just open http://127.0.0.1:8000 if that instance is the one you want."
  echo "If something else owns port 8000, close that app first. Nothing was killed automatically."
  exit 1
fi
# A .venv without its python is a broken/generated leftover: recreate it
# instead of failing on every pip call. Only the generated venv is touched.
if [ -d .venv ] && [ ! -x .venv/bin/python ]; then
  echo "Existing .venv is incomplete (no bin/python) - recreating it..."
  rm -rf .venv
fi
if [ ! -d .venv ]; then
  python3 -m venv .venv || {
    echo "Creating the Python virtual environment failed (see output above)."
    echo "On Debian/Ubuntu the usual fix is: sudo apt install python3-venv, then rerun ./start.sh."
    exit 1
  }
fi
echo "Installing Python dependencies..."
# pip self-upgrade is best-effort: offline/cached setups must not die here
# when the requirements themselves are already satisfied.
./.venv/bin/python -m pip install -q --disable-pip-version-check --upgrade pip || \
  echo "Note: pip self-upgrade failed (offline?) - continuing with the bundled pip."
./.venv/bin/python -m pip install -q --disable-pip-version-check -r requirements.txt || {
  echo "Installing Python dependencies failed (see output above). Check your network, then rerun ./start.sh."
  exit 1
}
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
GROQ_API_KEY_FALLBACK=
GROQ_MODEL=openai/gpt-oss-120b
LLM_API_KEY_2=
LLM_BASE_URL_2=
LLM_MODEL_2=
LLM_PROVIDER_NAME_2=provider-2
GITHUB_TOKEN=
DOCTOR_URL=http://127.0.0.1:8010
ENV
  chmod 600 .env 2>/dev/null || true # .env holds generated secrets
  echo "Created .env with generated secrets. Dashboard admin token: ADMIN_TOKEN in .env"
fi
mkdir -p data

# --- AI Deployment Doctor ---------------------------------------------------
# Older .env files may predate the Doctor: add the missing keys (with a
# generated shared token) so the API and the Doctor agree on URL + token.
env_value() { # last KEY=value in .env, quotes/CR stripped; never printed
  grep -E "^$1=" .env 2>/dev/null | tail -n 1 | cut -d= -f2- | tr -d '\r' \
    | sed -e 's/^"//' -e 's/"$//' -e "s/^'//" -e "s/'$//" || true
}
# Compute every missing key first, then append them all in ONE write. If
# .env cannot be written (locked/read-only), warn and continue for this
# session: DOCTOR_URL has the same default in app/config.py, and both values
# are exported below so the API and Doctor agree either way.
# Repair glued lines from older versions appending to a .env without a
# trailing newline (e.g. GROQ_MODEL=...120bDOCTOR_URL=http://127.0.0.1:8010).
if grep -Eq '[^[:space:]](DOCTOR_URL|DOCTOR_SHARED_TOKEN|GROQ_MODEL|GROQ_API_KEY|GROQ_API_KEY_FALLBACK|LLM_API_KEY_2|LLM_BASE_URL_2|LLM_MODEL_2|ADMIN_TOKEN|VAULT_MASTER_KEY)=' .env 2>/dev/null; then
  if sed -E -i.bak 's/([^[:space:]])(DOCTOR_URL|DOCTOR_SHARED_TOKEN|GROQ_MODEL|GROQ_API_KEY|GROQ_API_KEY_FALLBACK|LLM_API_KEY_2|LLM_BASE_URL_2|LLM_MODEL_2|ADMIN_TOKEN|VAULT_MASTER_KEY)=/\1\n\2=/g' .env 2>/dev/null; then
    rm -f .env.bak
    echo "Repaired glued settings lines in .env."
  fi
fi
DOCTOR_URL=$(env_value DOCTOR_URL)
DOCTOR_TOKEN=$(env_value DOCTOR_SHARED_TOKEN)
ENV_ADDITIONS=""
[ -n "$DOCTOR_URL" ] || { DOCTOR_URL="http://127.0.0.1:8010"; ENV_ADDITIONS="${ENV_ADDITIONS}DOCTOR_URL=$DOCTOR_URL
"; }
[ -n "$DOCTOR_TOKEN" ] || {
  DOCTOR_TOKEN=$(./.venv/bin/python -c "import secrets; print(secrets.token_urlsafe(32))")
  ENV_ADDITIONS="${ENV_ADDITIONS}DOCTOR_SHARED_TOKEN=$DOCTOR_TOKEN
"
}
# --- LLM API keys: one-time secure prompt -----------------------------------
# GitHub Actions secrets reach ONLY Actions workflows, never code pulled
# into VS Code and run locally. If a key is missing from .env and not set
# in this terminal/OS environment, ask ONCE with hidden input (Enter
# skips), write it to local .env automatically, never echo/log it.
prompt_llm_key() { # $1=var name $2=label
  existing=$(env_value "$1")
  eval "from_os=\${$1:-}"
  if [ -z "$existing" ] && [ -n "$from_os" ]; then
    ENV_ADDITIONS="${ENV_ADDITIONS}$1=$from_os
"
    echo "$1 found in terminal environment; saved to .env."
  elif [ -z "$existing" ] && [ -r /dev/tty ]; then
    printf 'Paste %s - hidden, Enter to skip: ' "$2" > /dev/tty
    IFS= read -rs entered < /dev/tty || entered=""
    printf '\n' > /dev/tty
    if [ -n "$entered" ]; then
      ENV_ADDITIONS="${ENV_ADDITIONS}$1=$entered
"
      echo "$1 saved to local .env (never shown again)."
      if [ "$1" = "LLM_API_KEY_2" ]; then
        if [ -z "$(env_value LLM_BASE_URL_2)" ]; then
          printf 'Second provider base URL (e.g. https://api.example.com/v1): ' > /dev/tty
          IFS= read -r base < /dev/tty || base=""
          [ -n "$base" ] && ENV_ADDITIONS="${ENV_ADDITIONS}LLM_BASE_URL_2=$base
"
        fi
        if [ -z "$(env_value LLM_MODEL_2)" ]; then
          printf 'Second provider strongest model name: ' > /dev/tty
          IFS= read -r model < /dev/tty || model=""
          [ -n "$model" ] && ENV_ADDITIONS="${ENV_ADDITIONS}LLM_MODEL_2=$model
"
        fi
      fi
    fi
    entered=""
  fi
}
prompt_llm_key GROQ_API_KEY "Groq API key (main)"
prompt_llm_key GROQ_API_KEY_FALLBACK "Groq API key (fallback, optional)"
prompt_llm_key LLM_API_KEY_2 "Second provider API key (optional)"
prompt_llm_key GITHUB_TOKEN "GitHub token (optional, private repos / higher API limit)"
# LLM provider-pool placeholders: add only when absent, never overwrite.
for pair in "GROQ_API_KEY_FALLBACK=" "LLM_API_KEY_2=" "LLM_BASE_URL_2=" \
            "LLM_MODEL_2=" "LLM_PROVIDER_NAME_2=provider-2" "GITHUB_TOKEN="; do
  key="${pair%%=*}"
  grep -Eq "^$key=" .env 2>/dev/null || printf '%s' "$ENV_ADDITIONS" | grep -Eq "^$key=" || ENV_ADDITIONS="${ENV_ADDITIONS}$pair
"
done
if [ -n "$ENV_ADDITIONS" ]; then
  # Keep the first added key on its own line if .env lacks a trailing newline.
  [ -n "$(tail -c 1 .env 2>/dev/null)" ] && ENV_ADDITIONS="
$ENV_ADDITIONS"
  if printf '%s' "$ENV_ADDITIONS" >> .env 2>/dev/null; then
    echo "Added missing Doctor settings to .env."
  else
    echo ".env could not be written (locked or read-only?), so the missing Doctor settings were not saved."
    echo "  Continuing for this session only. Close the other LaunchForge terminal/editor holding .env,"
    echo "  then rerun ./start.sh so the settings are written permanently."
  fi
fi
DOCTOR_URL=${DOCTOR_URL%/}
# Session environment wins over .env in the API settings.
export DOCTOR_URL DOCTOR_SHARED_TOKEN="$DOCTOR_TOKEN"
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
SHUTDOWN_REQUESTED=0
stop_all() {
  local status=$?
  trap - EXIT INT TERM
  # Ctrl+C / SIGTERM is a clean stop, not a failure: report success.
  [ "$SHUTDOWN_REQUESTED" = "1" ] && status=0
  # uvicorn runs in the background under `wait` so INT/TERM traps fire
  # immediately instead of being deferred until the foreground child exits.
  if [ -n "$API_PID" ] && kill -0 "$API_PID" 2>/dev/null; then
    echo "Stopping LaunchForge..."
    kill -TERM "$API_PID" 2>/dev/null || true
    # Bounded graceful wait, then escalate so shutdown never hangs.
    local waited=0
    while kill -0 "$API_PID" 2>/dev/null && [ "$waited" -lt 20 ]; do
      sleep 0.25; waited=$((waited + 1))
    done
    kill -TERM "$API_PID" 2>/dev/null || true
    wait "$API_PID" 2>/dev/null || true
  fi
  if [ -n "$DOCTOR_PID" ] && kill -0 "$DOCTOR_PID" 2>/dev/null; then
    echo "Stopping AI Doctor (pid $DOCTOR_PID)..."
    kill -TERM "$DOCTOR_PID" 2>/dev/null || true
    local waited=0
    while kill -0 "$DOCTOR_PID" 2>/dev/null && [ "$waited" -lt 20 ]; do
      sleep 0.25; waited=$((waited + 1))
    done
    kill -KILL "$DOCTOR_PID" 2>/dev/null || true
    wait "$DOCTOR_PID" 2>/dev/null || true
    if [ "$(cat data/doctor.pid 2>/dev/null || true)" = "$DOCTOR_PID" ]; then
      rm -f data/doctor.pid
    fi
  fi
  [ "$SHUTDOWN_REQUESTED" = "1" ] && echo "LaunchForge stopped cleanly."
  exit "$status"
}
trap stop_all EXIT
trap 'SHUTDOWN_REQUESTED=1; exit 0' INT
trap 'SHUTDOWN_REQUESTED=1; exit 0' TERM

# Expected Doctor build stamp (keep in sync with DOCTOR_BUILD_STAMP in
# ai-deployment-doctor/src/integration/http.ts and start.ps1). A healthy
# Doctor reporting a missing/stale stamp is an old process: restart it
# via data/doctor.pid instead of leaving it serving forever.
EXPECTED_DOCTOR_BUILD="2026-12-27-long-step-1"
DOCTOR_PID_FILE="data/doctor.pid"

doctor_health_body() { # GET /health is unauthenticated on the Doctor
  if command -v curl >/dev/null; then
    curl -fsS --max-time 2 "$DOCTOR_URL/health" 2>/dev/null || true
  else
    ./.venv/bin/python -c "
import sys, urllib.request
print(urllib.request.urlopen(sys.argv[1] + '/health', timeout=2).read().decode())
" "$DOCTOR_URL" 2>/dev/null || true
  fi
}
doctor_healthy() {
  case "$(doctor_health_body)" in *'"status":"ok"'*|*'"status": "ok"'*) return 0 ;; *) return 1 ;; esac
}
doctor_running_build() {
  doctor_health_body | sed -n 's/.*"build"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1
}
stop_stale_doctor() {
  # Kill only the PID we recorded at start, and only if its command line
  # still looks like the Doctor (guards against PID reuse). Succeeds
  # when the Doctor port is free afterwards.
  [ -f "$DOCTOR_PID_FILE" ] || return 1
  local recorded_pid cmdline waited=0
  recorded_pid=$(tr -dc '0-9' < "$DOCTOR_PID_FILE" 2>/dev/null || true)
  [ -n "$recorded_pid" ] || return 1
  if ! kill -0 "$recorded_pid" 2>/dev/null; then
    doctor_healthy && return 1 || return 0
  fi
  if [ -r "/proc/$recorded_pid/cmdline" ]; then
    cmdline=$(tr '\0' ' ' < "/proc/$recorded_pid/cmdline" 2>/dev/null || true)
  else
    cmdline=$(ps -p "$recorded_pid" -o command= 2>/dev/null || true)
  fi
  case "$cmdline" in
    *ai-deployment-doctor*) ;;
    *)
      echo "AI Doctor: recorded pid $recorded_pid is not the Doctor anymore - not killing it."
      return 1
      ;;
  esac
  echo "AI Doctor: stopping stale Doctor (pid $recorded_pid)..."
  kill "$recorded_pid" 2>/dev/null || true
  while [ "$waited" -lt 17 ]; do # ~5s
    if ! doctor_healthy; then
      rm -f "$DOCTOR_PID_FILE"
      return 0
    fi
    sleep 0.3
    waited=$((waited + 1))
  done
  return 1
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
    local running_build
    running_build=$(doctor_running_build)
    if [ "$running_build" = "$EXPECTED_DOCTOR_BUILD" ]; then
      echo "AI Doctor already running at $DOCTOR_URL (build $EXPECTED_DOCTOR_BUILD) - leaving it as is."
      return 0
    fi
    echo "AI Doctor already running at $DOCTOR_URL but its build is stale: ${running_build:-(none reported - old Doctor)}, expected $EXPECTED_DOCTOR_BUILD."
    if stop_stale_doctor; then
      echo "Stale AI Doctor stopped; starting the current Doctor..."
      # fall through to the normal start path below
    else
      echo "Could not restart the stale AI Doctor automatically (no usable data/doctor.pid)."
      echo "  Fix (one step): run  lsof -i :$DOCTOR_PORT   (or: ss -ltnp | grep :$DOCTOR_PORT),"
      echo "  then  kill <PID>   and rerun ./start.sh."
      echo "  Continuing with the stale Doctor for this session; LaunchForge will still start."
      return 0
    fi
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
      (cd ai-deployment-doctor && npm install --no-audit --no-fund) || {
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
  # Recorded so a later start.sh can restart exactly this process if it
  # turns out to be a stale Doctor build.
  printf '%s\n' "$DOCTOR_PID" > data/doctor.pid 2>/dev/null || true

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
      rm -f data/doctor.pid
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
  rm -f data/doctor.pid
  DOCTOR_PID=""
}
start_doctor

echo "LaunchForge starting at http://127.0.0.1:8000 (Ctrl+C to stop)"
LOG_LEVEL=$(printf '%s' "${LOG_LEVEL:-info}" | tr '[:upper:]' '[:lower:]')
case "$LOG_LEVEL" in critical|error|warning|info|debug|trace) ;; *) LOG_LEVEL=info ;; esac
./.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 \
  --log-level "$LOG_LEVEL" --timeout-graceful-shutdown 5 &
API_PID=$!
wait "$API_PID"
