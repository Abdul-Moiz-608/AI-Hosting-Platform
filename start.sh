#!/usr/bin/env bash
# LaunchForge one-click local start (Linux/macOS)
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
echo "LaunchForge starting at http://127.0.0.1:8000"
exec ./.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
