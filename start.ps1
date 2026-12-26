# LaunchForge one-click local start (Windows PowerShell)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
  Write-Host "Python 3.11+ is required. Install it from https://www.python.org/downloads/ and run this again." -ForegroundColor Red
  exit 1
}
if (-not (Test-Path ".venv")) { python -m venv .venv }
& .\.venv\Scripts\python.exe -m pip install --upgrade pip | Out-Null
& .\.venv\Scripts\python.exe -m pip install -r requirements.txt

if (-not (Test-Path ".env")) {
  $vault = & .\.venv\Scripts\python.exe -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
  $admin = & .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))"
  $doctor = & .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))"
  @"
APP_NAME=LaunchForge
ENVIRONMENT=development
API_HOST=127.0.0.1
API_PORT=8000
PUBLIC_API_BASE_URL=
TUNNEL_AUTO_START=true
VAULT_MASTER_KEY=$vault
ADMIN_TOKEN=$admin
DOCTOR_SHARED_TOKEN=$doctor
DATABASE_URL=sqlite:///./data/launchforge.db
REDIS_URL=
CORS_ORIGINS=http://localhost:8000,http://127.0.0.1:8000
GROQ_API_KEY=
DOCTOR_URL=http://127.0.0.1:8010
"@ | Set-Content -Encoding utf8 .env
  Write-Host "Created .env with generated secrets." -ForegroundColor Green
  Write-Host "Your dashboard admin token is in .env as ADMIN_TOKEN - the dashboard will ask for it once." -ForegroundColor Yellow
}
New-Item -ItemType Directory -Force data | Out-Null
Write-Host "LaunchForge starting at http://127.0.0.1:8000" -ForegroundColor Green
& .\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
