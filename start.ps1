# LaunchForge one-click local start (Windows PowerShell)
# Starts the AI Deployment Doctor (Node, ai-deployment-doctor/) alongside the
# API, and stops it again when the API exits. The Doctor is optional: if Node
# is missing or the Doctor fails to build/start, the API still starts and the
# dashboard shows exactly why the Doctor is unavailable.
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
  Write-Host "Python 3.11+ is required. Install it from https://www.python.org/downloads/ and run this again." -ForegroundColor Red
  exit 1
}
# If the API port is already taken, an old LaunchForge is almost certainly
# still running in another terminal. Say so plainly instead of failing
# later with a confusing error. Nothing is killed automatically.
function Test-PortInUse([int]$Port) {
  $client = New-Object System.Net.Sockets.TcpClient
  try {
    $async = $client.BeginConnect("127.0.0.1", $Port, $null, $null)
    if (-not $async.AsyncWaitHandle.WaitOne(400)) { return $false }
    $client.EndConnect($async)
    return $true
  } catch { return $false } finally { $client.Close() }
}
if (Test-PortInUse 8000) {
  Write-Host "LaunchForge is already running (port 8000 is in use)." -ForegroundColor Yellow
  Write-Host "Stop the old instance first: go to its terminal and press Ctrl+C, then rerun .\start.ps1." -ForegroundColor Yellow
  Write-Host "Or just open http://127.0.0.1:8000 if that instance is the one you want." -ForegroundColor Yellow
  exit 1
}

if (-not (Test-Path ".venv")) { python -m venv .venv }
Write-Host "Installing Python dependencies..." -ForegroundColor Cyan
& .\.venv\Scripts\python.exe -m pip install -q --upgrade pip
& .\.venv\Scripts\python.exe -m pip install -q -r requirements.txt
if ($LASTEXITCODE -ne 0) {
  Write-Host "Installing Python dependencies failed (see output above). Check your network, then rerun .\start.ps1." -ForegroundColor Red
  exit 1
}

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

# --- AI Deployment Doctor ---------------------------------------------------
# Older .env files may predate the Doctor: add the missing keys (with a
# generated shared token) so the API and the Doctor agree on URL + token.
# Read .env once, compute every missing key, and write the repaired file in
# ONE lock-tolerant write (shared access + retries). The old one-key-at-a-time
# Add-Content crashed with a raw stack trace when .env was briefly locked by
# another process (old instance, editor, antivirus). If the file stays
# locked, we warn and continue: DOCTOR_URL has the same default in
# app/config.py, and both values are passed to the API/Doctor through this
# session's environment, so startup never depends on winning the lock.
$envPath = Join-Path $PSScriptRoot ".env"
function Read-EnvLines {
  for ($attempt = 1; $attempt -le 10; $attempt++) {
    try {
      $stream = [System.IO.File]::Open($envPath, [System.IO.FileMode]::Open,
        [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
      try {
        $reader = New-Object System.IO.StreamReader($stream)
        try { return @($reader.ReadToEnd() -split "`r?`n") }
        finally { $reader.Dispose() }
      } finally { $stream.Dispose() }
    } catch {
      if ($attempt -eq 10) { throw }
      Start-Sleep -Milliseconds 300
    }
  }
}
function Write-EnvLines([string[]]$Lines) {
  $text = ($Lines -join "`r`n")
  if (-not $text.EndsWith("`r`n")) { $text += "`r`n" }
  $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($text)
  for ($attempt = 1; $attempt -le 10; $attempt++) {
    try {
      $stream = [System.IO.File]::Open($envPath, [System.IO.FileMode]::Create,
        [System.IO.FileAccess]::Write, [System.IO.FileShare]::ReadWrite)
      try { $stream.Write($bytes, 0, $bytes.Length); $stream.Flush() }
      finally { $stream.Dispose() }
      return $true
    } catch {
      if ($attempt -lt 10) { Start-Sleep -Milliseconds 300 }
    }
  }
  return $false
}
function Get-EnvValueFrom([string[]]$Lines, [string]$Key) {
  $line = $Lines | Where-Object { $_ -match "^$Key=" } | Select-Object -Last 1
  if (-not $line) { return "" }
  return ($line -replace "^$Key=", "").Trim().Trim('"').Trim("'")
}

$envLines = @()
try { $envLines = @(Read-EnvLines) } catch {
  Write-Host ".env could not be read (locked by another process?). Continuing with defaults for this session." -ForegroundColor Yellow
  Write-Host "  Close the other LaunchForge terminal/editor holding .env, then rerun .\start.ps1 to persist settings." -ForegroundColor Yellow
}
$doctorUrl = (Get-EnvValueFrom $envLines "DOCTOR_URL").TrimEnd("/")
$doctorToken = Get-EnvValueFrom $envLines "DOCTOR_SHARED_TOKEN"
$envAdditions = @{}
if (-not $doctorUrl) {
  $doctorUrl = "http://127.0.0.1:8010"
  $envAdditions["DOCTOR_URL"] = $doctorUrl
}
if (-not $doctorToken) {
  $doctorToken = & .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))"
  $envAdditions["DOCTOR_SHARED_TOKEN"] = $doctorToken
}
if ($envAdditions.Count -gt 0 -and $envLines.Count -gt 0) {
  $repaired = @($envLines)
  foreach ($key in $envAdditions.Keys) {
    if ($repaired | Where-Object { $_ -match "^$key=" }) {
      # Present but empty: fill the first such line in place.
      $done = $false
      $repaired = @($repaired | ForEach-Object {
        if (-not $done -and $_ -match "^$key=") { $done = $true; "$key=$($envAdditions[$key])" } else { $_ }
      })
    } else {
      $repaired += "$key=$($envAdditions[$key])"
    }
  }
  if (Write-EnvLines $repaired) {
    foreach ($key in $envAdditions.Keys) {
      Write-Host "Added $key to .env (was missing)." -ForegroundColor Yellow
    }
  } else {
    Write-Host ".env is locked by another process, so the missing Doctor settings could not be saved." -ForegroundColor Yellow
    Write-Host "  Continuing for this session only. Close the other LaunchForge terminal/editor holding .env," -ForegroundColor Yellow
    Write-Host "  then rerun .\start.ps1 so the settings are written permanently." -ForegroundColor Yellow
  }
}
# Session environment wins over .env in the API settings, so API and Doctor
# always agree on URL + token even when the .env repair could not be saved.
$env:DOCTOR_URL = $doctorUrl
$env:DOCTOR_SHARED_TOKEN = $doctorToken
try {
  $doctorUri = [Uri]$doctorUrl
  $doctorHost = $doctorUri.Host
  $doctorPort = if ($doctorUri.Port -gt 0) { $doctorUri.Port } else { 8010 }
} catch {
  $doctorHost = "127.0.0.1"; $doctorPort = 8010; $doctorUrl = "http://127.0.0.1:8010"
}

function Test-DoctorHealthy {
  try {
    # GET /health is unauthenticated on the Doctor service.
    $null = Invoke-WebRequest -UseBasicParsing -TimeoutSec 2 "$doctorUrl/health"
    return $true
  } catch { return $false }
}

$doctorProcess = $null
function Start-Doctor {
  if ($doctorHost -notin @("127.0.0.1", "localhost", "::1")) {
    Write-Host "AI Doctor: DOCTOR_URL points at $doctorHost, so no local Doctor is started." -ForegroundColor Yellow
    Write-Host "           Make sure a Doctor is running at $doctorUrl, or set DOCTOR_URL=http://127.0.0.1:8010 in .env and rerun .\start.ps1." -ForegroundColor Yellow
    return
  }
  if (Test-DoctorHealthy) {
    Write-Host "AI Doctor already running at $doctorUrl - leaving it as is." -ForegroundColor Green
    return
  }
  if (-not (Get-Command node -ErrorAction SilentlyContinue) -or -not (Get-Command npm -ErrorAction SilentlyContinue)) {
    Write-Host "AI Doctor unavailable: Node.js/npm not found on PATH." -ForegroundColor Yellow
    Write-Host "  Fix (one step): install Node.js 18+ LTS from https://nodejs.org, then rerun .\start.ps1." -ForegroundColor Yellow
    Write-Host "  LaunchForge will start without the Doctor; deployments still work." -ForegroundColor Yellow
    return
  }
  $nodeMajor = 0
  try { $nodeMajor = [int](& node -p "process.versions.node.split('.')[0]") } catch { $nodeMajor = 0 }
  if ($nodeMajor -lt 18) {
    Write-Host "AI Doctor unavailable: Node.js $(& node --version) is too old (18+ required)." -ForegroundColor Yellow
    Write-Host "  Fix (one step): install Node.js 18+ LTS from https://nodejs.org, then rerun .\start.ps1." -ForegroundColor Yellow
    Write-Host "  LaunchForge will start without the Doctor; deployments still work." -ForegroundColor Yellow
    return
  }

  $dist = "ai-deployment-doctor\dist\index.js"
  $stale = -not (Test-Path $dist)
  if (-not $stale) {
    $distTime = (Get-Item $dist).LastWriteTime
    $newer = Get-ChildItem "ai-deployment-doctor\src" -Recurse -Filter *.ts |
      Where-Object { $_.LastWriteTime -gt $distTime } | Select-Object -First 1
    if ($newer -or (Get-Item "ai-deployment-doctor\package.json").LastWriteTime -gt $distTime `
        -or (Get-Item "ai-deployment-doctor\tsconfig.json").LastWriteTime -gt $distTime) {
      $stale = $true
    }
  }
  if ($stale) {
    Write-Host "Building AI Doctor (first run or sources changed)..." -ForegroundColor Cyan
    Push-Location "ai-deployment-doctor"
    try {
      if (-not (Test-Path "node_modules")) {
        & npm install
        if ($LASTEXITCODE -ne 0) { throw "npm install failed" }
      }
      & npm run build
      if ($LASTEXITCODE -ne 0) { throw "npm run build failed" }
    } catch {
      Write-Host "AI Doctor unavailable: $($_.Exception.Message) in ai-deployment-doctor\ (see output above)." -ForegroundColor Yellow
      Write-Host "  Fix: check your network and Node.js 18+ install, then rerun .\start.ps1." -ForegroundColor Yellow
      Write-Host "  LaunchForge will start without the Doctor; deployments still work." -ForegroundColor Yellow
      return
    } finally { Pop-Location }
  }

  Write-Host "Starting AI Doctor at $doctorUrl (logs: data\doctor.log, data\doctor.err.log)..." -ForegroundColor Cyan
  # Start-Process inherits this environment. DOCTOR_URL/DOCTOR_SHARED_TOKEN
  # stay set on purpose: the API reads the same values from this session.
  $env:DOCTOR_HOST = $doctorHost
  $env:DOCTOR_PORT = "$doctorPort"
  $env:DOCTOR_SHARED_TOKEN = $doctorToken
  try {
    $script:doctorProcess = Start-Process node `
      -ArgumentList "ai-deployment-doctor/dist/index.js" `
      -WorkingDirectory $PSScriptRoot -WindowStyle Hidden -PassThru `
      -RedirectStandardOutput (Join-Path $PSScriptRoot "data\doctor.log") `
      -RedirectStandardError (Join-Path $PSScriptRoot "data\doctor.err.log")
  } finally {
    Remove-Item Env:DOCTOR_HOST, Env:DOCTOR_PORT -ErrorAction SilentlyContinue
  }

  $deadline = (Get-Date).AddSeconds(15) # bounded health wait
  while ((Get-Date) -lt $deadline) {
    if (Test-DoctorHealthy) {
      Write-Host "AI Doctor ready at $doctorUrl" -ForegroundColor Green
      return
    }
    if ($script:doctorProcess.HasExited) {
      Write-Host "AI Doctor unavailable: the Doctor process exited during startup. Last log lines:" -ForegroundColor Yellow
      Get-Content "data\doctor.err.log" -Tail 20 -ErrorAction SilentlyContinue |
        ForEach-Object { Write-Host "  $_" -ForegroundColor Yellow }
      Write-Host "  Common cause: port $doctorPort already in use - free it or change DOCTOR_URL in .env, then rerun .\start.ps1." -ForegroundColor Yellow
      $script:doctorProcess = $null
      return
    }
    Start-Sleep -Milliseconds 500
  }
  Write-Host "AI Doctor unavailable: no answer from $doctorUrl/health within 15s. Last log lines:" -ForegroundColor Yellow
  Get-Content "data\doctor.err.log" -Tail 20 -ErrorAction SilentlyContinue |
    ForEach-Object { Write-Host "  $_" -ForegroundColor Yellow }
  Write-Host "  Check that port $doctorPort is free and DOCTOR_URL in .env is correct, then rerun .\start.ps1." -ForegroundColor Yellow
  Stop-Process -Id $script:doctorProcess.Id -Force -ErrorAction SilentlyContinue
  $script:doctorProcess = $null
}
Start-Doctor

Write-Host "LaunchForge starting at http://127.0.0.1:8000" -ForegroundColor Green
try {
  & .\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
} finally {
  if ($doctorProcess -and -not $doctorProcess.HasExited) {
    Write-Host "Stopping AI Doctor (pid $($doctorProcess.Id))..." -ForegroundColor Cyan
    Stop-Process -Id $doctorProcess.Id -Force -ErrorAction SilentlyContinue
  }
}
