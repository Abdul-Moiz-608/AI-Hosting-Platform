# LaunchForge one-click local start (Windows PowerShell)
# Starts the AI Deployment Doctor (Node, ai-deployment-doctor/) alongside the
# API, and stops it again when the API exits. The Doctor is optional: if Node
# is missing or the Doctor fails to build/start, the API still starts and the
# dashboard shows exactly why the Doctor is unavailable.
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

# Find a real Python 3.11+. The Microsoft Store "python" stub and old
# installs otherwise fail later with cryptic venv/pip errors.
function Test-Python311([string]$Exe, [string[]]$Prefix) {
  if (-not (Get-Command $Exe -ErrorAction SilentlyContinue)) { return $false }
  try {
    & $Exe @Prefix -c "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)" 2>$null
    return ($LASTEXITCODE -eq 0)
  } catch { return $false }
}
$pythonExe = $null; $pythonPrefix = @()
if (Test-Python311 "python" @()) { $pythonExe = "python" }
elseif (Test-Python311 "py" @("-3")) { $pythonExe = "py"; $pythonPrefix = @("-3") }
if (-not $pythonExe) {
  Write-Host "Python 3.11+ is required (not found, or the Microsoft Store stub answered instead)." -ForegroundColor Red
  Write-Host "Fix (one step): install Python 3.11+ from https://www.python.org/downloads/ (tick 'Add python.exe to PATH'), then rerun .\start.ps1." -ForegroundColor Red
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
  Write-Host "Port 8000 is already in use - an old LaunchForge is probably still running." -ForegroundColor Yellow
  Write-Host "Stop it first: go to its terminal and press Ctrl+C, then rerun .\start.ps1." -ForegroundColor Yellow
  Write-Host "Or just open http://127.0.0.1:8000 if that instance is the one you want." -ForegroundColor Yellow
  Write-Host "If something else owns port 8000, close that app first. Nothing was killed automatically." -ForegroundColor Yellow
  exit 1
}

# A .venv without its python.exe is a broken/generated leftover: recreate it
# instead of failing on every pip call. Only the generated venv is touched.
if ((Test-Path ".venv") -and -not (Test-Path ".venv\Scripts\python.exe")) {
  Write-Host "Existing .venv is incomplete (no Scripts\python.exe) - recreating it..." -ForegroundColor Yellow
  Remove-Item ".venv" -Recurse -Force
}
if (-not (Test-Path ".venv")) {
  & $pythonExe @pythonPrefix -m venv .venv
  if ($LASTEXITCODE -ne 0 -or -not (Test-Path ".venv\Scripts\python.exe")) {
    Write-Host "Creating the Python virtual environment failed (see output above)." -ForegroundColor Red
    Write-Host "Fix: reinstall Python 3.11+ from https://www.python.org/downloads/ with pip included, then rerun .\start.ps1." -ForegroundColor Red
    exit 1
  }
}
Write-Host "Installing Python dependencies..." -ForegroundColor Cyan
# pip self-upgrade is best-effort: offline/cached setups must not die here
# when the requirements themselves are already satisfied.
& .\.venv\Scripts\python.exe -m pip install -q --disable-pip-version-check --upgrade pip
if ($LASTEXITCODE -ne 0) {
  Write-Host "Note: pip self-upgrade failed (offline?) - continuing with the bundled pip." -ForegroundColor Yellow
}
& .\.venv\Scripts\python.exe -m pip install -q --disable-pip-version-check -r requirements.txt
if ($LASTEXITCODE -ne 0) {
  Write-Host "Installing Python dependencies failed (see output above). Check your network, then rerun .\start.ps1." -ForegroundColor Red
  exit 1
}

if (-not (Test-Path ".env")) {
  $vault = & .\.venv\Scripts\python.exe -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
  $admin = & .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))"
  $doctor = & .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))"
  $envText = @"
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
GROQ_API_KEY_FALLBACK=
GROQ_MODEL=openai/gpt-oss-120b
LLM_API_KEY_2=
LLM_BASE_URL_2=
LLM_MODEL_2=
LLM_PROVIDER_NAME_2=provider-2
GITHUB_TOKEN=
DOCTOR_URL=http://127.0.0.1:8010
"@
  [System.IO.File]::WriteAllText((Join-Path $PSScriptRoot ".env"), $envText,
    (New-Object System.Text.UTF8Encoding($false)))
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
# Repair glued lines from older versions appending to a .env without a
# trailing newline (e.g. GROQ_MODEL=...120bDOCTOR_URL=http://127.0.0.1:8010,
# which showed verbatim in the Doctor status). Split before the glued key
# and persist the repaired file below.
$ungluedLines = @()
$envWasGlued = $false
foreach ($line in $envLines) {
  $split = $line -replace '(\S)(DOCTOR_URL|DOCTOR_SHARED_TOKEN|GROQ_MODEL|GROQ_API_KEY|GROQ_API_KEY_FALLBACK|LLM_API_KEY_2|LLM_BASE_URL_2|LLM_MODEL_2|ADMIN_TOKEN|VAULT_MASTER_KEY)=', "`$1`n`$2="
  if ($split -ne $line) { $envWasGlued = $true }
  $ungluedLines += @($split -split "`n")
}
if ($envWasGlued) {
  $envLines = $ungluedLines
  if (Write-EnvLines $envLines) {
    Write-Host "Repaired glued settings lines in .env." -ForegroundColor Yellow
  }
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
# --- LLM API keys: one-time secure prompt -----------------------------------
# GitHub Actions secrets are injected ONLY into Actions workflows; code
# pulled into VS Code and run locally can never read them. So instead:
# if a key is missing from .env and not already set in this terminal/OS
# environment, ask ONCE with hidden input (Enter skips), write it to the
# local .env automatically, and never echo or log it. Later runs are silent.
$llmKeyPrompts = @(
  @("GROQ_API_KEY", "Groq API key (main)"),
  @("GROQ_API_KEY_FALLBACK", "Groq API key (fallback, optional)"),
  @("LLM_API_KEY_2", "Second provider API key (optional)"),
  @("GITHUB_TOKEN", "GitHub token (optional, private repos / higher API limit)")
)
foreach ($pair in $llmKeyPrompts) {
  $keyName = $pair[0]
  $existing = Get-EnvValueFrom $envLines $keyName
  $fromOs = [Environment]::GetEnvironmentVariable($keyName)
  if (-not $existing -and $fromOs) {
    # Already set in OS / VS Code terminal: persist to .env, no prompt.
    $envAdditions[$keyName] = $fromOs
    Write-Host "$keyName found in terminal environment; saved to .env." -ForegroundColor Yellow
  } elseif (-not $existing -and -not [Console]::IsInputRedirected) {
    $secure = Read-Host "Paste $($pair[1]) - hidden, Enter to skip" -AsSecureString
    $plain = [Runtime.InteropServices.Marshal]::PtrToStringAuto(
      [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure))
    if ($plain) {
      $envAdditions[$keyName] = $plain.Trim()
      Write-Host "$keyName saved to local .env (never shown again)." -ForegroundColor Green
      if ($keyName -eq "LLM_API_KEY_2") {
        if (-not (Get-EnvValueFrom $envLines "LLM_BASE_URL_2")) {
          $base = Read-Host "Second provider base URL (e.g. https://api.example.com/v1)"
          if ($base) { $envAdditions["LLM_BASE_URL_2"] = $base.Trim() }
        }
        if (-not (Get-EnvValueFrom $envLines "LLM_MODEL_2")) {
          $model = Read-Host "Second provider strongest model name"
          if ($model) { $envAdditions["LLM_MODEL_2"] = $model.Trim() }
        }
      }
    }
    $plain = $null
  }
}
# LLM provider-pool placeholders: add only when absent, never overwrite.
foreach ($pair in @(@("GROQ_API_KEY_FALLBACK",""), @("LLM_API_KEY_2",""),
                    @("LLM_BASE_URL_2",""), @("LLM_MODEL_2",""),
                    @("LLM_PROVIDER_NAME_2","provider-2"), @("GITHUB_TOKEN",""))) {
  if (-not $envAdditions.ContainsKey($pair[0]) -and
      -not ($envLines | Where-Object { $_ -match "^$($pair[0])=" })) {
    $envAdditions[$pair[0]] = $pair[1]
  }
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

# Expected Doctor build stamp (keep in sync with DOCTOR_BUILD_STAMP in
# ai-deployment-doctor/src/integration/http.ts and start.sh). A Doctor
# that is healthy but reports a missing/stale stamp is an old process
# from before an update: restart it via data\doctor.pid instead of
# leaving it serving forever.
$expectedDoctorBuild = "2026-12-27-long-step-1"
$doctorPidFile = Join-Path $PSScriptRoot "data\doctor.pid"

function Get-DoctorHealth {
  try {
    # GET /health is unauthenticated on the Doctor service.
    $response = Invoke-WebRequest -UseBasicParsing -TimeoutSec 2 "$doctorUrl/health"
    return ($response.Content | ConvertFrom-Json)
  } catch { return $null }
}
function Test-DoctorHealthy {
  $health = Get-DoctorHealth
  return ($null -ne $health -and $health.status -eq "ok")
}
function Stop-StaleDoctor {
  # Kill only the PID we recorded at start, and only if it is still a
  # node process (guards against PID reuse). Returns $true when the
  # Doctor port is free afterwards.
  if (-not (Test-Path $doctorPidFile)) { return $false }
  $recordedPid = 0
  try { $recordedPid = [int]((Get-Content $doctorPidFile -Raw).Trim()) } catch { return $false }
  if ($recordedPid -le 0) { return $false }
  $proc = Get-Process -Id $recordedPid -ErrorAction SilentlyContinue
  if (-not $proc) { return (-not (Test-DoctorHealthy)) }
  if ($proc.ProcessName -ne "node") {
    Write-Host "AI Doctor: recorded pid $recordedPid is now '$($proc.ProcessName)', not node - not killing it." -ForegroundColor Yellow
    return $false
  }
  Write-Host "AI Doctor: stopping stale Doctor (pid $recordedPid)..." -ForegroundColor Yellow
  Stop-Process -Id $recordedPid -Force -ErrorAction SilentlyContinue
  $deadline = (Get-Date).AddSeconds(5)
  while ((Get-Date) -lt $deadline) {
    if (-not (Test-DoctorHealthy)) {
      Remove-Item $doctorPidFile -Force -ErrorAction SilentlyContinue
      return $true
    }
    Start-Sleep -Milliseconds 300
  }
  return $false
}

$doctorProcess = $null
function Start-Doctor {
  if ($doctorHost -notin @("127.0.0.1", "localhost", "::1")) {
    Write-Host "AI Doctor: DOCTOR_URL points at $doctorHost, so no local Doctor is started." -ForegroundColor Yellow
    Write-Host "           Make sure a Doctor is running at $doctorUrl, or set DOCTOR_URL=http://127.0.0.1:8010 in .env and rerun .\start.ps1." -ForegroundColor Yellow
    return
  }
  $health = Get-DoctorHealth
  if ($null -ne $health -and $health.status -eq "ok") {
    if ($health.build -eq $expectedDoctorBuild) {
      Write-Host "AI Doctor already running at $doctorUrl (build $expectedDoctorBuild) - leaving it as is." -ForegroundColor Green
      return
    }
    $runningBuild = if ($health.build) { $health.build } else { "(none reported - old Doctor)" }
    Write-Host "AI Doctor already running at $doctorUrl but its build is stale: $runningBuild, expected $expectedDoctorBuild." -ForegroundColor Yellow
    if (Stop-StaleDoctor) {
      Write-Host "Stale AI Doctor stopped; starting the current Doctor..." -ForegroundColor Yellow
      # fall through to the normal start path below
    } else {
      Write-Host "Could not restart the stale AI Doctor automatically (no usable data\doctor.pid)." -ForegroundColor Yellow
      Write-Host "  Fix (one step): run  Get-NetTCPConnection -LocalPort $doctorPort -State Listen | Select-Object OwningProcess" -ForegroundColor Yellow
      Write-Host "  then  Stop-Process -Id <OwningProcess> -Force   and rerun .\start.ps1." -ForegroundColor Yellow
      Write-Host "  Continuing with the stale Doctor for this session; LaunchForge will still start." -ForegroundColor Yellow
      return
    }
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
        & npm install --no-audit --no-fund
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
  if ($script:doctorProcess) {
    # Recorded so a later start.ps1 can restart exactly this process if
    # it turns out to be a stale Doctor build.
    Set-Content -Path $doctorPidFile -Value $script:doctorProcess.Id -Encoding ASCII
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
      Remove-Item $doctorPidFile -Force -ErrorAction SilentlyContinue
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
  Remove-Item $doctorPidFile -Force -ErrorAction SilentlyContinue
  $script:doctorProcess = $null
}
Start-Doctor

Write-Host "LaunchForge starting at http://127.0.0.1:8000 (Ctrl+C to stop)" -ForegroundColor Green
$logLevel = if ($env:LOG_LEVEL) { $env:LOG_LEVEL.ToLowerInvariant() } else { "info" }
if ($logLevel -notin @("critical","error","warning","info","debug","trace")) { $logLevel = "info" }
try {
  & .\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 `
    --log-level $logLevel --timeout-graceful-shutdown 5
} catch [System.Management.Automation.PipelineStoppedException] {
  # Ctrl+C: a clean stop, not an error - no traceback, exit 0 below.
  Write-Host "Stopping LaunchForge..." -ForegroundColor Cyan
} finally {
  if ($doctorProcess -and -not $doctorProcess.HasExited) {
    Write-Host "Stopping AI Doctor (pid $($doctorProcess.Id))..." -ForegroundColor Cyan
    Stop-Process -Id $doctorProcess.Id -Force -ErrorAction SilentlyContinue
    try { $doctorProcess.WaitForExit(5000) | Out-Null } catch { }
    Remove-Item $doctorPidFile -Force -ErrorAction SilentlyContinue
  }
  Write-Host "LaunchForge stopped cleanly." -ForegroundColor Green
}
exit 0
