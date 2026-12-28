# LaunchForge

**AI-powered one-click deployment for your own servers.**

LaunchForge connects to your VPS with a single bootstrap command, analyses a
GitHub repository, builds a deterministic deployment plan, and deploys the
application natively with systemd + Caddy HTTPS. When a deployment fails, the
AI Deployment Doctor classifies the failure, applies known safe fixes first,
and uses AI diagnosis only for unknown problems — always within a fixed
attempt budget, with rollback to the last healthy release.

> Native deployment is available now. Docker deployment is shown in the
> dashboard as **Coming Soon**; the Docker backend code is retained and
> unchanged for a future release.

## Quick start (local, one click)

Windows PowerShell:

```powershell
git clone https://github.com/Abdul-Moiz-608/AI-Hosting-Platform.git
Set-Location AI-Hosting-Platform
.\start.ps1
```

Linux/macOS:

```bash
git clone https://github.com/Abdul-Moiz-608/AI-Hosting-Platform.git
cd AI-Hosting-Platform
./start.sh
```

The start script creates a virtual environment, installs dependencies,
generates `.env` with fresh secrets on first run, and starts the dashboard at
<http://127.0.0.1:8000>. The dashboard asks once for the admin token
(`ADMIN_TOKEN` in `.env`).

Full stack with Docker Compose (API, worker, Redis, AI Doctor):

```powershell
docker compose up -d --build
docker compose ps
```

## Connect a VPS (bootstrap command)

There is **no provider to select**. Paste the IP address or hostname of a
server from any platform and LaunchForge automatically detects which provider
it belongs to (AWS, Google Cloud, Microsoft Azure, Oracle Cloud, Alibaba
Cloud, Hetzner, DigitalOcean, Vultr, Linode/Akamai, OVHcloud, Contabo,
Hostinger, or a generic VPS) from the IP's ASN/ISP registration, showing the
detected provider, location, and ASN as you type. Detection is best-effort:
private, unknown, or unreachable IPs simply fall back to "Generic VPS" and
connect through the same bootstrap command — detection never blocks adding a
server.

1. Open the dashboard and add your server's IP/hostname and SSH port. The
   provider is detected and displayed automatically.
2. LaunchForge generates a dedicated SSH deploy key and a short-lived,
   single-use bootstrap token — it never asks for your server password.
3. Copy the generated command and run it once on the VPS as root/sudo.
4. The server installs the deploy key, reports its facts (OS, RAM, disk,
   runtimes), receives a long-lived heartbeat token, and appears as **READY**.

For the VPS to reach a locally running LaunchForge, either set
`PUBLIC_API_BASE_URL` to an externally reachable HTTPS URL, or keep
`TUNNEL_AUTO_START=true` so the built-in tunnel provides one. The tunnel
tries providers in order — Pinggy, then localhost.run, then Cloudflare
serveo, Cloudflare quick tunnel (cloudflared auto-downloaded into `data/bin` when missing) / localtunnel when installed. All SSH tunnels are strictly non-interactive (BatchMode, no password prompts ever reach your terminal; Pinggy free tier uses `free@a.pinggy.io`) and log to `data/tunnel.log` — each with a
short timeout (`TUNNEL_ATTEMPT_TIMEOUT_SECONDS`, default 15), so if one
provider is blocked on your network the next is used automatically and
connecting never hangs indefinitely. `POST /api/tunnel` returns the live
`public_url` and which `provider` supplied it; if every provider fails it
returns a 502 listing each attempt and why.

A printed tunnel URL is never trusted on its own: before a bootstrap
command is issued or regenerated, LaunchForge verifies `<tunnel>/api/health`
from the public side. If the tunnel died or rotated (the VPS would get
`curl: (22) ... 502` — that is a tunnel problem, not an SSH/server problem),
it restarts the tunnel across providers and only then issues a command with
the verified live URL. While a server is AWAITING_BOOTSTRAP a background
monitor re-checks the tunnel and restarts it if it dies; the dashboard
bootstrap panel shows tunnel status, the command expiry countdown, and a
**Regenerate command** button, and warns (disabling copy of the stale
command) when the tunnel reconnects at a new URL. Server cards always have
**Reconnect**, which issues a brand-new bootstrap command (fresh token +
verified tunnel). Adding the same host+SSH port twice reuses the existing
registration instead of creating a duplicate card; the IP field remembers
previously entered hosts. Bootstrap tokens remain single-use, 10 minutes.

### Troubleshooting: ".env is locked" / "already running" at startup

- **"LaunchForge is already running (port 8000 is in use)"** — an old
  instance is still running in another terminal. Stop it there with
  Ctrl+C, then rerun `.\start.ps1` (or `./start.sh`). Ctrl+C stops
  LaunchForge, the Doctor and the tunnel cleanly (exit 0, no tracebacks).
  Terminal logging is quiet by default: successful dashboard polling
  requests are hidden, deployment events and errors stay visible.
  Set `LOG_LEVEL=debug` in `.env` to see every request. The start script
  never kills processes for you.
- **".env is locked by another process"** — something (an old instance,
  an editor with `.env` open, antivirus) is holding the file while the
  start script adds missing Doctor settings. Startup continues for that
  session with the same defaults; close whatever holds `.env` and rerun
  the start script once so the settings are saved permanently.
- **"running scripts is disabled on this system"** (PowerShell execution
  policy) — run once with
  `powershell -ExecutionPolicy Bypass -File .\start.ps1`.
- **"AI Doctor unavailable: Node.js/npm not found"** — install Node.js
  18+ LTS from <https://nodejs.org>, then rerun the start script.
  LaunchForge itself runs without the Doctor; deployments still work.
- **Doctor port 8010 already in use** — the start script prints the last
  Doctor log lines. Free port 8010 (stop the other process) or change
  `DOCTOR_URL` in `.env`, then rerun the start script.
- **Python errors at startup** — Python 3.11+ is required; the start
  script checks this and recreates a broken `.venv` automatically. On
  Debian/Ubuntu, `sudo apt install python3-venv` fixes venv creation.

### Troubleshooting: stuck on "Connecting…" / tunnel 502

- Make sure the Windows **OpenSSH Client** is installed (Settings → Apps →
  Optional features) so `ssh.exe` exists; the Pinggy and localhost.run
  tunnels both use it.
- If Windows Firewall or your antivirus prompts about `ssh.exe` or Python,
  allow it — a blocked `ssh.exe` is the most common cause of tunnel failure.
- Check your internet connection, then click connect again; the button
  resets with a clear error instead of spinning forever.
- Hard-refresh the dashboard (Ctrl+F5) after updating, so the browser does
  not run a cached old `app.js`.

### Troubleshooting: a deployment step failed / Doctor escalated

The failure panel shows, in order: the **root cause** (never just an exit
code), the failure **classification**, **what the Doctor tried**, the
**exact next action**, and a collapsible **journal/log excerpt** exactly
as the server reported it. The failed step in the steps list carries the
same information. If the panel only shows a generic message, expand the
transparency log — and hard-refresh (Ctrl+F5) after updating LaunchForge
so the browser is not running a cached old `app.js`.

The Doctor works as a general solving loop, not a list of hardcoded
reactions: it collects structured evidence (journal, step log, unit file,
release tree, entrypoint candidates, port/process state), ranks root-cause
hypotheses, applies one approved fix, verifies by retrying the step, and
re-diagnoses with fresh evidence if needed. Verified fixes are learned
(signature -> fix -> outcome in the local database) and tried first next
time. Entrypoints are auto-discovered from the repository layout
(FastAPI/Flask/Django/Node in any directory structure) — no assumed
`app.main`. Your code is never modified; only LaunchForge-generated
launcher/unit/config files are repaired.

Fixable failures no longer stop the deployment: the Doctor pauses the
step, shows **Doctor is fixing… / Verifying… / Fixed — continuing
deployment**, applies an approved fix (for example rewriting an
unexpanded `$PORT` in the installed service unit), verifies the service,
and continues the same run. Deployment stops only for serious issues such
as a crash in your own code, a dependency conflict, or a port held by an
unknown process.

The Doctor card states its mode honestly: **Deterministic** (known-failure
classification and safe fixes) runs with **no AI key at all** — AI keys are
optional and only add AI diagnosis for unknown failures. The Doctor never
escalates merely because a key is missing; an escalation shows the full
reason, what was tried, and the next action.

**Multiple APIs, load distributed:** configure any combination in `.env`
(start scripts add these placeholders without overwriting existing values;
paste keys ONLY into `.env` — never chat or GitHub — and rotate any key
ever pasted in chat):

```env
GROQ_API_KEY=<your Groq key>
GROQ_API_KEY_FALLBACK=<optional second Groq key>
GROQ_MODEL=openai/gpt-oss-120b
LLM_API_KEY_2=<second provider key>
LLM_BASE_URL_2=<second provider OpenAI-compatible base URL, e.g. https://api.example.com/v1>
LLM_MODEL_2=<that provider's strongest model>
LLM_PROVIDER_NAME_2=provider-2
```

**Why not GitHub Secrets?** GitHub Actions secrets are injected only
into Actions workflow runs on GitHub's runners — code pulled into VS Code
and run on your PC can never read them, by design. (They would apply only
if you ran the Doctor inside a CI workflow.) So LaunchForge does the
closest zero-manual-edit flow instead: the first time you run
`.\start.ps1` / `./start.sh` with a key missing, it prompts once with
**hidden input** for each provider key (Enter skips), writes it to your
local `.env` automatically without echoing or logging it, and every later
run is silent. Keys already set in your OS/VS Code terminal environment
are picked up automatically. You never open or edit `.env` yourself.

The Doctor pool shares diagnosis work across every configured API
round-robin (least-recently-used first) with automatic failover and
cooldown on 401/403/429/5xx/timeout, so no single API carries all the
pressure. The dashboard Doctor panel lists each provider's name, model
and health — never keys. With zero keys, deterministic mode is fully
capable.

**Install failures are evidence-first:** when a step fails, the Doctor
reads that step's own log file, kernel OOM lines and a resource snapshot
before classifying. npm peer-dependency, cache-corruption, registry,
lockfile-mismatch, native-build-tool, Node-version, OOM and disk errors
are repaired in-run with approved install modes and the same step is
retried with a fresh resume budget — no manual retry instruction.

## GitHub rate limits never block deployment

Public-repository validation, default-branch and branch/commit lookup use
`git ls-remote` (the same transport as the clone), which has no REST API
quota. The GitHub REST API is optional enrichment only (description,
stars, language), cached for an hour with ETag conditional requests; if
it is rate-limited (HTTP 403/429), those details degrade and deployment
proceeds via git, with the exact quota-reset countdown shown. If an API
call is ever truly required, the dashboard waits out the reset and
retries automatically — a deployment never sits stuck at Queued.

`GITHUB_TOKEN` is optional: it enables **private** repositories and
raises the REST limit to 5,000/hour. Create a fine-grained read-only
token in one screen: GitHub → Settings → Developer settings →
Fine-grained tokens → Generate new token → repository access: the repos
you deploy → permissions: Contents = Read-only, Metadata = Read-only →
Generate. Paste it only at the hidden `start.ps1` / `start.sh` prompt
(Enter skips) or into local `.env` — never chat or GitHub. It is never
logged or displayed.

## Deploy an application

1. Paste a GitHub repository URL and validate it.
2. Select the **branch** and the **target server**, review the deployment
   summary, and confirm it. Only that selected repository, branch and
   server will ever be deployed — nothing deploys from history
   automatically. If the same project already exists on that server,
   you explicitly choose redeploy or cancel.
3. LaunchForge detects framework, runtime, package manager, build/start
   commands, port, services, and required environment variables.
4. Review the plan, fill in required environment values, approve, deploy.
5. Watch live step events, health checks, and the final live URL.

**Deployed projects** (Servers page) lists only projects whose latest
deployment succeeded on a currently connected server, and shows the
green live link only after a fresh health probe verifies it. Failed,
blocked or stale attempts appear separately under **Deployment
history** with their reason and no live link; history entries can be
deleted or cleared in bulk (live projects are never touched).

Generated deployment files are created only when missing; existing user files
are never overwritten.

### AI Doctor auto-fix during deployment

Before anything is transferred, LaunchForge scans the server against the
plan's requirements. If a required system tool is missing — pip,
python3-venv, npm, tar, curl, CA certificates, systemd, caddy/nginx or
another system tool the start command needs, or a runtime older
than the project declared — the AI Doctor installs it automatically over
the existing SSH session (distribution packages, one bounded attempt set,
then a re-scan) and the deployment continues in the same run. You will see
"AI Doctor fixing server…" in the capability stage and the fix recorded in
the transparency log. No reconnect or bootstrap re-run is needed: the fix
uses the root/passwordless-sudo access bootstrap already set up.

The same rule applies at preflight validation, after the project is
transferred: dependency resolution runs inside an isolated virtualenv
(never the PEP 668 externally-managed system Python, and never with
`--break-system-packages`), and if the server environment still blocks a
check — missing venv, package-index network, permissions — the AI Doctor
repairs the environment and retries preflight automatically (bounded)
instead of reporting "your project has errors". Only genuine dependency
conflicts in your manifests are reported as project errors.

Step failures are handled the same way, under a strict command policy
(`app/command_policy.py`): the AI Doctor classifies the failure and may only
select an approved remediation ID with typed parameters — it can never
supply shell text or run any other command on the server. Known
infrastructure causes (missing system tool such as caddy, disk full, memory
pressure, package-manager lock, transient network, permissions, broken
release pointer) are fixed from the fixed command library and the step is
retried in the same run (bounded, audited in the transparency log).
User-code causes (dependency conflicts, syntax errors, unknown executables,
a port held by an unknown process) stop with the exact action needed;
LaunchForge never kills unknown processes and never mutates user code.
Caddy installs from distribution packages, falling back to the official
Caddy apt repository; if caddy still cannot be installed, a static site is
served with python3's http.server on the same port instead of failing.

Health verification adapts to the application, never the other way round:
any HTTP answer proves the service is alive. If the configured health
path returns 404/405, LaunchForge auto-discovers the health endpoint
from approved candidates (the route detected in your repository,
framework defaults, `/health`, `/api/health`, `/healthz`, `/ready`,
`/docs`, `/openapi.json`, `/index.html`, `/`), saves the discovered path
for future deploys, and continues in the same run. An app with no health
route at all still deploys with a warning — you are never told to add a
route or edit the plan. Only a dead/crash-looping service, connection
refused, or persistent 5xx fails health verification.

The AI Deployment Doctor service starts automatically with `start.ps1` /
`./start.sh` when Node.js 18+ is available (built if needed, health-checked,
stopped cleanly with the API). Without Node, LaunchForge still runs and the
deterministic Python remediation above continues; the dashboard shows the
precise reason the Doctor is unavailable and the one-step fix.

Retries reuse the transferred project. When a transfer completes, LaunchForge
writes a completion marker (`.launchforge-manifest.json`) into the release
directory recording the payload's content fingerprint. If a later stage
fails and you retry the same project, the transfer stage verifies that
marker against the files on the server and reuses the release already there
— "Project already on server — reusing the transferred release, skipping
transfer" — jumping straight to preflight. Changed code (or changed
generated artifacts) has a different fingerprint and transfers normally; an
interrupted transfer has no marker and is never reused.

Provisioning is retry-safe: the per-application system user/group uses a
shortened identity when the repository name is long (Linux usernames are
capped at 32 characters), existing identities/directories are reused, a
port already bound by the application's own running service is reused, and
step failures report the actual error line instead of a bare exit code.

The systemd unit always runs the concrete release directory being deployed,
never the `current` symlink: that pointer is only repointed after the health
check passes, so it does not exist on a first deployment and still points at
the previous release on a redeploy. A missing or dangling `current` pointer
is repaired automatically during unit install, and every generated plan is
checked for consistency before execution — no step may assume a path that
no earlier step creates.

What still stops a deployment, with a clear explanation: insufficient RAM
or disk, an unsupported CPU architecture, a missing GPU, a published port
already in use by another process, and errors in your own application code.
LaunchForge never edits your code to make a deployment pass.

## Architecture

| Part | Technology | Purpose |
| --- | --- | --- |
| Dashboard + API | Python, FastAPI, static HTML/CSS/JS | Servers, repositories, plans, deployments, events |
| Provider detection | ASN/ISP lookup (`app/provider_detection.py`) | Auto-detects the hosting provider from any server IP; generic-VPS fallback |
| Deployment engine | Python, Paramiko SSH, systemd, Caddy | Native execution on the VPS, health checks, rollback |
| Queue | Redis (in-memory fallback locally) | Deployment jobs |
| Database | SQLite locally, PostgreSQL via `DATABASE_URL` | Servers, jobs, plans, runs, events |
| AI Deployment Doctor | TypeScript service | Bounded diagnosis, policy gate, remediation, audit trail |
| AI providers | Groq (analysis), Kimi (doctor) | Only for ambiguous/unknown cases |

## Configuration

Copy `.env.example` to `.env` for manual setup. Key variables:

| Variable | Purpose |
| --- | --- |
| `VAULT_MASTER_KEY` | Encrypts stored SSH private keys (required) |
| `ADMIN_TOKEN` | Protects dashboard/API routes when set |
| `DOCTOR_SHARED_TOKEN` | Authenticates API to Doctor calls |
| `PUBLIC_API_BASE_URL` | External HTTPS URL the VPS uses to reach LaunchForge |
| `TUNNEL_AUTO_START` | Start the public tunnel automatically (local use) |
| `TUNNEL_ATTEMPT_TIMEOUT_SECONDS` | Per-provider tunnel timeout before falling back (default 15) |
| `TUNNEL_HEALTH_CHECK_TIMEOUT_SECONDS` / `TUNNEL_HEALTH_CHECK_ATTEMPTS` | Public-side tunnel verification before issuing a bootstrap command |
| `TUNNEL_HEALTH_CHECK_INTERVAL_SECONDS` / `TUNNEL_HEALTH_MONITOR_ENABLED` | Background tunnel monitor while a server awaits bootstrap |
| `DATABASE_URL` | SQLite by default; PostgreSQL for production |
| `REDIS_URL` | Job queue; empty selects the in-memory queue |
| `GROQ_API_KEY` | Optional AI repository analysis |
| `KIMI_API_KEY` | Optional AI Doctor diagnosis |
| `DOCTOR_URL` | AI Deployment Doctor service URL |
| `ALLOW_LOCAL_BOOTSTRAP_BASE_URL` | Test-only: allow a loopback `http://127.0.0.1` bootstrap callback. Never enable for a real VPS (default `false`) |

Never commit `.env`, private keys, or tokens.

## Tests

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
$env:VAULT_MASTER_KEY = python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
python -m pytest tests -q

Set-Location ai-deployment-doctor
npm install
npm test
```

## Current status and limitations

- Native deployment path is the supported release path.
- Docker deployment backend is retained but disabled in the UI (Coming Soon).
- The full native pipeline (bootstrap → capability scan/remediation →
  transfer → systemd → health check → Caddy HTTPS proxy → redeploy →
  rollback) is verified end to end against a real local target (real
  sshd/systemd/Caddy, curl-verified); see `TEST_REPORT.md`. A public VPS
  with a real domain is still the final check for public DNS/ACME.
- Rollback: activation records the previous health-verified release;
  `POST /api/deployment-jobs/{id}/doctor/rollback` restores it (unit
  reinstall, restart, health check, then pointer swap) and is reversible.
  With no previous release recorded it refuses instead of guessing.
- For multi-user production hosting, add user accounts/organisations and run
  PostgreSQL + Redis; the current admin token is single-operator protection.

## Frontend (production UI)

The static UI (`app/static/`, no CDN or external assets, works offline)
provides: an admin-token **login screen** (LaunchForge has no user
accounts — the single `ADMIN_TOKEN` is validated against
`GET /api/servers`, stored only in the browser, and cleared on logout;
an optional display name is kept locally for the greeting), a
**dashboard** whose server/job/plan/tunnel values come from the
DB-backed APIs, a **five-step deploy wizard** (Repository → Analysis &
plan → Environment → Approve → Deploy/Live) with an animated stepper,
a redesigned **Servers** page with provider auto-detection, and an
in-app **Documentation** section. Palette: obsidian, acid lime,
cyan-teal and forge violet; the Deploy card uses an orbital conic
border with layered glass sweep (no tilt), and
`prefers-reduced-motion` is honoured throughout.
