# LaunchForge Test Report

Date: 2026-12-26. Environment: Linux VM, Python 3.12, Node 24. No Docker, no
real VPS available in this environment (see "Not verified" below).

## Summary

| Area | Command / method | Result |
| --- | --- | --- |
| Python backend (38 modules in `app/`, `docker/worker.py`) | `python -m compileall app tests docker` | ✅ all compile |
| Python test suite | `python -m pytest tests -q` | ✅ **308 passed**, 0 failed (2026-12-26 final) |
| AI Deployment Doctor (TypeScript) | `npm test` (tsc build + node test runner) | ✅ **76 passed**, 0 failed (2026-12-26 final) |
| Frontend JS (`app/static/app.js`, `app/static/fx.js`) | `node --check` | ✅ syntax valid |
| Frontend HTML/JS wiring | ID cross-check script (113 HTML IDs vs 108 JS `#id` selectors) | ✅ no missing IDs |
| Start script (Linux/macOS) | `bash -n start.sh` | ✅ syntax valid |
| Start script (Windows) | Manual review of `start.ps1` | ✅ reviewed; cannot execute PowerShell here |
| Live API smoke | uvicorn + curl (below) | ✅ |
| Live provider detection | Real lookup of `8.222.236.12` | ✅ Alibaba Cloud, Singapore, AS45102 |
| Docker Compose / Dockerfiles | Static review only | ⚠️ Docker not installed here |
| Real native E2E deployment | Real sshd/systemd/Caddy target, API-driven (final section) | ✅ static + Python + Node live, redeploy + rollback curl-verified |

## Python modules covered

All 38 modules in `app/` compile and are exercised by the suite where they
contain logic: `main`, `config`, `database`, `models`, `security`, `services`,
`github`, `capability_scanner`, `deployment_artifacts`, `deployment_models`,
`deployment_planner`, `deployment_queue`, `deployment_resources`,
`deployment_strategy`, `deployment_validation`, `doctor_control`,
`doctor_evidence`, `doctor_tools`, `ai_doctor_bridge`, `env_schema`,
`env_store`, `environment_stage`, `execution_models`, `execution_pipeline`,
`execution_transport`, `install_progress`, `project_transfer`,
`project_validation`, `provider_adapter`, `provider_detection` (new),
`repository_analysis`, `runtime_matrix`, `runtime_provisioning`,
`runtime_requirements`, `step_runner`, `transparency`, `tunnels`, plus
`docker/worker.py`.

Test files: `test_admin_auth`, `test_analysis_token_budget`,
`test_deploy_upgrade`, `test_doctor_failure_evidence`, `test_doctor_output`,
`test_doctor_tools`, `test_env_chain`, `test_env_e2e`, `test_env_label`,
`test_execution_phase`, `test_execution_safety`, `test_github_metadata`,
`test_mixed_runtime`, `test_multiapp_and_runtime_matrix`,
`test_provider_adapter`, `test_provider_detection` (new, 40 tests),
`test_repository_analysis_frameworks`, `test_service_identity`,
`test_static_deployment`.

Provider detection tests mock all network access and cover: ASN mapping for
AWS, Google Cloud, Azure, Oracle Cloud, Alibaba Cloud, Hetzner, DigitalOcean,
Vultr, Linode/Akamai, OVHcloud, Contabo, Hostinger; org/ISP text mapping;
hostname resolution; private IP → generic VPS; invalid host → generic;
ipwho.is and PTR/RDAP fallbacks; total API failure → generic; result caching;
detect endpoint auth (401 without admin token) and response shape; server
creation without a provider auto-detecting and storing the provider.

## AI Deployment Doctor

19 TypeScript source files (`audit/`, `budget/`, `context/`, `diagnosis/`,
`doctor/`, `integration/`, `knowledge-base/`, `ownership/`, `policy/`,
`remediation/`, `index.ts`, `types.ts`) build cleanly with `tsc`; 67 tests in
3 test files pass. Live smoke: `GET /health` → `{"status":"ok"}`; job
submission without the shared token → 401.

## Frontend

- Provider `<select>` removed; typing/pasting a host IP debounces 600 ms and
  calls `POST /api/servers/detect-provider`, showing an animated scanning
  state, then the detected provider/location/ASN, or "Generic VPS — connects
  via bootstrap command" for unknown/private IPs. Detection never blocks
  adding a server; the create request sends no provider field.
- Full cinematic redesign (original code, no external assets/CDN, works
  offline): layered canvas particle/orbital scene, pointer-reactive gradient,
  3D tilt glass cards, animated pipeline visualization, scroll reveals,
  `prefers-reduced-motion` support, responsive layout.
- Native deployment remains first and "Recommended"; Docker remains disabled
  with "Coming Soon" (including the strategy-edit path).
- All pre-existing element IDs/hooks preserved except the removed
  `srv-provider`/`provider-info`; ID cross-check passes with zero missing.
- No headless browser in this environment, so no screenshot was captured;
  visual confirmation in a real browser is still recommended.

## Live API smoke (temporary DB, generated secrets)

- `GET /` dashboard → 200; `GET /static/fx.js` → 200.
- `GET /api/health` → `{"status":"ok"}`.
- `GET /api/servers` without admin token → 401.
- `POST /api/servers/detect-provider {"host":"8.222.236.12"}` →
  `alibaba_cloud`, "Alibaba Cloud", Singapore, AS45102, high confidence
  (live ip-api.com lookup).
- `POST /api/servers/detect-provider {"host":"192.168.1.50"}` → generic
  `byo_vps`, no network lookup for private IPs.
- Detect endpoint without admin token → 401.
- `POST /api/servers {"host":"8.222.236.12","ssh_port":22}` (no provider
  field) → server created as "Alibaba Cloud server",
  `resolved_provider=alibaba_cloud`, `provider_status=DETECTED`,
  `AWAITING_BOOTSTRAP`, with a generated bootstrap command. (A placeholder
  `PUBLIC_API_BASE_URL` was used for this smoke test only; no real server was
  contacted.)

## Not verified (honest limits)

- **Real one-click deployment to a VPS** — no test server IP is available
  yet. Bootstrap execution, systemd/Caddy setup, health check, live URL, and
  rollback on a real machine remain unverified until a server is provided.
- **Docker Compose stack and Dockerfiles** — Docker is not installed in this
  environment; files were reviewed statically only. Docker deployment
  backend code was not changed, per requirements; the UI shows it as
  Coming Soon.
- **Windows `start.ps1` execution** — reviewed, not run (no PowerShell here).
- **Browser rendering** — no headless browser available for a screenshot.

## Secrets hygiene

No `.env` in the repository tree; `.gitignore` covers `.env`, `node_modules/`,
`__pycache__/`, and `data/`. Smoke tests used generated throwaway secrets in
a temporary database outside the repo.

## Tunnel fallback fix (2026-12-26)

User report: entering a Linode IP auto-detected correctly, but Connect hung
on "Connecting…" and `POST /api/tunnel` returned 502 (Pinggy unreachable).

- Root cause: Pinggy was the only tunnel provider, with a 45s+ timeout, and
  the frontend fetch had no timeout, so a blocked provider looked like an
  infinite hang.
- Fix: multi-provider fallback (Pinggy → localhost.run → Cloudflare quick
  tunnel / localtunnel when installed), 15s per attempt, structured 502
  listing every attempt; frontend `fetchWithTimeout` on connect/reconnect/
  polling paths with clear error toasts and button reset; server
  create/reconnect auto-start the tunnel if needed.
- New `tests/test_tunnels.py` (9 tests, mocked subprocess): fallback on
  Pinggy failure, all-fail error, URL parsing per provider (including
  rejecting localhost.run's admin URL, a bug caught in live testing),
  timeout/early-exit cleanup, provider order/skips.
- Full suite: **195 passed** (186 previous + 9 new).
- Live verification in this environment (Pinggy is blocked here, as on the
  user's PC): API auto-started the tunnel, Pinggy failed, localhost.run
  succeeded (`https://e37a59acc08fd5.app.lhr.life`), `POST /api/tunnel`
  returned `{public_url, provider: "localhost.run"}`, `GET /api/health`
  through the tunnel returned 200, and reconnecting the user's Linode
  server entry generated a bootstrap command pointing at the live tunnel.
- Still unverified: bootstrap execution and deployment on the real Linode
  (waiting on the user running the bootstrap command), Windows `start.ps1`
  execution, Docker Compose runtime.

## Capability auto-remediation (2026-12-26)

User report: connection to his Linode succeeded, deployment blocked at the
capability scan — "pip available: needs installed, found not reported".
Instruction: the AI must fix every error in the way of deployment.

- Root cause: the scan treated a missing installable tool as a hard block,
  even though runtime provisioning later in the pipeline installs exactly
  those packages. Fresh Ubuntu images ship python3 without pip/venv.
- Fix (`app/capability_remediation.py` + scanner/pipeline wiring): checks
  that are missing installable tools are marked `auto_fixable`; the Doctor
  installs fixed distribution package sets (pip+venv+build tools, npm, tar,
  curl, ca-certificates, systemd; runtime version upgrades via existing
  provisioning; deployment-directory permissions) over the existing SSH
  session — root or passwordless sudo, already enforced by the transport,
  so no bootstrap/sudoers change and no reconnect needed. Bounded: max 2
  rounds, 900s install timeout, re-scan after each round, deployment
  continues in the same run. RAM/disk/arch/GPU/occupied-port/user-code
  failures still block with explanations; an unknown process is never
  killed to free a port.
- Next-blocker audit: python_venv + CA-bundle capability checks added;
  Python runtime verification now requires pip+venv so provisioning repairs
  them even if the scan passed; PEP 668 does not apply inside the release
  venv; ufw-active servers get the app/proxy ports opened during resource
  provisioning. Caddy is not force-installed (proxy domain is local by
  design; app serves on its host port).
- Frontend: capability stage shows "AI Doctor fixing server…" / "Fixed —
  re-scanning"; remediation events added to the SSE subscription.
- New `tests/test_capability_remediation.py` (10 tests, mocked SSH/apt):
  pip-missing → install → re-scan pass; install failure → blocked with
  reason after exactly 2 attempts; RAM/occupied-port → block with zero
  installs; mixed fixable+hardware; healthy server installs nothing; scan
  stays read-only (preflight unchanged).
- Full suite: **205 passed** (195 previous + 10 new). `node --check` clean.
  Simulated fresh-Linode run: pip+venv auto-fixed in one install round,
  scan passed; generated install command passes `bash -n`.
- Still unverified: the real deployment on the user's Linode from his PC
  instance (his bootstrap key; this environment must not deploy to it).
  Next step is his Retry deployment after pulling this commit.

## Preflight PEP 668 fix (2026-12-26)

- Real failure on the user's Linode (Ubuntu 24.04): capability scan passed
  (pip auto-installed), project transferred (23 files), then preflight
  blocked as "The transferred project has errors ... Dependency resolution:
  pip could not resolve the declared dependencies. error:
  externally-managed-environment". Root cause: preflight ran
  `python3 -m pip install --dry-run` against the PEP 668 system Python.
- Fix: preflight dependency resolution now runs inside a throwaway
  virtualenv (`mktemp -d` + `python3 -m venv` + venv pip `--dry-run`,
  trap-cleaned); `--break-system-packages` is never used. Validation checks
  carry a `category` (project | infrastructure); environment failures
  (externally-managed, venv/ensurepip missing, package-index network,
  permissions, missing interpreters) route to AI Doctor repair
  (`repair_validation_environment`: fixed python3-venv/pip/npm/Go package
  sets) + bounded preflight retry (max 2 rounds) in the pipeline, and block
  as "server environment needs attention" only if repair+retry still fail.
  Genuine resolver conflicts (ResolutionImpossible, no matching
  distribution with the index reachable, lockfile out of sync) remain
  project errors. Same classification applied to node syntax/deps,
  TypeScript (tsc not installed yet at preflight now defers to build
  instead of failing the project), and Go vet. Frontend blocked-title and
  stage text reflect infrastructure vs project; remediation events added
  to the SSE subscription.
- New `tests/test_preflight_pep668.py` (8 tests, mocked SSH): venv command
  shape (never system pip, no --break-system-packages), externally-managed
  and venv-creation failures classify infrastructure, resolver conflict
  classifies project, network failure wins over "no matching
  distribution", repair installs venv tooling, unknown check is a no-op,
  infra -> repair -> preflight passes. Generated command verified with
  `bash -n` and a real local venv dry-run (exit 0).
- Full suite: **213 passed** (205 previous + 8 new). `node --check` clean.
- Still unverified: the real deployment continuing on the user's Linode
  from his PC instance (his bootstrap key). Next step is his Retry
  deployment after pulling this commit; success = preflight passes and
  Build & step execution starts.

## Transfer reuse on retry (2026-12-26)

- User request: if the project was already transferred and a later stage
  failed, retrying must reuse the release on the server instead of
  transferring the same project again.
- Implementation (`app/project_transfer.py`): the payload is
  content-fingerprinted (SHA-256 over sorted path + size + per-file hash,
  repository files + generated artifacts). After a transfer unpacks and is
  verified, `.launchforge-manifest.json` is written into the release
  directory (fingerprint, artifacts fingerprint, commit, counts, full
  manifest, completed-at). The marker is deleted before any re-unpack and
  only rewritten after success, so an interrupted transfer never looks
  complete. On a later run, a marker matching the planned commit +
  artifacts fingerprint (fast path, no re-fetch) or the recomputed payload
  fingerprint is verified on the server (every manifest file present with
  recorded size, via a base64 python3 check with file-count fallback) and
  reused: `transfer.reused` event, stage text "Already on server — reusing
  N files, transfer skipped", `TransferReport.reused/fingerprint` set.
  Changed code/artifacts, missing/corrupt marker, or damaged release
  re-transfer; a reuse-check SSH failure falls back to normal transfer
  with a warning, never blocks.
- Legacy adoption: a release transferred before markers existed is adopted
  when every payload file already on the server hashes to the exact
  fingerprint (expected manifest uploaded, sha256 verified server-side,
  marker then written) — so the user's already-transferred release is
  reused on his very next retry. A partial/interrupted release fails the
  hash check and re-transfers.
- New `tests/test_transfer_reuse.py` (11 tests, fake SSH session simulating
  the remote filesystem with real tar unpack): first transfer writes
  marker; retry reuses with no second archive upload and no re-fetch;
  changed code and changed artifact re-transfer; missing/corrupt marker
  with complete files adopted; interrupted (incomplete) and damaged
  releases re-transfer; reuse-check SSH failure never blocks;
  fingerprint is content-addressed.
- Full suite: **224 passed** (213 previous + 11 new). `node --check` clean.
- Still unverified: reuse against the real Linode from the user's PC
  instance. Success = transfer stage shows reuse and jumps straight to
  preflight.

## PROVISION_RESOURCES exit-code-6 fix (2026-12-26)

- Real failure on the user's Linode: capability 15/15, transfer and
  preflight passed, execution failed at "Provision assigned resources"
  with generic "The step exited with code 6." Root cause: repo
  abdul-moiz-608-testing-repo yields service name
  launchforge-abdul-moiz-608-testing-repo (39 chars); Linux system
  usernames cap at 32, so groupadd/useradd failed (useradd exit 6 =
  group does not exist).
- Fix: `system_identity()` derives a deterministic <=32-char system
  user/group (hash suffix on truncation, no collisions); recorded as
  `service_user` in resource assignment; generated systemd unit uses it
  for User=/Group=; provisioning creates/verifies that identity; unit
  install rewrites User=/Group= in already-generated units so existing
  plans heal on retry without re-planning.
- Provisioning is idempotent/self-healing with named failures: existing
  group/user/directories reused, ownership repaired, ufw absent/inactive
  never fails, a host port bound by this application's own running
  service is reused (service restarts later in the plan), a port bound by
  another process blocks with that specific reason (unknown processes are
  never killed). Service start now restarts an already-running service so
  redeploys converge to the new release instead of leaving old code up.
- Step failure reporting: note now surfaces the failing command's last
  stderr/stdout line ("Provision assigned resources failed (exit code 6):
  useradd: group ... does not exist") and actionable reasons cover
  identity/port causes; no bare exit-code messages.
- New `tests/test_provision_resources.py` (8 tests): identity length/
  determinism/collision, assignment records service_user, provision
  command uses short identity + idempotent guards + specific errors +
  own-service port reuse + valid shell, old-plan derivation, unit
  User=/Group= rewrite, service restart, failure note/reason content.
- Full suite: **232 passed** (224 previous + 8 new).
- Still unverified: the real deployment continuing on the user's Linode.
  Success on retry = transfer reused, provisioning passes, build/service/
  health steps run, app answers on the host port.

## Install service unit WorkingDirectory / current pointer (2026-12-26)

- Real failure on the user's Linode: provision, runtime and dependencies
  finished, then `Install service unit failed (exit code 1):
  LAUNCHFORGE_WORKDIR_MISSING: WorkingDirectory
  '/opt/launchforge/abdul-moiz-608-testing-repo/current' does not exist.`
- Root cause: the generated systemd unit referenced the `current` symlink
  in WorkingDirectory (and launcher ExecStart), but ACTIVATE_RELEASE only
  creates/repoints `current` after install, start and health check. First
  deployments have no `current`; redeploys would have run the old release.
- Fix: the unit pins the concrete release directory; `current` remains the
  promotion/bookkeeping pointer updated after health passes. The install
  step normalizes pre-fix units on a temp copy (WorkingDirectory/ExecStart
  pinned to the release, User/Group to the provisioned identity; the
  user's file in the release is never mutated), repairs a missing/dangling
  `current` pointer with an "AI Doctor: current release pointer missing —
  repaired" event, leaves a pointer at the previous release until
  activation, and fails specifically with LAUNCHFORGE_RELEASE_MISSING if
  the release directory itself is gone — the pipeline then force
  re-transfers once (bypassing reuse) and re-runs the steps once.
- Same-class fixes found by executing the generated install command:
  optional `EnvironmentFile=-` detection was broken (`grep -c '^-'` never
  matches `EnvironmentFile=-...` and silently aborted the step; the env
  file is generated after unit install, so first deploys would fail next),
  and ExecStart validation demanded +x on scripts run via `/bin/sh`.
  ACTIVATE_RELEASE moves a pre-existing real directory at the pointer
  path aside once instead of failing the rename.
- Prevention: new `app/plan_consistency.py` validates every generated
  plan before execution (step ordering/dependencies, unit paths reference
  paths earlier steps create, env file location, <=32-char identity,
  resource path coherence) and fails at planning time; the pipeline audits
  pre-existing plans and warns in the transparency log while the step
  runner self-heals them.
- New `tests/test_workdir_current_pointer.py` (7 tests) executes the real
  generated install command against a temp filesystem: missing pointer
  repaired + unit normalized, dangling pointer repaired, pointer at old
  release preserved until activation while unit runs new release, missing
  release specific error, generated unit pins concrete release, plan
  consistency rejects current-pointer units, native step-order invariants.
- Full suite: **239 passed** (232 previous + 7 new).
- Still unverified: the real deployment continuing on the user's Linode.
  Success on retry = transfer reused, dependencies fast/cached, unit
  installs, service starts, health check passes, app live on host port.

## Caddy executable failure + Doctor unavailable + strict policy (2026-12-26)

- Root cause (caddy): a static site's generated start command is
  `caddy file-server`, but caddy was not a capability requirement, so it was
  discovered missing only at INSTALL_SERVICE_UNIT, with a wrong
  `pip install caddy` suggestion. Now executables named by the start
  command / generated unit are capability checks (`tool_caddy`, nginx, git,
  php, ...) marked auto-fixable; the Doctor installs them from distribution
  packages, caddy falling back to the official Caddy apt repository
  (cloudsmith). Last resort for a static site: the unit is normalized to
  python3 http.server on the same port. The pip suggestion is gone.
- Doctor unavailable: start.ps1/start.sh now build (if needed) and start the
  TypeScript Doctor alongside the API when Node 18+ exists, health-wait,
  clean shutdown (bash trap fixed so TERM actually stops both), older .env
  files repaired with DOCTOR_URL/DOCTOR_SHARED_TOKEN. Without Node the API
  still runs, deterministic Python remediation continues, and the dashboard
  shows the precise reason + one-step fix (connection refused / token
  mismatch / timeout distinguished in ai_doctor_bridge).
- Strict policy (`app/command_policy.py`): remediation = allowlisted ID +
  typed parameters only. Payloads containing command/shell fields, unknown
  IDs, shell metacharacters, user-owned failures, or confidence < 0.80 for
  mutating fixes are rejected before anything runs. Every execution is
  audit-logged (ID, params, classification, confidence, result) in the
  transparency log. doctor_control no longer kills unknown processes
  (RELEASE_STALE_PORT / REMOVE_STALE_PROCESS refuse by policy).
- Step-level Doctor loop: any step failure is classified (missing tool,
  disk full, OOM -> swap, pkg lock / transient network -> wait, permissions,
  broken pointer, proxy/service restart) and, for infrastructure causes,
  fixed from the fixed library and retried in the same run (max 2 rounds,
  each remediation once). User-code causes stop with the exact user action.
- New tests/test_command_policy_caddy.py (11 tests): caddy capability +
  auto-install + re-scan, official-repo fallback template, step failure ->
  install -> retry succeeds with audit event, arbitrary-command / unknown-ID
  / metacharacter / user-owned / low-confidence rejection, every registry
  entry renders only from its template, classification taxonomy.
- Full suite: **250 passed** (239 + 11). Doctor TS: **67 passed**.
  Live: ./start.sh brought up Doctor (:8010/health ok) + API (:8000 ok),
  TERM shut both down cleanly. start.ps1 not executed (no PowerShell here).
- Still unverified: the real deployment continuing on the user's Linode
  (his PC holds the bootstrap key). Success on retry = Doctor card no
  longer UNAVAILABLE, caddy auto-installs (or static fallback serves), unit
  installs, service starts, health passes, app live on host port.

## start.ps1 .env lock crash fix (2026-12-26)
- User crash: Add-Content could not access .env (locked by another
  process) while repairing missing DOCTOR_URL, raw PowerShell stack trace.
- Fix: start.ps1 reads .env once, computes all missing Doctor keys, and
  writes once via FileStream with FileShare.ReadWrite + 10 retries; if
  still locked it warns in plain language and continues for the session
  (DOCTOR_URL default matches app/config.py; URL+token passed via session
  environment so API and Doctor agree). Port 8000 in use is detected up
  front with a clear "already running, Ctrl+C the old terminal" message;
  nothing is killed. pip install is now quiet (-q) with a status line.
- start.sh: same single-append .env repair with warn-and-continue,
  port-8000 already-running check, quiet pip.
- Verified: bash -n start.sh; port-in-use simulation prints the friendly
  message and exits 1 before pip; .env repair snippet adds missing
  DOCTOR_URL/DOCTOR_SHARED_TOKEN in one append and exports them.
  Full suite: **250 passed**. No PowerShell in this VM, so start.ps1
  execution remains unverified here (meticulous PS 5.1-compatible review).

## Real end-to-end native deployments (2026-12-26)

The full pipeline was exercised against a **real local target**: a real
`sshd` (key auth, port 2222), real systemd, real Caddy, a fresh LaunchForge
instance (fresh SQLite DB, generated secrets, deterministic Doctor, no LLM
key), server added through the real API (provider auto-detected
`byo_vps`), the real bootstrap command run as root, server `READY`,
heartbeat verified. Every deployment below went through analysis → plan →
approval → capability scan/remediation → transfer → validation → systemd
unit → health check → Caddy proxy → activation, and was curl-verified.

Disclosed shims (everything downstream of these was real):

1. Bootstrap installs `docker.io` when Docker is absent; a PATH-only
   `docker --version` shim was present only while running bootstrap so the
   native E2E would not install a Docker engine. Docker backend untouched.
2. The pipeline accepts GitHub repository URLs; three tiny local sample
   repos were mapped onto `https://github.com/launchforge-e2e/...` URLs via
   git `url.<file://...>.insteadOf` rewrites. Pipeline code unchanged;
   repository metadata was supplied inline, the browser's normal API path.
3. Bootstrap callback used `http://127.0.0.1:18000` via the new test-only
   `ALLOW_LOCAL_BOOTSTRAP_BASE_URL=true` gate (loopback HTTP only, default
   off; non-loopback HTTP still rejected, external HTTPS unchanged).
4. Proxy hostnames are `*.apps.local` with Caddy's internal CA, verified
   with `--resolve ...:443:127.0.0.1`. Public DNS/ACME not exercised.

Results (all HTTP 200 with the expected body, direct port and via Caddy
HTTPS proxy):

| App | Direct | Proxy | Notes |
| --- | --- | --- | --- |
| Static site (caddy file-server) | `:30173` ✅ | ✅ | caddy auto-installed by capability remediation |
| Python FastAPI/uvicorn (venv) | `:30118` ✅ v1 → v2 | ✅ | redeploy + rollback below |
| Node HTTP app (npm) | `:30415` ✅ | ✅ | npm repaired without downgrading Node 24 |

- Transfer reuse proven on retries (static 4 files, Python 7 files, Node
  6 files already delivered; no re-transfer).
- Redeploy: Python v2 deployed over running v1 (new release, service
  restart, curl `... OK v2`); activation recorded v1 as previous
  known-good. Rollback via `POST /api/deployment-jobs/{id}/doctor/rollback`
  restored v1 (curl `... OK v1`, health-checked before pointer swap) and
  a second rollback rolled forward to v2 — rollback is reversible. With no
  recorded previous release it refuses honestly.
- Test counts at the end: Python **308 passed**, Doctor **76 passed**.

### Failures found by E2E and fixed at root cause (each with regression tests)

1. Bootstrap handshake 422: multiline `systemctl is-active` output broke
   facts JSON → single-line sanitization + numeric validation + curl
   timeouts (`tests/test_bootstrap_facts.py`).
2. Unbounded `apt-get update` hung for minutes → install from existing
   lists first, one bounded update retry, Acquire timeouts, whole update
   wrapped in `timeout 240`; curl timeouts in provisioning paths.
3. Capability failure count included remediation notes → counts blocking
   FAIL checks only.
4. systemd 200/CHDIR: deployment-tree ancestors were `750 root:root`
   (umask 027) → provisioning and Doctor repair chmod 755 every ancestor
   (`tests/test_traversal_permissions.py`).
5. Embedded `$PORT` not expanded by systemd → generated commands use
   `${PORT}`; unit installer normalizes `$PORT` → `${PORT}`, pins the
   resolved executable (venv tools) over `/usr/bin/env <bin>`, appends
   host/port/bind where missing (`tests/test_execstart_normalization.py`).
   Doctor classifies the unexpanded-port signature correctly.
6. Proxy never attached: native artifacts lacked the Caddyfile and the
   distro Caddyfile did not import `conf.d/*.caddy` → Caddyfile is a
   required native artifact; attach/repair creates `conf.d` + log dir,
   adds the import once, validates the whole config before reload.
7. Detached installer launcher held the SSH pipe (`a && b &` backgrounds
   the whole list) → brace-group backgrounding; launcher timeout probes
   the sentinel instead of orphaning work (`tests/test_detached_launch.py`).
8. Node provisioning would downgrade Node 24 → 18 to restore npm, and
   `package.json` without a lockfile hid the npm requirement → npm
   defaults from `package.json`, capability remediation routes npm to
   Node provisioning, provisioning repairs npm at the current major from
   already-configured repositories first (NodeSource only if still
   missing).
9. Redeploy of a healthy app was blocked by its own service holding the
   assigned port → capability probe checks the plan's service state; own
   running service passes, foreign listener still blocks
   (`tests/test_capability_port_own_service.py`).
10. Fresh venv was `750 root:root` (deps install as root after
    provisioning chown) → 203/EXEC for the service user → dependency
    step hands `.venv`/`node_modules`/`vendor`/`.bundle` to the service
    user; `REPAIR_LAUNCHER` also fixes venv traversal.
11. Heartbeat cron installed but cron daemon stopped → server flipped
    DISCONNECTED and deployments were refused → bootstrap best-effort
    `systemctl enable --now cron|crond` and sends one heartbeat
    immediately.
12. Rollback was unimplemented (honest refusal) → implemented as above
    (`tests/test_rollback.py`, shell-level with stubbed systemctl/curl).
13. Test suite depended on the workspace `.env` `VAULT_MASTER_KEY`
    validity (4 Fernet failures) → `tests/conftest.py` forces a hermetic
    environment (generated Fernet key, temp DB, cleared tokens) before
    app imports.

### Audit remainder (all 41 `app/*.py` skimmed)

Fixed: Windows `taskkill` subprocesses in `tunnels.py` now have timeouts
(and the post-taskkill wait cannot raise); `project_transfer` git timeouts
surface as a clear `TransferError` instead of a raw `TimeoutExpired`.
Accepted with rationale: all `urlopen` calls already carry timeouts; the
`while True` loops are queue workers or deadline/stall/cancel-bounded
pollers; the 55 `except Exception` sites log, roll back, redact, or
degrade intentionally (diagnostics/evidence paths) rather than swallowing
deployment failures; `datetime.utcnow()` deprecation warnings remain
(cosmetic, tracked separately). Doctor "evidence budget exhausted"
messaging and weak `StandardError=journal` summary extraction were
observed during failures; root-cause lines were present in diagnostics
JSON, so these are presentation improvements, not correctness gaps.

### Honest limits

Same-machine target (loopback SSH), local git transport shim, docker
version shim during bootstrap only, internal-CA `.apps.local` proxy
hostnames, VM apt mirror slowness (one mirror repeatedly ignored; bounded
timeouts now cap the damage). Not yet proven: a public VPS with real
domain/DNS/ACME, Docker strategy (intentionally Coming Soon), and
multi-user production hosting.

## Frontend production upgrade (static-only)

Login (admin-token mechanism, no fake accounts), dashboard with live
DB-backed values, 5-step deploy wizard, orbital glass deploy card,
forge-violet third accent, redesigned servers page, documentation
section, new logo/wordmark. Removed: AI Deployment Doctor
connected-status box (root-cause diagnostics panel retained) and the
artifact preview section. No backend files changed. Validation:
`node --check` on `app.js`/`fx.js`, ID cross-check (0 missing),
local serve smoke (HTML/CSS/JS 200s), grep for removed sections,
backend hash comparison, pytest run — see coordinator report.

## Doctor in-run repair (2026-12-27)

Incident: Verify application health failed on unexpanded `:$PORT` in an
already-installed unit; Doctor only started after the deployment failed.
Root causes: classification had no remediation ID; normalization only ran
inside INSTALL_SERVICE_UNIT (resume/retry skips install); health check
polled ~62s without checking systemd state.

Fix: `NORMALIZE_UNIT_PLACEHOLDERS` approved remediation; any step/health
failure classified fixable now pauses the step, emits
doctor.fixing/verifying/fixed, applies the approved fix, retries the same
step and continues the same run (3 rounds/step, 8/run). Serious/unfixable
(user traceback, dependency conflict, unknown port holder, credentials)
still stops with the diagnostics panel. Health check early-exits on
failed/crash-loop units. Frontend shows animated Doctor fixing/verifying/
fixed banner; deployment does not show failed during repair.

Proof: 329 Python tests + 76 Doctor tests passing; real systemd+Caddy
legacy-unit reproduction in this VM — unit with `:$PORT` failed, rendered
remediation normalized unit + launcher, pinned Environment=PORT, restarted
service to active, HTTP 200. Not yet proven: his Linode retry from his PC.


## Bootstrap tunnel 502 resilience + Reconnect/IP history/dedupe (2026-12-27)

Incident: after rebuilding his Linode (SSH login fine), the generated
bootstrap command failed on the server with `curl: (22) ... 502` from the
localhost.run tunnel URL, twice. Root cause: a dead/rotated tunnel (or API
not behind it) — the printed URL was trusted without public-side
verification, and nothing restarted it or warned that the shown command was
stale. Also: duplicate server cards for the same IP, Reconnect button
missing on AWAITING_BOOTSTRAP cards after the frontend redesign.

Fix: tunnel URL verified via public `/api/health` before issuing/regenerating
any bootstrap command (dead -> restart across providers -> issue only with
live URL); background monitor while AWAITING_BOOTSTRAP restarts a dead tunnel
and flags `requires_regenerate`; bootstrap panel shows tunnel
status/provider/checked-at, expiry countdown, always-available Regenerate,
stale/expired command copy disabled with banner; bootstrap script retries and
distinguishes tunnel-down vs token invalid/expired vs server error. Reconnect
restored on server cards (fresh token + verified tunnel every time), IP/host
history dropdown (DB servers + localStorage, deduped, recent first),
duplicate host+port create reuses existing registration (`reused`/`deduped`),
existing duplicates left for manual Remove. Token pasted in chat treated as
burned; regeneration rotates it.

Proof: 358 Python tests + 76 Doctor tests passing (29 new in
`tests/test_bootstrap_tunnel_resilience.py`); `node --check` + ID cross-check
clean. Real local E2E: API + localhost.run tunnel, server created, bootstrap.sh
200 through tunnel, tunnel SSH process killed -> public URL returned 502
(exact user symptom), background monitor restarted tunnel at a new URL with
`requires_regenerate=true`, Reconnect issued a new command, bootstrap.sh 200
through the new tunnel, duplicate create reused same server id. Not yet
proven: his rebuilt Linode bootstrap from his PC.

## Health-check 404 auto-resolution (2026-12-27)

Incident: deployment failed at VERIFY_HEALTH with HTTP 404 for `/`,
classified USER CONFIG, instructing the user to add a route or change
the plan. Wrong classification: the application was running.

Fix: any HTTP answer proves the service is alive. VERIFY_HEALTH probes
the configured path, auto-discovers among approved candidates
(analysis-detected route, framework default, /health, /api/health,
/healthz, /ready, /docs, /openapi.json, /index.html, /), persists the
discovered path into the stored plan for future deploys, treats
401/403 as up-behind-auth, and succeeds with a warning when every
candidate answers 4xx while the service stays active. Only dead/
crash-looping service, connection refused after the full budget, or
persistent 5xx fails. Analysis detects health routes from repository
source (FastAPI/Flask/Express/Django patterns) deterministically.
Health 404/405/401/403 and port-mismatch classifications are now
auto-fixable in-run (Doctor fixing/verifying/continuing), never
USER CONFIG stops. Glued `GROQ_MODEL=...DOCTOR_URL=...` .env lines are
repaired by start scripts and unglued defensively in Python + TS Doctor.

Classification audit (manual-fix instructions): every diagnosis carrying
an approved remediation now reports the automatic Doctor repair as its
next action instead of a manual task (install tool, create user/dir,
reinstall unit/deps, repair permissions/launcher/env file, clean disk,
add swap, restart/reset service, normalize unit, repair Caddy/nginx
config — nginx remediation added — DNS, firewall, rollback, health
discovery, port pinning). Remaining user-action classifications are
genuine external needs only: missing secret/env value only the user
knows, database/Redis credentials or external service, domain DNS/ACME
ownership, expired user certificate, dependency manifest conflicts,
missing committed file/binary, wrong-architecture binary, unknown
process holding the assigned port (never killed), hardware limits,
and application-code tracebacks (exact error shown, code never mutated).

Proof: new tests/test_health_auto_discovery.py (10 tests) incl. real
local HTTP servers; real systemd E2E in this VM: service with no `/`
but `/api/health` auto-discovered and healthy (live HTTP 200), service
with only `/items` deployed with no-health-route warning (live HTTP
200), test services cleaned up. Full suite counts in commit report.

## Live link on deployment success (2026-12-27)

Deployment success now surfaces the live URL (`http://<server-ip>:<host-port>`,
public domain primary when a real domain is configured, health-path link when
root 404s) in the run payload, done event, success card (Open/Copy), and
server card. Computed from persisted server + plan, so an already-successful
deployment shows its link without redeploying. Verified: 6 new tests in
`tests/test_live_url.py`, API E2E with a succeeded run returning the live URL
and the target answering HTTP 200. Suite: 374 Python + 77 Doctor passing.

## 2026-12-27 Doctor escalation / state / live-URL correctness
- MISSING_PACKAGE_MANAGER auto-provisions default package manager; findings humanized, no raw JSON in UI.
- All-404 health no longer succeeds: Doctor REPAIR_STATIC_ROOT fixes generated serving config to dist/build/out/public with SPA fallback, verifies working route; verified_path persisted and primary live link points to it.
- Route enumeration from repo; SPA start serves build output.
- Stale Doctor escalation cannot overwrite succeeded run (backend + frontend); success clears failure panel.
- Proof: 380 Python + 77 Doctor tests; local Caddy E2E wrong-root 404 -> repaired config / 200, deep route 200.

## 2026-12-27 Multiple projects on one server/IP
- Each project: unique slug dir /opt/launchforge/<slug>, unique never-reassigned host port, unique systemd service/user, own env, own Caddy snippet validated before reload.
- Dashboard Projects list (name/repo/server/port/status/live link) with per-project Start/Stop/Restart/Logs/Health/Delete (confirm; deletes only that project).
- Acceptance E2E (real systemd+Caddy): alpha :30266 and beta :30179 both HTTP 200; restart/stop/start/delete beta — alpha stayed 200 with same PID throughout; beta dir removed, alpha untouched. Cleaned up.

## 2026-12-27 Project-list truthfulness + strict repository selection
- Deployed Projects now lists only latest-per-(server,project) runs that
  SUCCEEDED on a currently connected server; the green live link shows
  only after a fresh health probe verifies it (Refresh health re-probes).
  Failed/blocked/cancelled/superseded/stale-server attempts are a separate
  Deployment history section: status + reason, never a live link.
- History cleanup: delete one entry or clear all failed history (both
  confirmed); succeeded deployments are refused by history deletion.
- Strict selection: a deployment job is created ONLY from an explicitly
  selected repository + branch + READY target server with the summary
  confirmed. Metadata/branch existence are re-verified server-side
  (client metadata never trusted); empty/archived repos and missing
  branches are rejected before any job exists; duplicate project on the
  same server requires an explicit redeploy choice (409 otherwise);
  execution cannot retarget to a different server than confirmed.
  Analysis clones exactly the selected branch; transfer pins its commit.
- Proof: tests/test_project_truth_selection.py (7 tests: seeded
  succeeded/failed/stale multi-server split, unreachable has no live
  link, dedupe, selection rejections create nothing, valid selection
  summary, duplicate gate, history cleanup). Suite: 390 Python +
  77 Doctor passing; node --check + ID cross-check clean.

## 2026-12-27 Install-dependencies evidence + multi-API Doctor pool
- Root cause: INSTALL_DEPENDENCIES failure classified UNKNOWN with manual
  retry instruction; diagnostics collected only for service steps, so the
  step's own log (named in the message) was never read.
- collect_step_diagnostics: every failed step now reads its step-log tail,
  kernel OOM lines and resource snapshot (approved read-only) BEFORE
  classifying. New approved REPAIR_DEPENDENCY_INSTALL modes:
  legacy-peer-deps, clean-cache, registry-retry (alternate registry),
  lockfile-fallback (--package-lock=false, lockfile never mutated),
  low-memory, pip-retry; plus native build toolchain install, Node
  version provisioning, ADD_SWAP/CLEAN_DISK. Vanished/stalled install
  retries in low-memory mode with fresh resume budget; heartbeat lines
  keep long installs visibly alive. UNKNOWN never instructs manual retry.
- Provider pool: GROQ_API_KEY + GROQ_API_KEY_FALLBACK + generic
  OpenAI-compatible LLM_API_KEY_2/LLM_BASE_URL_2/LLM_MODEL_2 + Kimi.
  Round-robin (LRU) distribution, failover + cooldown on
  401/403/429/5xx/timeout, dashboard status names/models/health only.
  Deterministic Doctor fully capable with zero keys.
- Keys: GitHub Actions secrets cannot reach local VS Code runs (Actions
  only). start.ps1/start.sh prompt ONCE with hidden input for missing
  keys (Enter skips), write local .env automatically, never echo/log;
  OS/VS Code terminal env vars picked up automatically; later runs silent.
- Glued DOCTOR_URL: unglue at config validators + doctor_mode/detail +
  TS env loader; detail string fixed.
- Proof: tests/test_install_doctor_pool.py (14: peer-deps/cache/registry/
  lockfile/vanished/OOM simulated through run_plan — log read, fix applied,
  deployment completes) + ai-deployment-doctor/tests/provider-pool.test.ts
  (rotation, 429 failover+cooldown, mocked endpoints). Suites: 404 Python
  + 80 Doctor passing.

## 2026-12-27 Long-step vanishing install (killed/stalled, resumed 3x)
- Root cause: detached-step probe checked only the leader PID; first dead
  probe declared "vanished", then the resume path group-killed any surviving
  npm/pip child and relaunched from scratch, burning the resume budget in
  ~40s. No reattach existed after SSH drop/Doctor retry. Exact error was a
  df resource line; glued DOCTOR_URL persisted because a stale Doctor
  process from before the pull was left running forever.
- Transport: probe v2 (process-group alive via /proc, group CPU ticks,
  launch token); vanished only after >=3 dead probes + >=15s grace; probe
  failures are observer loss, never kill work; reattach to still-running
  same-command work (token match) instead of relaunch; stall only on no
  log growth AND no CPU advance; command in subshell + atomic exit sentinel.
- Evidence: resource/heartbeat/ls lines can never be exact error; npm ERR!/
  pip ERROR/OOM lines preferred; resources + step_log_tail separate fields;
  empty log stated explicitly.
- Memory: pre-install RAM/swap check, auto 2G swap if RAM<2GB and no swap,
  NODE_OPTIONS sized to RAM (low-memory caps at min(1024, sized)), shared
  npm cache /opt/launchforge/.npm-cache, audit/fund/progress off.
- Glued DOCTOR_URL: detail sanitized on receipt/display in Python; Doctor
  /health build stamp; start.ps1/start.sh restart stale Doctor via PID file.
- Proof: tests/test_detached_reattach.py (13) + tests/test_long_step_evidence_memory.py
  (11); slow-install E2E >2min with simulated SSH observer drop completes
  without resume. Suites: 428 Python + 80 Doctor passing.

## History tab / Servers page reorganization (2026-12-27, frontend only)
- New History navbar tab (Dashboard / Deploy / Servers / History /
  Documentation, desktop + mobile drawer + footer, active state) with its
  own page holding Deployment history (list, Clear failed history, Delete
  entry — controls/logic unchanged, moved only).
- Servers page no longer contains history; it shows connected and
  previously connected servers first (provider, host, SSH port, location/ASN
  when reported, OS/RAM/disk, status, last heartbeat, registered date,
  Reconnect/Disconnect/Remove, tunnel Restart/Stop), then Deployed projects
  with live links and start/stop/restart/redeploy/logs/health/delete controls.
- No backend logic/flow/config changed. Proof: node --check clean, ID
  cross-check 190 HTML IDs / 164 JS refs / zero missing, no duplicate IDs,
  frontend structure harness 14/14, suites 428 Python + 80 Doctor passing.


## Tunnel reliability (2026-12-27)

Pinggy free tier now uses explicit `free@a.pinggy.io` with BatchMode/password-auth disabled and stdin DEVNULL (no `user@free.pinggy.io` password prompts); all SSH providers non-interactive, logs to `data/tunnel.log`. Health verification handles provider screening pages via LaunchForge content markers; bootstrap curls send `X-Pinggy-No-Screening`. Existing tunnel death requires two consecutive failed probes before restart (no flapping). DNS failures retry with backoff; serveo added; cloudflared auto-downloads into `data/bin`. New `tests/test_tunnel_reliability.py`.

## 2026-12-27 — SSH 30s timeout retry + compact deploy bar
- Root cause: identity/sudo probes after SSH connect used timeout=30 and raised CommandTimeout, which the pipeline did not catch -> bare "execution run stopped unexpectedly".
- Fix: connect retries whole verified session 3x with backoff + Doctor fixing event; identity/probe timeouts 120s; SSH connect timeout 60s; run_resilient retries timeouts; auth/sudo/key failures not retried; exhaustion is a clear TransportError.
- Frontend: "Choose deployment method" + summary + confirmation checkbox removed. Compact deploy bar: branch (repo default), server (READY auto-selected), Deploy now (Native implicit), Docker Coming Soon. Backend validation + duplicate gate unchanged.
- Proof: tests/test_ssh_timeout_deploy_bar.py (5); 440 Python + 80 Doctor passing; node --check clean; ID cross-check zero missing.

## 2026-12-27 — Doctor trained: entrypoint discovery + general solving loop
- Root cause of testing-repo crash-loop: analysis assumed `uvicorn app.main:app`;
  repo layout differed, service crash-looped "Could not import module app.main",
  classified generic SYSTEMD with manual next action.
- Entrypoint auto-discovery (`app/entrypoint_discovery.py`, AST-only, never
  execs repo code): FastAPI/Flask/Starlette/Django instances and factories in
  any layout (main.py, src/app.py, backend/server.py, packages), Node
  package.json main/start, server/index/app.js, Next/Nest. Analysis overrides
  assumed defaults; explicit scripts.start/Procfile preserved.
- General Doctor loop (`app/doctor_loop.py`): structured evidence (journal,
  step log, unit, release tree, entrypoint candidates, port/process,
  resources) -> ranked hypotheses (deterministic analyzers + knowledge-base
  boost + schema/policy-validated LLM proposal) -> one approved fix -> verify
  by retrying the step -> fresh evidence, bounded rounds. Learning persisted
  in `doctor_knowledge` (signature -> fix -> success/failure counts).
- New approved remediations: REPAIR_ENTRYPOINT (rescans release on server,
  regenerates launcher/unit ExecStart only, restarts, user code untouched),
  INSTALL_PYTHON_PACKAGE (allowlisted import->distribution mapping into venv).
- Error taxonomy (21 classes: entrypoint, missing module/package, env, port,
  permission, syntax/config, DB, build, runtime version, OOM, disk,
  network/DNS/TLS, proxy, systemd, file-not-found, case-sensitivity,
  CRLF/shebang, native deps, dependency install, health route, unknown)
  recorded in `app/doctor_loop.py` ERROR_TAXONOMY with handling per class.
- Unit-install verification now skips leading VAR=value assignments
  (PYTHONPATH=src uvicorn) and wraps `cd subdir && ...` in /bin/sh for systemd.
- Proof: 71 new tests (entrypoint discovery 24, entrypoint/taxonomy, doctor
  loop); live E2E root-main/src-app/backend-server FastAPI layouts HTTP 200;
  legacy wrong-entrypoint unit self-repaired via REPAIR_ENTRYPOINT template
  and launcher served HTTP 200. Suites: 511 Python + 80 Doctor passing.

## Doctor pro: package-manager intelligence + escalation discipline (2026-12-27)

- Root cause: undetected package manager (lockfile in subdirectory / no
  lockfile / pyproject-only) deadlocked the Doctor gate
  (MISSING_PACKAGE_MANAGER -> remediation refused/failed -> escalated,
  4 transparency events).
- Detection (`app/package_managers.py`): lockfiles/manifests in root and
  subdirectories, `packageManager` pin, pyproject tool tables; no lockfile
  defaults by runtime — never "unknown" for a known runtime. TS audit no
  longer flags a defaultable manager.
- Ensure/fallback: `ENSURE_PACKAGE_MANAGER` approved remediation with
  strategy chains (pnpm/yarn: corepack -> npm-global -> npm install fallback
  `--package-lock=false`; bun -> npm; poetry/pipenv/uv -> pip venv).
  Capability checks for preferred managers are non-blocking warnings with
  auto-fix; generated Node/Python install commands carry the same chain.
- Escalation discipline: ranked hypotheses include fallback strategies;
  Doctor tries every strategy (5 rounds/step, 12/run), emits
  `doctor.diagnosing` (found/confidence/evidence/attempt n/m) and
  `doctor.escalated` with tried-fix report; frontend renders confidence,
  evidence lines, and What the Doctor tried (key-mismatch bug fixed).
- Proof: 521 Python + 80 Doctor tests passing (10 new). E2E installs with
  no pnpm/yarn/corepack preinstalled: pnpm, yarn, no-lockfile, monorepo
  subdir all HTTP 200; poetry install exit 0.

## GitHub rate-limit git-first fix (2026-12-28)

Public-repo validation/branch lookup moved to `git ls-remote`; REST API
is cached (TTL + ETag) optional enrichment that degrades on 403/429 with
exact reset countdown; UI auto-retries with countdown when API is truly
needed; optional GITHUB_TOKEN hidden prompt in start scripts.
New tests: `tests/test_github_rate_limit_git_first.py` (7). E2E: real
public repo metadata + branch resolved via git with the API simulated
rate-limited. Full suites re-run before push (see commit report).

## Clean shutdown + log noise (2026-12-28)

Ctrl+C no longer dumps KeyboardInterrupt/CancelledError tracebacks or a
final 500: lifespan cancellation is handled, in-flight polling requests
close with a quiet 503, uvicorn runs with `--timeout-graceful-shutdown 5`,
the Doctor closes its HTTP server on SIGINT/SIGTERM, and both start
scripts stop API + Doctor + tunnel, print "LaunchForge stopped cleanly."
and exit 0. Successful dashboard polling GETs (`/api/health`,
`/api/tunnel`, `/api/servers`, `/api/projects?verify=true`) are suppressed
from the access log at `LOG_LEVEL=info` (default); POSTs and errors stay
visible; `LOG_LEVEL=debug` shows everything. Verified with a real local
start/stop cycle (exit 0, no tracebacks, polling 200s suppressed, 401s
visible) plus 15 new tests. Suites: 543 Python + 80 Doctor passing.

## 2026-12-28 — Relentless Doctor until verified live link (Caddy loop)

- Generated proxy config is http-only for non-public `*.apps.local` hosts
  (no ACME/TLS attempt); real domains keep automatic HTTPS.
- `REPAIR_CADDY_CONFIG` modes validate/minimal/bypass: reads real
  `caddy validate` output + config as evidence, regenerates minimal
  known-good config when the generated one is invalid (committed user
  Caddyfile never rewritten, bypassed instead), validates whole main
  config before reload, prints `LAUNCHFORGE_FIX_VERIFIED` only after
  validate+reload. Fallback chain: minimal -> bypass (direct IP:port)
  -> static-root repair -> `SERVE_STATIC_FALLBACK` (python http.server,
  HTTP-probe verified) -> proxy reload. ATTACH_PROXY failure after
  health verification no longer fails deployment (direct live link).
- Fix labeling: APPLIED until postcondition marker or retried step
  passes, then FIXED. Budgets 8/step, 20/run. Caddy info JSON
  (tls.cache.maintenance) excluded from error evidence.
- Proof: corrupt generated Caddyfile shell E2E with real caddy validate
  regenerated minimal http-only config and verified; 550 Python +
  80 Doctor tests passing. His Linode retry remains final proof.

## 2026-12-28 static-root chain continuation

REPAIR_STATIC_ROOT failing once no longer ends the deployment: the
fallback chain (python http.server -> BUILD_STATIC_OUTPUT rebuild ->
reinstall unit -> restart) is unconditional, a fix may retry after an
intervening strategy, repair failure output is surfaced as evidence,
document root is discovered recursively (nested/case-variant) with
candidate evidence, permissions repaired, and index.html is verified
before service start. Python suite: 564 passed; Doctor TS: 80 passed.

## Live mission 2026-12-28: three real repos on one VM target

Deployed through the real pipeline (bootstrap → analysis → transfer →
environment → preflight → steps → Doctor → health → proxy) to this VM
as target server (sshd:2222, systemd, Caddy), deterministic Doctor:

| Project | Port | Root | Health |
| --- | --- | --- | --- |
| rejs-testing (nested Vite React) | 30443 | 200 built assets | 200 |
| testing-repo (FastAPI) | 30219 | 200 | /api/health 200 |
| todo-codewithmoiz (Flask) | 30439 | 200 MyTodo | 200 |

All three live simultaneously; restart/stop/start of todo left the
other two at HTTP 200 with unchanged PIDs (multi-project isolation).

Doctor/platform causes found live and fixed in-run or by redeploy:
npm repair chain (corepack → nodejs reinstall → distro npm), nested
SPA monorepo detection + build + dist serving, Caddy admin-off in
static repair, analysis cache versioning, nested preflight/install,
static-root finder scoring/IFS bugs, auto-generated platform secrets
(VAULT_MASTER_KEY), runtime env including already-provided names,
CREATE_MISSING_DIRECTORY (StaticFiles dir, traceback-placeholder
match), pip proxy errors classified infrastructure, infrastructure-only
preflight deferred to install step, stale-heartbeat DISCONNECTED
revived by SSH-banner probe, INITIALIZE_APP_DATABASE (missing SQLite
tables via db.create_all), root-5xx health gate, and
RESTORE_MISSING_STATIC_FILE (root index.html → static/index.html).

VM-only caveat: pip over SSH could not use this VM's authenticated
egress proxy, so wheels were seeded into a local wheelhouse for the
todo/testing installs. A real VPS with direct internet does not need
this. His Linode/Windows path remains to be re-verified by him.

Suites after fixes: Python 577 passed, Doctor TS 80 passed.
