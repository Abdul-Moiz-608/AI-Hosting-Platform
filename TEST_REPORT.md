# LaunchForge Test Report

Date: 2026-12-26. Environment: Linux VM, Python 3.12, Node 24. No Docker, no
real VPS available in this environment (see "Not verified" below).

## Summary

| Area | Command / method | Result |
| --- | --- | --- |
| Python backend (38 modules in `app/`, `docker/worker.py`) | `python -m compileall app tests docker` | ✅ all compile |
| Python test suite (19 test files) | `python -m pytest -q` | ✅ **186 passed**, 0 failed |
| AI Deployment Doctor (19 TypeScript files) | `npm test` (tsc build + node test runner) | ✅ **67 passed**, 0 failed |
| Frontend JS (`app/static/app.js`, `app/static/fx.js`) | `node --check` | ✅ syntax valid |
| Frontend HTML/JS wiring | ID cross-check script (113 HTML IDs vs 108 JS `#id` selectors) | ✅ no missing IDs |
| Start script (Linux/macOS) | `bash -n start.sh` | ✅ syntax valid |
| Start script (Windows) | Manual review of `start.ps1` | ✅ reviewed; cannot execute PowerShell here |
| Live API smoke | uvicorn + curl (below) | ✅ |
| Live provider detection | Real lookup of `8.222.236.12` | ✅ Alibaba Cloud, Singapore, AS45102 |
| Docker Compose / Dockerfiles | Static review only | ⚠️ Docker not installed here |
| Real VPS one-click deployment | — | ⚠️ needs a test server IP (not yet available) |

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
