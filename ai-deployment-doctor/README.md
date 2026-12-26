# AI Deployment Doctor (Parts 1 + 2)

This service is the planning-time doctor for an existing LaunchForge deployment job.
It builds a bounded/redacted context, audits the Python-generated plan, checks a
deterministic knowledge-base fast path, and applies an ownership and policy
gate. Part 2 adds bounded remediation, verification, recovery, audit, and
explainability orchestration. TypeScript still never connects to a server or
executes model-produced commands: it selects registered remediation IDs and
delegates operations to Python.

## Run

```text
cd ai-deployment-doctor
npm install
copy .env.example .env
npm run build
npm start
```

## Run with the LaunchForge Docker stack

From the repository root, Docker Compose runs FastAPI, the worker, Redis, and
the Doctor on the same network:

```powershell
docker compose up -d --build
docker compose ps
```

FastAPI remains available at `http://localhost:8000`; the Doctor is exposed for
local health checks at `http://127.0.0.1:8010/health`. Inside Compose, FastAPI
uses `http://doctor:8010` and the Doctor calls back through `http://api:8000`.
Do not use `127.0.0.1` for those service-to-service URLs inside containers.

The Python worker submits `deploymentJobId`-correlated requests to
`DOCTOR_URL` (default `http://127.0.0.1:8010`). If the optional service is down,
the existing Python analysis/planning flow remains available and records the
doctor as unavailable.

The service exposes `POST /doctor/jobs`,
`POST /doctor/jobs/:deploymentJobId/continue`, and
`GET /doctor/jobs/:deploymentJobId`.
The callback endpoint in the Python API is
`POST /api/deployment-jobs/:job_id/doctor-status`.

The doctor uses strict primary failure classifications and compact machine-readable
runbooks deterministically first: known log signatures (systemd 203/EXEC,
200/CHDIR, 217/USER, 226/NAMESPACE, missing modules, port conflicts, OOM,
disk full, DNS/TLS, missing env vars, ...) are classified and fixed with
approved remediation IDs with **no LLM key at all**. An LLM is optional and
only consulted for unknown failures: set `GROQ_API_KEY` (preferred) or
`KIMI_API_KEY`, or force a provider with `DOCTOR_LLM_PROVIDER=groq|kimi|deterministic`.
The Doctor reports its mode (`deterministic` vs `llm`, provider, model) in
job results, reports and `GET /health`, falls back to deterministic
diagnosis when a configured LLM is invalid/unreachable, and never escalates
solely because a key is missing. Python exposes a bounded read-only diagnostic tool
registry for OS, resources, network, processes, runtimes, web/TLS, Docker,
filesystem, logs, data services, DNS, Git, security, and LaunchForge deployment state.

Python remains the only deployment executor. The Python control adapter is under
`/api/deployment-jobs/{job_id}/doctor/*`. True multi-instance canary routing and
rollback are reported as unavailable unless the existing executor has a reliable
previous-known-good release; the doctor never guesses either behavior.
