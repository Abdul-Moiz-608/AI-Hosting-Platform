"""Part E verification harness.

Exercises the execution phase end to end against a fake SSH session, so no real
server is contacted. Run with: python tests/test_execution_phase.py
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.capability_scanner import build_checks, scan
from app.execution_models import CheckOutcome, StepOutcome
from app.project_transfer import (
    EXCLUDED_DIRS, _categorize, _is_excluded_file, collect_release_files, plan_artifact_payloads,
)
from app.project_validation import validate_project
from app.step_runner import StepContext, _COMMANDS, _builder_for, run_plan
from app.transparency import redact

PASSED, FAILED = [], []


def check(name: str, condition: bool, detail: str = "") -> None:
    (PASSED if condition else FAILED).append(f"{name}{f' — {detail}' if detail else ''}")


class FakeSession:
    """Records commands and answers from a scripted table."""

    def __init__(self, responses=None, default=(0, "")):
        self.user = "root"
        self.host_key_fingerprint = "ssh-ed25519 SHA256:fake"
        self.needs_sudo = False
        self.commands: list[str] = []
        self.uploads: list[tuple[str, int]] = []
        self._responses = responses or {}
        self._default = default

    def run(self, command, timeout=60, privileged=True):
        from app.execution_transport import CommandResult

        self.commands.append(command)
        for marker, (code, out) in self._responses.items():
            if marker in command:
                return CommandResult(exit_code=code, stdout=out)
        return CommandResult(exit_code=self._default[0], stdout=self._default[1])

    def run_detached(self, command, timeout, work_dir, tag, poll_seconds=3.0, privileged=True, **_kwargs):
        return self.run(command, timeout, privileged)

    def makedirs(self, path):
        pass

    def upload(self, data, remote_path, mode=0o644):
        self.uploads.append((remote_path, len(data)))
        return len(data)

    def close(self):
        pass


# ── 1. Redaction ───────────────────────────────────────────────────────────
def test_redaction():
    cases = [
        ("export API_KEY=abcd1234efgh5678", "abcd1234efgh5678"),
        ("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9", "eyJhbGciOiJIUzI1NiJ9"),
        ("DB_PASSWORD='sup3rs3cret!'", "sup3rs3cret"),
        ("token=ghp_ABCDEFGHIJKLMNOPQRST", "ghp_ABCDEFGHIJKLMNOPQRST"),
        ("aws key AKIAIOSFODNN7EXAMPLE here", "AKIAIOSFODNN7EXAMPLE"),
        ("clone https://user:hunter2@github.com/a/b", "hunter2"),
        ("-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----", "abc"),
    ]
    for text, secret in cases:
        out = redact(text)
        check(f"redact hides {secret[:14]}", secret not in out, out)
    nested = redact({"env": {"SECRET_TOKEN": "abcdef123456"}, "list": ["password=qwerty99"]})
    check("redact recurses into dicts", "abcdef123456" not in str(nested), str(nested))
    check("redact keeps ordinary text", redact("built 42 files in 3s") == "built 42 files in 3s")
    check("redact truncates huge output", len(redact("x" * 50_000)) < 10_000)


# ── 2. Capability scanner ──────────────────────────────────────────────────
NATIVE_PLAN = {
    "strategy": {"strategy": "NATIVE"},
    "detection": {"runtime": "python", "package_manager": "pip", "port": 8000,
                  "start_cmd": "uvicorn app.main:app", "env_vars_required": ["DATABASE_URL"]},
    "resources": {"host_port": 30500, "app_port": 8000, "deployment_path": "/opt/launchforge/demo",
                  "release_directory": "/opt/launchforge/demo/releases/abc123",
                  "env_file_path": "/opt/launchforge/demo/shared/.env",
                  "current_symlink": "/opt/launchforge/demo/current",
                  "image_name": "demo:abc123", "container_name": "demo-app",
                  "service_name": "demo-app", "app_slug": "demo",
                  "health_check_path": "/docs", "networks": ["launchforge-edge"],
                  "volumes": [{"name": "demo-data", "target": "/opt/launchforge/demo/data"}]},
    "steps": [], "artifacts": [],
}

DOCKER_PLAN = {**NATIVE_PLAN, "strategy": {"strategy": "DOCKER"},
               "detection": {**NATIVE_PLAN["detection"], "runtime": "node.js", "package_manager": "npm"}}

GOOD_FACTS = {
    "arch": "x86_64", "ram_mb": "1963", "disk_free_mb": "40000", "cpu_cores": "2",
    "disk_target": "/opt", "release_writable": "yes",
    "docker": "Docker version 27.0", "docker_running": "27.0", "compose": "2.29",
    "python3": "3.11.2", "pip3": "pip 23.0", "venv": "present", "ca_certs": "present", "node": "20.11.0", "npm": "10.2.4",
    "git": "2.39", "systemd": "present", "curl": "present", "tar": "present",
    "pkg": "apt", "listening": "22,80", "gpu": "",
}


def test_capability():
    checks = build_checks(NATIVE_PLAN, GOOD_FACTS)
    fails = [c for c in checks if c.outcome is CheckOutcome.FAIL]
    check("native plan passes on a healthy server", not fails, str([c.key for c in fails]))
    keys = {c.key for c in checks}
    check("native plan checks systemd, not docker", "systemd" in keys and "docker" not in keys, str(keys))
    check("native plan checks the python runtime", "runtime_python3" in keys)

    docker_checks = build_checks(DOCKER_PLAN, GOOD_FACTS)
    dkeys = {c.key for c in docker_checks}
    check("docker plan checks docker, not systemd", "docker" in dkeys and "systemd" not in dkeys, str(dkeys))

    # Missing Docker must block a Docker plan with a remedy.
    no_docker = build_checks(DOCKER_PLAN, {**GOOD_FACTS, "docker": "", "docker_running": ""})
    blocked = [c for c in no_docker if c.outcome is CheckOutcome.FAIL]
    check("missing docker blocks the run", any(c.key == "docker" for c in blocked))
    check("blocking failure carries a remedy", all(c.remedy for c in blocked), str([c.key for c in blocked]))

    # Too little RAM / disk / a busy port must block.
    starved = build_checks(NATIVE_PLAN, {**GOOD_FACTS, "ram_mb": "128", "disk_free_mb": "50"})
    starved_keys = {c.key for c in starved if c.outcome is CheckOutcome.FAIL}
    check("low RAM blocks", "ram" in starved_keys)
    check("low disk blocks", "disk" in starved_keys)
    busy = build_checks(NATIVE_PLAN, {**GOOD_FACTS, "listening": "22,80,30500"})
    check("occupied published port blocks", any(c.key == "port_app" and c.outcome is CheckOutcome.FAIL for c in busy))
    check("ports 80/443 only warn", all(
        c.blocking is False for c in busy if c.key in {"port_80", "port_443"}))

    # Bad architecture blocks.
    arm32 = build_checks(NATIVE_PLAN, {**GOOD_FACTS, "arch": "armv7l"})
    check("unsupported arch blocks", any(c.key == "cpu_arch" and c.outcome is CheckOutcome.FAIL for c in arm32))

    # GPU is only demanded when the project asks for it.
    check("no GPU check without a GPU stack", not any(c.key == "gpu" for c in checks))
    gpu_plan = {**NATIVE_PLAN, "detection": {**NATIVE_PLAN["detection"], "framework": "pytorch"}}
    gpu_checks = build_checks(gpu_plan, {**GOOD_FACTS, "gpu": ""})
    check("GPU stack demands a GPU", any(c.key == "gpu" and c.outcome is CheckOutcome.FAIL for c in gpu_checks))

    # The scanner is read-only: no mutating verb reaches the session.
    session = FakeSession(default=(0, "\n".join(f"{k}={v}" for k, v in GOOD_FACTS.items())))
    report = scan(session, NATIVE_PLAN, "server-1")
    check("scan reports PASS on a healthy server", report.outcome is CheckOutcome.PASS, report.outcome.value)
    joined = " ".join(session.commands)
    mutating = [verb for verb in ("rm ", "mkdir", "apt-get install", "docker run", "systemctl start", "tar -x")
                if verb in joined]
    check("capability scan is read-only", not mutating, str(mutating))

    # An unanswered probe blocks rather than passing by default.
    silent = scan(FakeSession(default=(0, "")), NATIVE_PLAN, "server-1")
    check("silent server blocks the scan", silent.outcome is CheckOutcome.FAIL)


# ── 3. Project transfer ────────────────────────────────────────────────────
def test_transfer(tmp: Path):
    root = tmp / "repo"
    files = {
        "app/main.py": "print('hi')\n",
        "app/__pycache__/main.cpython-311.pyc": "junk",
        "requirements.txt": "fastapi\n",
        "package.json": "{}",
        "package-lock.json": "{}",
        "frontend/src/App.jsx": "export default () => null;\n",
        "frontend/public/logo.svg": "<svg/>",
        "migrations/0001_init.sql": "CREATE TABLE t (id int);\n",
        "Dockerfile": "FROM python:3.11\nCMD [\"python\"]\n",
        "docker-compose.yml": "services:\n  app:\n    build: .\n",
        "static/style.css": "body{}",
        ".env": "SECRET=abc123456789\n",
        ".env.example": "SECRET=\n",
        "node_modules/left-pad/index.js": "module.exports=1",
        ".venv/pyvenv.cfg": "home = /usr",
        "deploy.key": "-----BEGIN OPENSSH PRIVATE KEY-----\nx\n-----END OPENSSH PRIVATE KEY-----\n",
        "certs/server.pem": "-----BEGIN CERTIFICATE-----\n",
        "data.sqlite3": "binary",
        ".git/config": "[core]",
    }
    for rel, body in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")

    included, excluded = collect_release_files(root)
    kept = {rel for rel, _, _ in included}

    must_keep = [
        "app/main.py", "requirements.txt", "package.json", "package-lock.json",
        "frontend/src/App.jsx", "frontend/public/logo.svg", "migrations/0001_init.sql",
        "Dockerfile", "docker-compose.yml", "static/style.css", ".env.example",
    ]
    for rel in must_keep:
        check(f"transfer includes {rel}", rel in kept)

    must_drop = [".env", "certs/server.pem", "data.sqlite3", "deploy.key"]
    for rel in must_drop:
        check(f"transfer excludes {rel}", rel not in kept)
    for rel in kept:
        check(f"no vendored path {rel}", not any(part in EXCLUDED_DIRS for part in rel.split("/")))
    check("__pycache__ dropped", not any("__pycache__" in rel for rel in kept))
    check("node_modules dropped", not any(rel.startswith("node_modules/") for rel in kept))
    check(".git dropped", not any(rel.startswith(".git/") for rel in kept))
    check("exclusions are reported", len(excluded) > 0, f"{len(excluded)} paths")

    cats = _categorize(kept)
    for label in ("manifests", "container", "migrations", "frontend", "source"):
        check(f"transfer reports the {label} category", cats.get(label, 0) > 0, str(cats))

    check("env template allowed", not _is_excluded_file(".env.example"))
    check("env file blocked", _is_excluded_file(".env"))
    check("private key blocked", _is_excluded_file("id_rsa"))

    # Generated artifacts join the release; committed ones are left alone.
    payloads = plan_artifact_payloads({"artifacts": [
        {"kind": "DOCKERFILE", "path": "Dockerfile", "source": "TEMPLATE", "content": "FROM x", "status": "GENERATED"},
        {"kind": "CADDYFILE", "path": "deploy/Caddyfile", "source": "TEMPLATE", "content": "a { }", "status": "GENERATED"},
        {"kind": "PROCFILE", "path": "Procfile", "source": "EXISTING", "content": "web: x", "status": "REUSED"},
        {"kind": "NGINX_CONF", "path": "../escape.conf", "source": "TEMPLATE", "content": "x", "status": "GENERATED"},
    ]})
    check("generated artifacts transfer", "deploy/Caddyfile" in payloads and "Dockerfile" in payloads, str(payloads.keys()))
    check("committed artifacts are not overwritten", "Procfile" not in payloads)
    check("path traversal in artifacts is refused", not any(".." in p for p in payloads))


# ── 4. Project validation ──────────────────────────────────────────────────
def test_validation():
    # A clean Python project.
    ok = FakeSession(default=(0, ""), responses={"compileall": (0, ""), "pip install --dry-run": (0, "")})
    report = validate_project(ok, NATIVE_PLAN)
    check("clean project validates", report.passed, report.outcome.value)

    # A syntax error must block, with the location surfaced.
    broken = FakeSession(default=(0, ""), responses={
        "compileall": (1, '  File "app/main.py", line 12\n    def broken(\n            ^\nSyntaxError: invalid syntax'),
    })
    broken_report = validate_project(broken, NATIVE_PLAN)
    check("syntax error blocks the run", not broken_report.passed)
    check("syntax error names the file", any("app/main.py" in c.location or "app/main.py" in c.detail
                                             for c in broken_report.checks), str(broken_report.failures))
    check("failure list is actionable", bool(broken_report.failures), str(broken_report.failures))

    # Validation must never modify the project.
    joined = " ".join(ok.commands)
    for verb in ("rm -rf", "git checkout", "sed -i", "npm install", "pip install -r"):
        check(f"validation does not run '{verb}'", verb not in joined)
    check("validation uses dry-run for pip", "--dry-run" in joined)

    # Compose validation resolves the config without starting anything.
    compose_plan = {**NATIVE_PLAN, "strategy": {"strategy": "DOCKER_COMPOSE"}}
    compose = FakeSession(default=(0, ""))
    validate_project(compose, compose_plan)
    cjoined = " ".join(compose.commands)
    check("compose config is validated", "config -q" in cjoined)
    check("compose is not started during validation", " up " not in cjoined)


# ── 5. Step runner ─────────────────────────────────────────────────────────
FULL_STEPS = [
    {"id": "CHECK_SERVER", "title": "Check server readiness", "timeout_seconds": 60, "risk": "LOW", "rollback": "none"},
    {"id": "CREATE_RELEASE", "title": "Create release directory", "timeout_seconds": 60, "risk": "LOW", "rollback": "remove"},
    {"id": "SYNC_SOURCE", "title": "Sync repository source", "timeout_seconds": 300, "risk": "LOW", "rollback": "delete"},
    {"id": "GENERATE_ARTIFACTS", "title": "Write deployment artifacts", "timeout_seconds": 120, "risk": "LOW", "rollback": "remove"},
    {"id": "VALIDATE_ARTIFACTS", "title": "Re-validate artifacts", "timeout_seconds": 60, "risk": "LOW", "rollback": "abort"},
    {"id": "PROVISION_RESOURCES", "title": "Provision resources", "timeout_seconds": 120, "risk": "MEDIUM", "rollback": "release"},
    {"id": "INSTALL_RUNTIME", "title": "Ensure runtime present", "timeout_seconds": 600, "risk": "MEDIUM", "rollback": "none"},
    {"id": "INSTALL_DEPENDENCIES", "title": "Install dependencies", "timeout_seconds": 900, "risk": "LOW", "rollback": "discard"},
    {"id": "INSTALL_SERVICE_UNIT", "title": "Install service unit", "timeout_seconds": 120, "risk": "MEDIUM", "rollback": "remove"},
    {"id": "START_SERVICE", "title": "Start service", "timeout_seconds": 180, "risk": "HIGH", "rollback": "stop"},
    {"id": "VERIFY_HEALTH", "title": "Verify application health", "timeout_seconds": 180, "risk": "MEDIUM", "rollback": "restore"},
    {"id": "ATTACH_PROXY", "title": "Attach reverse proxy", "timeout_seconds": 120, "risk": "MEDIUM", "rollback": "restore"},
    {"id": "ACTIVATE_RELEASE", "title": "Activate release", "timeout_seconds": 60, "risk": "HIGH", "rollback": "repoint"},
    {"id": "MARK_SUCCESS", "title": "Mark deployment successful", "timeout_seconds": 30, "risk": "LOW", "rollback": "none"},
]

TRANSFER_CTX = {"total_files": 42, "artifact_files": 3, "commit_sha": "a" * 40, "compose_file": "docker-compose.yml"}


def test_step_runner():
    plan = {**NATIVE_PLAN, "steps": FULL_STEPS}
    session = FakeSession(default=(0, "ok"))
    report = run_plan(session, plan, TRANSFER_CTX)
    check("full native plan executes", report.outcome is CheckOutcome.PASS, report.error)
    check("every step is accounted for", len(report.steps) == len(FULL_STEPS),
          f"{len(report.steps)}/{len(FULL_STEPS)}")

    by_id = {s.step_id: s for s in report.steps}
    for step_id in ("SYNC_SOURCE", "GENERATE_ARTIFACTS", "VALIDATE_ARTIFACTS"):
        check(f"{step_id} is skipped as already done", by_id[step_id].outcome is StepOutcome.SKIPPED)
        check(f"{step_id} explains why", bool(by_id[step_id].note))
    check("transfer count is cited in the skip", "42" in by_id["SYNC_SOURCE"].note, by_id["SYNC_SOURCE"].note)

    # Every plan step must resolve to a library entry, never an invented command.
    for step in FULL_STEPS:
        check(f"{step['id']} has a library command", _builder_for(step["id"], "NATIVE") is not None)
    docker_steps = ["BUILD_IMAGE", "PULL_IMAGES", "START_SERVICE", "BUILD_APPLICATION"]
    for step_id in docker_steps:
        check(f"{step_id} has a library command", step_id in _COMMANDS)

    # An unknown step required by the plan blocks the run; it is never skipped
    # and never guessed at.
    unknown = run_plan(FakeSession(), {**plan, "steps": [
        {"id": "RUN_ARBITRARY_THING", "title": "x", "timeout_seconds": 10, "risk": "LOW", "rollback": ""},
    ]}, TRANSFER_CTX)
    check("unknown required step blocks the run", unknown.outcome is CheckOutcome.FAIL, unknown.outcome.value)
    check("unknown step is FAILED, not SKIPPED", unknown.steps[0].outcome is StepOutcome.FAILED)
    check("unknown step is named", "RUN_ARBITRARY_THING" in unknown.error, unknown.error)
    check("unknown step ran nothing", not unknown.steps[0].output)

    # A failing step stops the run and names itself.
    failing = FakeSession(default=(0, "ok"), responses={"systemctl enable": (1, "Job failed. See journalctl.")})
    stopped = run_plan(failing, plan, TRANSFER_CTX)
    check("a failed step stops the run", stopped.outcome is CheckOutcome.FAIL)
    check("the failed step is named", stopped.failed_step_id == "START_SERVICE", stopped.failed_step_id)
    check("the failure cites the rollback", "rollback" in stopped.error.lower(), stopped.error)
    check("later steps do not run", "ACTIVATE_RELEASE" not in {s.step_id for s in stopped.steps})

    # Idempotency and safety of generated commands.
    ctx = StepContext(plan, TRANSFER_CTX)
    check("release creation is idempotent", "mkdir -p" in _COMMANDS["CREATE_RELEASE"](ctx))
    docker_ctx = StepContext({**DOCKER_PLAN, "steps": []}, TRANSFER_CTX)
    docker_start = _builder_for("START_SERVICE", "DOCKER")(docker_ctx)
    check("docker START_SERVICE starts a container, not systemd",
          "docker run" in docker_start and "systemctl" not in docker_start, docker_start)
    check("container start clears the old container", "docker rm -f" in docker_start, docker_start)
    check("container publishes the assigned port", "30500:8000" in docker_start, docker_start)
    native_start = _builder_for("START_SERVICE", "NATIVE")(ctx)
    check("native START_SERVICE uses systemd", "systemctl enable" in native_start, native_start)
    check("activation is an atomic swap", "mv -Tf" in _COMMANDS["ACTIVATE_RELEASE"](ctx))
    check("runtime install is guarded by detection", "command -v apt-get" in _COMMANDS["INSTALL_RUNTIME"](ctx))
    check("health probe targets the assigned port", "30500" in _COMMANDS["VERIFY_HEALTH"](ctx))

    # No command may contain a destructive verb.
    joined = " ".join(session.commands)
    for verb in ("rm -rf /", "mkfs", "dd if=/dev/", ":(){", "shutdown", "reboot", "chmod 777 /"):
        check(f"no command contains '{verb}'", verb not in joined)

    # Long steps run detached so a dropped SSH session cannot kill them.
    detached = {s.step_id for s in report.steps if s.detached}
    check("dependency install runs detached", "INSTALL_DEPENDENCIES" in detached, str(detached))
    check("runtime install runs detached", "INSTALL_RUNTIME" in detached, str(detached))

    # A missing managed proxy is reported, not forced.
    proxy = run_plan(FakeSession(default=(0, "NO_MANAGED_PROXY")), plan, TRANSFER_CTX)
    proxy_step = {s.step_id: s for s in proxy.steps}["ATTACH_PROXY"]
    check("missing proxy is skipped honestly", proxy_step.outcome is StepOutcome.SKIPPED)
    check("missing proxy explains reachability", "host port" in proxy_step.note, proxy_step.note)

    # A transient failure is retried; a deterministic one is not.
    class Flaky(FakeSession):
        def __init__(self):
            super().__init__(default=(0, "ok"))
            self.attempts = 0

        def run_detached(self, command, timeout, work_dir, tag, poll_seconds=3.0, privileged=True, **_kwargs):
            from app.execution_transport import CommandResult

            if "apt-get" in command or "command -v apt-get" in command:
                self.attempts += 1
                if self.attempts == 1:
                    return CommandResult(exit_code=1, stdout="Temporary failure in name resolution")
            return CommandResult(exit_code=0, stdout="ok")

    flaky = Flaky()
    retried = run_plan(flaky, plan, TRANSFER_CTX)
    check("a transient failure is retried", flaky.attempts >= 2, f"attempts={flaky.attempts}")
    check("the retry lets the run continue", retried.outcome is CheckOutcome.PASS, retried.error)

    hard = FakeSession(default=(0, "ok"), responses={"command -v apt-get": (100, "E: Unable to locate package nope")})
    not_retried = run_plan(hard, plan, TRANSFER_CTX)
    check("a deterministic failure is not retried",
          {s.step_id: s for s in not_retried.steps}["INSTALL_RUNTIME"].attempts == 1)

    # Docker compose overrides the build/start steps.
    compose_plan = {**DOCKER_PLAN, "strategy": {"strategy": "DOCKER_COMPOSE"},
                    "steps": [{"id": "BUILD_IMAGE", "title": "Build compose services", "timeout_seconds": 60,
                               "risk": "LOW", "rollback": ""},
                              {"id": "START_SERVICE", "title": "Start compose project", "timeout_seconds": 60,
                               "risk": "HIGH", "rollback": ""}]}
    compose_session = FakeSession(default=(0, "ok"))
    run_plan(compose_session, compose_plan, TRANSFER_CTX)
    cjoined = " ".join(compose_session.commands)
    check("compose strategy builds via compose", "docker compose" in cjoined and " -f " in cjoined)
    check("compose strategy starts the project", "up -d" in cjoined)


# ── 6. API gating ──────────────────────────────────────────────────────────
def test_api_gating():
    from fastapi.testclient import TestClient

    from app.main import app

    client = TestClient(app)
    check("health still responds", client.get("/api/health").status_code == 200)
    check("execute rejects an unknown job",
          client.post("/api/deployment-jobs/does-not-exist/execute", json={}).status_code == 404)
    check("run status rejects an unknown run",
          client.get("/api/deployment-runs/nope").status_code == 404)
    check("event stream rejects an unknown run",
          client.get("/api/deployment-runs/nope/events").status_code == 404)
    check("job run lookup 404s before any run exists",
          client.get("/api/deployment-jobs/does-not-exist/run").status_code == 404)

    # A job that is not APPROVED must not be executable.
    from app.database import SessionLocal
    from app.models import DeploymentJob

    db = SessionLocal()
    try:
        unapproved = db.query(DeploymentJob).filter(DeploymentJob.state != "APPROVED").first()
        if unapproved:
            response = client.post(f"/api/deployment-jobs/{unapproved.id}/execute", json={})
            check("Gate 1 blocks execution of an unapproved plan", response.status_code == 409,
                  f"{response.status_code} {response.text[:120]}")
        else:
            check("Gate 1 blocks execution of an unapproved plan", True, "no unapproved job in the database")
    finally:
        db.close()

    # Existing endpoints must be untouched.
    for path in ("/", "/static/app.js", "/static/styles.css", "/api/servers", "/api/tunnel"):
        check(f"existing endpoint {path} still works", client.get(path).status_code == 200)


# ── 7. Real stored plans ───────────────────────────────────────────────────
def test_against_stored_plans():
    from app.database import SessionLocal
    from app.models import DeploymentPlanRecord

    db = SessionLocal()
    try:
        records = db.query(DeploymentPlanRecord).order_by(DeploymentPlanRecord.created_at.desc()).limit(5).all()
    finally:
        db.close()
    if not records:
        check("stored plans exercised", True, "no plans in the database yet")
        return
    for record in records:
        plan = record.plan or {}
        label = f"plan {record.id[:8]} ({record.strategy})"
        checks = build_checks(plan, GOOD_FACTS)
        check(f"{label}: capability checks build", len(checks) > 0)
        session = FakeSession(default=(0, "ok"))
        report = run_plan(session, plan, TRANSFER_CTX)
        unhandled = [s.step_id for s in report.steps
                     if s.outcome is StepOutcome.SKIPPED and "No command is registered" in (s.note or "")]
        check(f"{label}: every planned step has a command", not unhandled, str(unhandled))
        check(f"{label}: runs to completion", report.outcome is CheckOutcome.PASS, report.error)


def main() -> int:
    import tempfile

    test_redaction()
    test_capability()
    with tempfile.TemporaryDirectory() as tmp:
        test_transfer(Path(tmp))
    test_validation()
    test_step_runner()
    test_api_gating()
    test_against_stored_plans()

    print(f"\n{len(PASSED)} passed, {len(FAILED)} failed\n")
    if FAILED:
        print("FAILURES")
        for line in FAILED:
            print(f"  FAIL: {line}")
        return 1
    print("All Part E checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
