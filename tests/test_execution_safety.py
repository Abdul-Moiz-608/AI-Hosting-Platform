"""Safety-correction tests for the deployment execution phase.

Covers the six corrections: required-step blocking, SSH host-key pinning,
strategy-correct service startup, LocalVault.decrypt, the preflight/build
distinction, and the read-only preflight mode. No real server is contacted.

Run with: python tests/test_execution_safety.py
"""
from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.execution_models import CheckOutcome, StepOutcome
from app.step_runner import (
    StrategyMismatch, _OBSOLETE_STEPS, _assert_startup_matches_strategy, _builder_for, run_plan,
)

PASSED, FAILED = [], []


def check(name: str, condition: bool, detail: str = "") -> None:
    (PASSED if condition else FAILED).append(f"{name}{f' - {detail}' if detail else ''}")


class FakeSession:
    def __init__(self, responses=None, default=(0, "")):
        self.user = "root"
        self.host_key_fingerprint = "ssh-ed25519 SHA256:fake"
        self.host_key_trusted = True
        self.needs_sudo = False
        self.commands: list[str] = []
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
        return len(data)

    def close(self):
        pass


BASE_RESOURCES = {
    "host_port": 30500, "app_port": 8000, "deployment_path": "/opt/launchforge/demo",
    "release_directory": "/opt/launchforge/demo/releases/abc123",
    "env_file_path": "/opt/launchforge/demo/shared/.env",
    "current_symlink": "/opt/launchforge/demo/current",
    "image_name": "demo:abc123", "container_name": "demo-app",
    "service_name": "demo-app", "app_slug": "demo",
    "health_check_path": "/", "networks": ["launchforge-edge"], "volumes": [],
}
TRANSFER_CTX = {"total_files": 10, "artifact_files": 2, "commit_sha": "a" * 40,
                "compose_file": "docker-compose.yml"}


def _plan(strategy: str, steps: list[dict], runtime: str = "python") -> dict:
    return {
        "strategy": {"strategy": strategy},
        "detection": {"runtime": runtime, "package_manager": "pip", "build_cmd": "make build"},
        "resources": dict(BASE_RESOURCES), "steps": steps, "artifacts": [],
    }


def _step(step_id: str, **kw) -> dict:
    return {"id": step_id, "title": kw.get("title", step_id),
            "timeout_seconds": kw.get("timeout", 60), "risk": kw.get("risk", "LOW"),
            "rollback": kw.get("rollback", "none")}


# ── 1. Unknown required steps block ────────────────────────────────────────
def test_unknown_required_step_blocks():
    plan = _plan("NATIVE", [_step("CHECK_SERVER"), _step("FRANKENSTEIN_STEP"), _step("MARK_SUCCESS")])
    report = run_plan(FakeSession(default=(0, "ok")), plan, TRANSFER_CTX)

    check("unknown required step fails the run", report.outcome is CheckOutcome.FAIL, report.outcome.value)
    check("unknown step is named in the error", "FRANKENSTEIN_STEP" in report.error, report.error)
    check("unknown step is the reported failure", report.failed_step_id == "FRANKENSTEIN_STEP",
          report.failed_step_id)
    outcomes = {s.step_id: s.outcome for s in report.steps}
    check("unknown step is FAILED, not SKIPPED", outcomes.get("FRANKENSTEIN_STEP") is StepOutcome.FAILED,
          str(outcomes))
    check("steps after the unknown one do not run", "MARK_SUCCESS" not in outcomes, str(outcomes))
    check("the error explains why it stopped", "stopped" in report.error.lower(), report.error)

    # An explicitly obsolete step may still be skipped.
    with patch("app.step_runner._OBSOLETE_STEPS", frozenset({"RETIRED_STEP"})):
        ok = run_plan(FakeSession(default=(0, "ok")),
                      _plan("NATIVE", [_step("RETIRED_STEP"), _step("MARK_SUCCESS")]), TRANSFER_CTX)
    by_id = {s.step_id: s for s in ok.steps}
    check("an obsolete step is skipped", by_id["RETIRED_STEP"].outcome is StepOutcome.SKIPPED)
    check("an obsolete step says it is obsolete", "obsolete" in by_id["RETIRED_STEP"].note.lower(),
          by_id["RETIRED_STEP"].note)
    check("the run continues past an obsolete step", ok.outcome is CheckOutcome.PASS, ok.error)
    check("the obsolete allowlist is empty by default", _OBSOLETE_STEPS == frozenset(), str(_OBSOLETE_STEPS))

    # Steps satisfied by an earlier phase are still skipped, not blocked.
    phase_done = run_plan(FakeSession(default=(0, "ok")),
                          _plan("NATIVE", [_step("SYNC_SOURCE"), _step("MARK_SUCCESS")]), TRANSFER_CTX)
    check("a phase-satisfied step is still skipped",
          {s.step_id: s.outcome for s in phase_done.steps}["SYNC_SOURCE"] is StepOutcome.SKIPPED)
    check("a phase-satisfied step does not block", phase_done.outcome is CheckOutcome.PASS)


# ── 2. SSH host-key pinning ────────────────────────────────────────────────
class FakeServer:
    def __init__(self, fingerprint=None):
        self.id = "srv-1"
        self.host = "203.0.113.10"
        self.ssh_port = 22
        self.label = "Test server"
        self.status = "READY"
        self.host_key_fingerprint = fingerprint
        from app.security import LocalVault, generate_ssh_keypair

        self.public_key, private = generate_ssh_keypair()
        self.encrypted_private_key = LocalVault().encrypt(private)


class FakeRemoteKey:
    def __init__(self, blob: bytes):
        self._blob = blob

    def asbytes(self):
        return self._blob

    def get_name(self):
        return "ssh-ed25519"


def _patched_paramiko(remote_blob: bytes, recorder: list):
    """A paramiko stand-in whose server presents ``remote_blob`` as its host key."""
    import paramiko

    class FakeTransport:
        def get_remote_server_key(self):
            return FakeRemoteKey(remote_blob)

    class FakeClient:
        def __init__(self):
            self.closed = False

        def load_system_host_keys(self):
            pass

        def set_missing_host_key_policy(self, policy):
            pass

        def connect(self, **kwargs):
            recorder.append(kwargs.get("username"))

        def get_transport(self):
            return FakeTransport()

        def exec_command(self, command, timeout=None, get_pty=False):
            class Chan:
                def settimeout(self, t):
                    pass

                def recv_exit_status(self):
                    return 0

            class Out:
                channel = Chan()

                def read(self):
                    return b"root\n"

            return None, Out(), Out()

        def close(self):
            self.closed = True

    return patch.object(paramiko, "SSHClient", FakeClient)


def test_host_key_pinning():
    from app.execution_transport import HostKeyMismatch, TransportError, _fingerprint, connect

    trusted_fp = _fingerprint(FakeRemoteKey(b"original-host-key"))

    # First contact: no pin yet, so the connection succeeds and reports the key.
    users: list = []
    with _patched_paramiko(b"original-host-key", users):
        session = connect(FakeServer(fingerprint=None))
    check("first contact connects", session.host_key_fingerprint == trusted_fp, session.host_key_fingerprint)
    check("first contact is marked untrusted-yet", session.host_key_trusted is False)

    # Matching pin: allowed.
    with _patched_paramiko(b"original-host-key", []):
        session = connect(FakeServer(fingerprint=trusted_fp))
    check("matching host key connects", session.host_key_fingerprint == trusted_fp)
    check("matching host key is marked trusted", session.host_key_trusted is True)

    # Changed pin: BLOCKED, not warned.
    raised = None
    with _patched_paramiko(b"different-host-key", []):
        try:
            connect(FakeServer(fingerprint=trusted_fp))
        except HostKeyMismatch as exc:
            raised = exc
    check("a changed host key raises HostKeyMismatch", raised is not None)
    check("HostKeyMismatch is a TransportError", isinstance(raised, TransportError))
    check("the mismatch reports both fingerprints",
          raised is not None and raised.expected == trusted_fp and raised.actual != trusted_fp)
    check("the mismatch tells the user not to deploy",
          raised is not None and "do not deploy" in str(raised).lower(), str(raised))

    # The pinned fingerprint must be persisted on the Server row.
    from app.models import Server

    check("Server stores the trusted fingerprint", hasattr(Server, "host_key_fingerprint"))
    from app.database import engine, ensure_server_schema
    from sqlalchemy import inspect

    # The app runs this at boot; call it here so the check does not depend on
    # whether another test has already imported app.main.
    ensure_server_schema()
    columns = {c["name"] for c in inspect(engine).get_columns("servers")}
    check("the servers table has the fingerprint column", "host_key_fingerprint" in columns, str(sorted(columns)))

    # A mismatch must be refused before any command is sent.
    import app.execution_transport as transport

    sent: list = []
    original_run = transport.Session.run

    def recording_run(self, command, timeout=60, privileged=True):
        sent.append(command)
        return original_run(self, command, timeout, privileged)

    with patch.object(transport.Session, "run", recording_run):
        with _patched_paramiko(b"different-host-key", []):
            try:
                connect(FakeServer(fingerprint=trusted_fp))
            except HostKeyMismatch:
                pass
    check("no command is sent when the host key mismatches", not sent, str(sent))


# ── 3. START_SERVICE follows the approved strategy ─────────────────────────
def test_start_service_matches_strategy():
    from app.step_runner import StepContext

    native = _builder_for("START_SERVICE", "NATIVE")(StepContext(_plan("NATIVE", [])))
    docker = _builder_for("START_SERVICE", "DOCKER")(StepContext(_plan("DOCKER", [], "node.js")))
    compose = _builder_for("START_SERVICE", "DOCKER_COMPOSE")(StepContext(_plan("DOCKER_COMPOSE", [], "node.js")))

    check("native start uses systemd", "systemctl" in native, native)
    check("docker start uses docker run", "docker run" in docker, docker)
    check("docker start never uses systemctl", "systemctl" not in docker, docker)
    check("compose start uses docker compose", "docker compose" in compose and "up -d" in compose, compose)
    check("compose start never uses systemctl", "systemctl" not in compose, compose)

    build_docker = _builder_for("BUILD_IMAGE", "DOCKER")(StepContext(_plan("DOCKER", [], "node.js")))
    build_compose = _builder_for("BUILD_IMAGE", "DOCKER_COMPOSE")(StepContext(_plan("DOCKER_COMPOSE", [], "node.js")))
    check("docker build builds an image", "docker build" in build_docker, build_docker)
    check("compose build builds via compose", "docker compose" in build_compose, build_compose)

    # No systemctl reaches a container deployment through the whole run.
    for strategy in ("DOCKER", "DOCKER_COMPOSE"):
        session = FakeSession(default=(0, "ok"))
        plan = _plan(strategy, [
            _step("PROVISION_RESOURCES"), _step("BUILD_IMAGE"), _step("START_SERVICE"),
            _step("VERIFY_HEALTH"), _step("ACTIVATE_RELEASE"), _step("MARK_SUCCESS"),
        ], "node.js")
        report = run_plan(session, plan, TRANSFER_CTX)
        service_cmds = [c for c in session.commands if "systemctl" in c]
        check(f"{strategy}: run issues no systemctl", not service_cmds, str(service_cmds))
        check(f"{strategy}: run completes", report.outcome is CheckOutcome.PASS, report.error)

    # The guard itself blocks a systemd startup under a container strategy.
    for strategy in ("DOCKER", "DOCKER_COMPOSE"):
        raised = None
        try:
            _assert_startup_matches_strategy("START_SERVICE", strategy, "systemctl enable --now demo-app")
        except StrategyMismatch as exc:
            raised = exc
        check(f"{strategy}: guard rejects a systemd startup", raised is not None)
        check(f"{strategy}: guard names the strategy", raised is not None and strategy.replace("_", " ").title()
              .replace("Docker Compose", "Docker Compose") in str(raised) or strategy in str(raised),
              str(raised))
    # The guard leaves native alone.
    _assert_startup_matches_strategy("START_SERVICE", "NATIVE", "systemctl enable --now demo-app")
    check("guard allows systemd for native", True)
    # The proxy step may still reload a proxy under any strategy.
    _assert_startup_matches_strategy("ATTACH_PROXY", "DOCKER", "systemctl reload caddy")
    check("guard does not touch the proxy step", True)

    # A container plan that resolves INSTALL_SERVICE_UNIT is blocked, not run.
    session = FakeSession(default=(0, "ok"))
    report = run_plan(session, _plan("DOCKER", [_step("INSTALL_SERVICE_UNIT")], "node.js"), TRANSFER_CTX)
    check("container plan blocks a systemd unit install", report.outcome is CheckOutcome.FAIL, report.error)
    check("no systemd unit is installed", not [c for c in session.commands if "systemd" in c],
          str(session.commands))


# ── 4. LocalVault.decrypt ──────────────────────────────────────────────────
def test_vault_decrypt():
    from cryptography.fernet import Fernet, InvalidToken

    from app.security import LocalVault

    vault = LocalVault()
    secret = b"-----BEGIN OPENSSH PRIVATE KEY-----\nsensitive\n-----END OPENSSH PRIVATE KEY-----\n"

    # Valid ciphertext round-trips.
    ciphertext = vault.encrypt(secret)
    check("decrypt returns the original bytes", vault.decrypt(ciphertext) == secret)
    check("ciphertext is not the plaintext", secret.decode() not in ciphertext)

    # Wrong key.
    foreign = Fernet(Fernet.generate_key()).encrypt(secret).decode()
    raised = None
    try:
        vault.decrypt(foreign)
    except Exception as exc:
        raised = exc
    check("decrypt rejects ciphertext from another key", isinstance(raised, InvalidToken),
          type(raised).__name__)
    check("the wrong-key error leaks no plaintext", "sensitive" not in str(raised), str(raised))

    # Corrupted ciphertext.
    for label, corrupted in (
        ("truncated", ciphertext[:-8]),
        ("flipped tail", ciphertext[:-6] + "AAAAAA"),
        ("empty", ""),
        ("not base64", "!!!not-a-token!!!"),
    ):
        raised = None
        try:
            vault.decrypt(corrupted)
        except Exception as exc:
            raised = exc
        check(f"decrypt rejects {label} ciphertext", raised is not None, "no error raised")
        check(f"the {label} error leaks no plaintext", "sensitive" not in str(raised or ""), str(raised))

    # Missing / invalid stored master key.
    import app.security as security

    class BadSettings:
        vault_master_key = ""

    for label, key in (("missing", ""), ("too short", "abc"), ("not base64", "!" * 44)):
        class Settings:
            vault_master_key = key

        raised = None
        with patch.object(security, "get_settings", lambda: Settings()):
            try:
                security.LocalVault()
            except Exception as exc:
                raised = exc
        check(f"a {label} master key is rejected at construction", isinstance(raised, (ValueError, TypeError)),
              f"{type(raised).__name__}: {raised}")

    # A decrypted value must never surface in a transport error.
    from app.execution_transport import TransportError, connect

    class Broken(FakeServer):
        def __init__(self):
            super().__init__()
            # Valid Fernet ciphertext whose plaintext is not an SSH key.
            self.encrypted_private_key = LocalVault().encrypt(b"NOT-A-KEY-but-secret-value")

    raised = None
    try:
        connect(Broken())
    except TransportError as exc:
        raised = exc
    check("an unusable key raises TransportError", raised is not None)
    message = f"{raised}{getattr(raised, '__cause__', '')}{getattr(raised, '__context__', '')}"
    check("the error exposes no decrypted material", "NOT-A-KEY-but-secret-value" not in message, message[:200])
    check("the decrypt failure is not chained to the ciphertext",
          raised is not None and raised.__cause__ is None, repr(getattr(raised, "__cause__", None)))

    # Redaction still covers key material that reaches an event.
    from app.transparency import redact

    check("redact removes private key blocks", "sensitive" not in redact(secret.decode()))
    check("redact removes a key under a secret-named field",
          "sensitive" not in str(redact({"private_key": secret.decode()})))


# ── 5. Preflight validation vs build completion ────────────────────────────
def test_preflight_vs_build_language():
    from app.execution_pipeline import _BUILD_STEPS, _step_message

    validation_msg = _step_message("step.end", "INSTALL_DEPENDENCIES", {
        "title": "Install dependencies", "outcome": "SUCCEEDED", "duration_seconds": 4,
    })
    build_msg = _step_message("step.end", "BUILD_IMAGE", {
        "title": "Build container image", "outcome": "SUCCEEDED", "duration_seconds": 30,
    })
    check("build steps are identified", _BUILD_STEPS == frozenset({"BUILD_IMAGE", "BUILD_APPLICATION"}),
          str(_BUILD_STEPS))
    check("a build reports 'Build completed successfully'",
          "Build completed successfully" in build_msg, build_msg)
    check("a non-build step does not claim a build",
          "Build completed successfully" not in validation_msg, validation_msg)

    js = (Path(__file__).resolve().parent.parent / "app/static/app.js").read_text(encoding="utf-8")
    html = (Path(__file__).resolve().parent.parent / "app/static/index.html").read_text(encoding="utf-8")
    check("the UI labels the stage 'Preflight validation'", "Preflight validation" in html)
    check("the UI reports preflight passing distinctly", "Preflight validation passed" in js, "")
    check("the UI reports build completion distinctly", "Build completed successfully" in js, "")
    check("the UI knows which steps are builds", "BUILD_STEP_IDS" in js)
    check("the UI explains the build runs once", "build runs once" in html)

    # The build must not be run during validation.
    from app.project_validation import validate_project

    for strategy in ("DOCKER", "DOCKER_COMPOSE", "NATIVE"):
        session = FakeSession(default=(0, ""))
        validate_project(session, _plan(strategy, [], "python"))
        joined = " ".join(session.commands)
        real_builds = [marker for marker in ("docker build -t", "docker compose build", "make build",
                                             "npm run build", "npm ci --omit", "pip install -r")
                       if marker in joined]
        check(f"{strategy}: validation runs no real build", not real_builds, str(real_builds))
    docker_session = FakeSession(default=(0, ""))
    validate_project(docker_session, _plan("DOCKER", [], "python"))
    check("docker validation uses --check, not a build",
          "--check" in " ".join(docker_session.commands), "")


# ── 6. Read-only preflight mode ────────────────────────────────────────────
def test_readonly_preflight():
    from app.capability_scanner import _PROBE, build_checks, scan
    from app.execution_pipeline import preflight

    facts = {
        "arch": "x86_64", "ram_mb": "2048", "disk_free_mb": "40000", "disk_target": "/opt",
        "release_writable": "yes", "cpu_cores": "2", "python3": "3.11", "pip3": "pip 23", "venv": "present", "ca_certs": "present",
        "systemd": "present", "curl": "present", "tar": "present", "pkg": "apt",
        "listening": "22,80", "gpu": "",
    }
    checks = build_checks(_plan("NATIVE", []), facts)
    keys = {c.key for c in checks}
    for required in ("cpu_arch", "ram", "disk", "release_permissions", "port_app", "tar"):
        check(f"preflight covers {required}", required in keys, str(sorted(keys)))
    check("preflight probes release-directory permissions", "release_writable" in _PROBE)

    not_writable = build_checks(_plan("NATIVE", []), {**facts, "release_writable": "no"})
    perm = next(c for c in not_writable if c.key == "release_permissions")
    check("an unwritable release path blocks", perm.outcome is CheckOutcome.FAIL, perm.outcome.value)
    check("the permission failure has a remedy", bool(perm.remedy), perm.remedy)

    # The probe must not install, start, or modify anything.
    probe_session = FakeSession(default=(0, "\n".join(f"{k}={v}" for k, v in facts.items())))
    scan(probe_session, _plan("NATIVE", []), "srv-1")
    joined = " ".join(probe_session.commands)
    for verb in ("apt-get install", "dnf install", "npm install", "pip install", "docker run",
                 "docker build", "systemctl start", "systemctl enable", "tar -xzf", "mkdir -p",
                 "rm -f", "ln -sfn", "git clone"):
        check(f"preflight probe does not run '{verb}'", verb not in joined, verb)

    # preflight() must open a session, scan, and close - nothing else.
    session = FakeSession(default=(0, "\n".join(f"{k}={v}" for k, v in facts.items())))
    session.host_key_trusted = False
    server = FakeServer(fingerprint=None)
    committed = {"count": 0}

    class FakeDb:
        class Query:
            def filter(self, *_args):
                return self

            def order_by(self, *_args):
                return self

            def all(self):
                return []

        def query(self, *_args):
            return self.Query()

        def commit(self):
            committed["count"] += 1

        def rollback(self):
            pass

    with patch("app.execution_pipeline.connect", return_value=session):
        result = preflight(FakeDb(), server, _plan("NATIVE", []))
    check("preflight declares itself read-only", result.get("read_only") is True, str(result.keys()))
    check("preflight returns the capability report", bool(result.get("capability")))
    check("preflight reports the ssh user", result.get("ssh_user") == "root")
    check("preflight reports the fingerprint", bool(result.get("host_key_fingerprint")))
    check("preflight pins the fingerprint on first contact",
          server.host_key_fingerprint == session.host_key_fingerprint, str(server.host_key_fingerprint))
    check("preflight persisted the pin", committed["count"] == 1, str(committed))
    check("preflight transfers nothing",
          not [c for c in session.commands if "tar" in c and "-x" in c], str(session.commands[:3]))

    # The route exists and refuses an unknown job.
    from fastapi.testclient import TestClient

    from app.main import app

    client = TestClient(app)
    response = client.post("/api/deployment-jobs/does-not-exist/preflight", json={})
    check("the preflight route exists", response.status_code != 404 or "not found" in response.text.lower(),
          str(response.status_code))
    check("preflight rejects an unknown job", response.status_code == 404, str(response.status_code))
    paths = {getattr(r, "path", "") for r in app.routes}
    check("the preflight route is registered",
          "/api/deployment-jobs/{job_id}/preflight" in paths, "")


def main() -> int:
    test_unknown_required_step_blocks()
    test_host_key_pinning()
    test_start_service_matches_strategy()
    test_vault_decrypt()
    test_preflight_vs_build_language()
    test_readonly_preflight()

    print(f"\n{len(PASSED)} passed, {len(FAILED)} failed\n")
    if FAILED:
        print("FAILURES")
        for line in FAILED:
            print(f"  FAIL: {line}")
        return 1
    print("All safety-correction checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
