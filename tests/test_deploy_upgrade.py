"""Focused regression coverage for the deployment-pipeline upgrade.

Run with ``python tests/test_deploy_upgrade.py``. These checks do not contact a
server; fake transports make the security and stage contracts observable.
"""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.database import SessionLocal, ensure_environment_schema
from app.env_schema import Confidence, classify, discover_environment_schema
from app.env_store import set_values
from app.environment_stage import validate_environment, write_runtime_env
from app.execution_models import CheckOutcome
from app.execution_transport import CommandResult, Session
from app.models import EnvironmentValue
from app.project_validation import _validate_typescript
from app.step_runner import _effective_timeout


PASSED: list[str] = []
FAILED: list[str] = []


def check(name: str, condition: bool, detail: str = "") -> None:
    (PASSED if condition else FAILED).append(f"{name}{': ' + detail if detail else ''}")


class FakeSession:
    def __init__(self, responses: dict[str, tuple[int, str]] | None = None):
        self.responses = responses or {}
        self.commands: list[str] = []
        self.uploaded: tuple[bytes, str, int] | None = None

    def run(self, command: str, timeout: int = 60, **_kwargs) -> CommandResult:
        self.commands.append(command)
        for marker, (code, output) in self.responses.items():
            if marker in command:
                return CommandResult(exit_code=code, stdout=output, command=command, started_at="now")
        return CommandResult(exit_code=0, stdout="600 root 24", command=command, started_at="now")

    def upload(self, payload: bytes, remote_path: str, mode: int = 0o644) -> int:
        self.uploaded = (payload, remote_path, mode)
        return len(payload)


def test_environment_pipeline() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        (root / ".env.example").write_text("DATABASE_URL=\nOPTIONAL_MODE=local\n", encoding="utf-8")
        (root / "README.md").write_text("`API_TOKEN` is required to start the application.\n", encoding="utf-8")
        (root / "app.py").write_text('os.getenv("FEATURE_FLAG")\n', encoding="utf-8")
        (root / "Dockerfile").write_text("FROM python:3.12\nENV IMAGE_TAG=${IMAGE_TAG}\n", encoding="utf-8")
        (root / ".env").write_text("DATABASE_URL=postgres://secret@host/db\n", encoding="utf-8")

        schema = discover_environment_schema(root)
        by_name = {item.name: item for item in schema.variables}
        check("env example is HIGH", by_name["DATABASE_URL"].confidence is Confidence.HIGH)
        check("Docker interpolation is HIGH", by_name["IMAGE_TAG"].confidence is Confidence.HIGH)
        check("source getenv is MEDIUM", by_name["FEATURE_FLAG"].confidence is Confidence.MEDIUM)
        check("README required is HIGH", by_name["API_TOKEN"].confidence is Confidence.HIGH)
        check("defaults make variables optional", by_name["OPTIONAL_MODE"].has_default)
        check("repository .env is never read", "postgres://secret" not in str(schema.to_payload()))

        classified = {item.name: item for item in classify(schema.variables)}
        check("HIGH no-default variable is required", classified["DATABASE_URL"].required)
        check("MEDIUM variable awaits confirmation", classified["FEATURE_FLAG"].needs_confirmation)
        check("defaulted variable is not required", not classified["OPTIONAL_MODE"].required)

        ensure_environment_schema()
        repository = f"https://example.test/{uuid4()}"
        plan = {
            "detection": {"env_schema": schema.to_payload(), "env_discovery": schema.to_dict()},
            "resources": {"env_file_path": "/opt/launchforge/shared/app.env", "release_directory": "/opt/launchforge/releases/a"},
        }
        db = SessionLocal()
        try:
            missing = validate_environment(db, plan, repository)
            check("missing required values halt", missing.outcome is CheckOutcome.FAIL, str(missing.missing))
            check("structured report contains no value", "postgres://secret" not in missing.model_dump_json())
            set_values(db, repository, {
                "DATABASE_URL": "postgres://real:secret@db/app", "API_TOKEN": "token-value",
                "FEATURE_FLAG": "enabled", "IMAGE_TAG": "current",
            }, confirmed=["FEATURE_FLAG"])
            resolved = validate_environment(db, plan, repository)
            check("stored required values unblock the gate", resolved.outcome is CheckOutcome.PASS, resolved.error)
            check("confirmed MEDIUM no longer awaits confirmation", "FEATURE_FLAG" not in resolved.awaiting_confirmation)
            check("secret values never enter the report", "token-value" not in resolved.model_dump_json())

            remote = FakeSession()
            step = write_runtime_env(db, remote, plan, repository, resolved)
            payload, path, mode = remote.uploaded or (b"", "", 0)
            check("runtime environment generation succeeds", step.outcome.value == "SUCCEEDED", step.note)
            check("runtime environment is outside the release with mode 0600", path == "/opt/launchforge/shared/app.env" and mode == 0o600)
            check("runtime file has values but stage output does not", b"token-value" in payload and "token-value" not in step.output + step.note)
        finally:
            db.query(EnvironmentValue).filter(EnvironmentValue.repository_url == repository).delete()
            db.commit()
            db.close()


def test_typescript_validation() -> None:
    scripted = FakeSession({
        "test -f tsconfig.json": (0, ""),
        "node -e": (0, "typecheck"),
        "npm run typecheck": (0, ""),
    })
    checks = _validate_typescript(scripted, "/release", "package-lock.json", 60)
    check("declared TypeScript script is preferred", len(checks) == 1 and checks[0].outcome is CheckOutcome.PASS)
    check("TypeScript runs through the local project script", any("npm run typecheck" in command for command in scripted.commands))

    fallback = FakeSession({"test -f tsconfig.json": (0, ""), "node -e": (0, "")})
    _validate_typescript(fallback, "/release", "package-lock.json", 60)
    check("TypeScript fallback never uses a global compiler", any("npx --no-install tsc --noEmit" in command for command in fallback.commands))


def test_timeout_and_pipefail() -> None:
    class Settings:
        deployment_install_timeout_seconds = 0

    check("install default has no deployment deadline", _effective_timeout("INSTALL_DEPENDENCIES", 900, Settings()) == 0)
    Settings.deployment_install_timeout_seconds = 123
    check("install timeout is configurable", _effective_timeout("INSTALL_DEPENDENCIES", 900, Settings()) == 123)
    check("other stages keep their plan deadline", _effective_timeout("VERIFY_HEALTH", 180, Settings()) == 180)

    wrapped = Session(host="example", port=22, user="root", client=object())._wrap("pip install -r requirements.txt | tail -n 20", True)
    check("shell pipelines run under pipefail", "set -o pipefail" in wrapped)


def main() -> int:
    test_environment_pipeline()
    test_typescript_validation()
    test_timeout_and_pipefail()
    print(f"\n{len(PASSED)} passed, {len(FAILED)} failed")
    if FAILED:
        print("\nFAILURES")
        for failure in FAILED:
            print(f"  FAIL: {failure}")
        return 1
    print("All deployment upgrade checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
