"""Doctor entrypoint/package remediations + taxonomy gaps.

Regression: a FastAPI crash-loop (uvicorn "Error loading ASGI app. Could
not import module \\"app.main\\"") was classified as a generic SYSTEMD
restart/manual action.  It is a LaunchForge-generated entrypoint defect:
REPAIR_ENTRYPOINT rescans the release tree (AST only, user code never
imported or mutated), regenerates deploy/launchforge-launcher.sh + the
unit ExecStart, restarts the owned service and continues in-run.

Template execution tests run the exact rendered shell against temp
release layouts with a PATH-stubbed systemctl/journalctl and a
LAUNCHFORGE_SYSTEMD_UNIT_DIR override, so no real systemd is touched.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.command_policy import (
    PYTHON_PACKAGE_ALLOWLIST, PolicyViolation, classify_failure,
    render_command, validate_request,
)

PLAN = {
    "resources": {
        "host_port": 30500, "app_port": 8000,
        "deployment_path": "/opt/launchforge/demo",
        "release_directory": "/opt/launchforge/demo/releases/abc123",
        "current_symlink": "/opt/launchforge/demo/current",
        "env_file_path": "/opt/launchforge/demo/shared/.env",
        "service_name": "launchforge-demo", "app_slug": "demo",
        "service_user": "launchforge-demo", "health_check_path": "/",
    },
}
RELEASE = PLAN["resources"]["release_directory"]


def diagnose(step, output):
    diagnosis = classify_failure(step, output, PLAN)
    assert diagnosis is not None, (step, output)
    if diagnosis.remediation_id:
        validate_request(diagnosis.request())  # passes the strict gate
    return diagnosis


# ── Classification: entrypoint before generic systemd/module ───────────────

@pytest.mark.parametrize("output", [
    'ERROR: Error loading ASGI app. Could not import module "app.main".\n'
    "launchforge-demo.service: Main process exited, code=exited, "
    "status=1/FAILURE\nlaunchforge-demo.service: Failed to start",
    "ModuleNotFoundError: No module named 'app'",
    "ModuleNotFoundError: No module named 'backend.server'",
    "ModuleNotFoundError: No module named 'src.main'",
    "Error: Failed to find Flask application or factory in module 'app'",
    "ModuleNotFoundError: No module named 'myproject.wsgi'",
    "ImportError: cannot import name 'app' from 'app.main' "
    "(/opt/launchforge/demo/releases/abc123/app/main.py)",
    "ModuleNotFoundError: No module named 'App' "
    "(case-sensitive filesystem: 'app' exists with different case)",
    "Error: Cannot find module './server'\n"
    "    at Function.executeUserEntryPoint [as runMain] "
    "(node:internal/modules/run_main:164:12)",
    "Error: Cannot find module '/opt/launchforge/demo/releases/abc123/index.js'",
    # Uvicorn target named only by the collected ExecStart evidence.
    "ExecStart=/opt/launchforge/demo/releases/abc123/.venv/bin/uvicorn "
    "myproj.main:app --host 0.0.0.0 --port 30500\n"
    "ModuleNotFoundError: No module named 'myproj'",
])
def test_entrypoint_failures_repair_entrypoint(output):
    diagnosis = diagnose("VERIFY_HEALTH", output)
    assert diagnosis.classification == "ENTRYPOINT"
    assert diagnosis.owner == "LAUNCHFORGE"
    assert diagnosis.confidence == 0.95
    assert diagnosis.remediation_id == "REPAIR_ENTRYPOINT"
    assert diagnosis.params == {
        "service": "launchforge-demo", "release": RELEASE,
        "slug": "demo", "port": 30500}
    assert "AI Doctor" in diagnosis.next_action


def test_entrypoint_with_missing_package_installs_package_first():
    diagnosis = diagnose(
        "START_SERVICE",
        "ERROR: Error loading ASGI app\n"
        "ModuleNotFoundError: No module named 'fastapi'")
    assert diagnosis.remediation_id == "INSTALL_PYTHON_PACKAGE"
    assert diagnosis.params == {"release": RELEASE, "package": "fastapi"}


@pytest.mark.parametrize("module,distribution", [
    ("yaml", "PyYAML"), ("PIL", "Pillow"), ("cv2", "opencv-python-headless"),
    ("sklearn", "scikit-learn"), ("dotenv", "python-dotenv"),
    ("jwt", "PyJWT"), ("bs4", "beautifulsoup4"), ("redis", "redis"),
])
def test_known_module_installs_allowlisted_package(module, distribution):
    diagnosis = diagnose(
        "START_SERVICE", f"ModuleNotFoundError: No module named '{module}'")
    assert diagnosis.remediation_id == "INSTALL_PYTHON_PACKAGE"
    assert diagnosis.owner == "INFRA"
    assert diagnosis.params == {"release": RELEASE, "package": distribution}


def test_unknown_module_reinstalls_declared_dependencies():
    diagnosis = diagnose(
        "START_SERVICE", "ModuleNotFoundError: No module named 'someunknownpkg'")
    assert diagnosis.remediation_id == "REINSTALL_PYTHON_DEPENDENCIES"


def test_node_relative_non_entry_file_stays_user():
    diagnosis = diagnose(
        "START_SERVICE", "Error: Cannot find module './utils/db'")
    assert diagnosis.owner == "USER"
    assert diagnosis.remediation_id is None
    assert "case-sensitive" in diagnosis.next_action


def test_cannot_import_from_third_party_stays_user():
    diagnosis = diagnose(
        "START_SERVICE",
        "Traceback (most recent call last):\n"
        "ImportError: cannot import name 'Nope' from 'flask'")
    assert diagnosis.owner == "USER"
    assert diagnosis.remediation_id is None


# ── Classification: taxonomy gaps ──────────────────────────────────────────

def test_syntax_error_is_user_with_exact_line_even_inside_asgi_wrapper():
    diagnosis = diagnose(
        "START_SERVICE",
        'ERROR: Error loading ASGI app\n'
        '  File "/opt/launchforge/demo/releases/abc123/main.py", line 7\n'
        "SyntaxError: invalid syntax")
    assert diagnosis.owner == "USER"
    assert diagnosis.remediation_id is None
    assert diagnosis.signature == "syntax-error"
    assert "main.py:7" in diagnosis.root_cause
    assert "main.py:7" in diagnosis.next_action


def test_missing_database_url_is_environment_user_exact():
    diagnosis = diagnose("START_SERVICE", "RuntimeError: DATABASE_URL is not set")
    assert diagnosis.classification == "ENVIRONMENT"
    assert diagnosis.owner == "USER"
    assert diagnosis.remediation_id is None
    assert "Set DATABASE_URL" in diagnosis.next_action


def test_local_postgres_refused_is_exact_database_action():
    diagnosis = diagnose(
        "START_SERVICE",
        "psycopg2.OperationalError: connection to server at "
        '"127.0.0.1", port 5432 failed: Connection refused')
    assert diagnosis.classification == "DATABASE"
    assert diagnosis.owner == "USER"
    assert "systemctl start postgresql" in diagnosis.next_action
    assert "DATABASE_URL" in diagnosis.next_action


def test_database_auth_and_missing_database_distinguished():
    auth = diagnose("START_SERVICE",
                    'FATAL: password authentication failed for user "app"')
    assert auth.signature == "database-auth"
    missing = diagnose("START_SERVICE",
                       'FATAL: database "shop" does not exist')
    assert missing.signature == "database-missing"
    assert "shop" in missing.next_action
    redis = diagnose("START_SERVICE",
                     "redis.exceptions.ConnectionError: Error 111 connecting "
                     "to 127.0.0.1:6379. Connection refused.")
    assert redis.classification == "CACHE"
    assert "REDIS_URL" in redis.next_action


def test_bad_interpreter_crlf_repairs_launcher():
    diagnosis = diagnose(
        "START_SERVICE",
        "/bin/sh: deploy/start.sh: /bin/bash^M: bad interpreter: "
        "No such file or directory")
    assert diagnosis.remediation_id == "REPAIR_LAUNCHER"
    assert diagnosis.signature == "bad-interpreter-crlf"


def test_config_parse_generated_vs_user():
    user = diagnose("BUILD_APPLICATION",
                    "json.decoder.JSONDecodeError: Expecting value: line 1 "
                    "column 1 (char 0) in package.json")
    assert user.owner == "USER"
    assert "package.json" in user.next_action
    generated = diagnose(
        "START_SERVICE",
        "failed to parse deploy/launchforge-config.json: "
        "JSONDecodeError: Expecting value")
    assert generated.owner == "LAUNCHFORGE"
    assert "no project change" in generated.next_action


def test_native_library_exact_system_package():
    diagnosis = diagnose(
        "START_SERVICE",
        "ImportError: libGL.so.1: cannot open shared object file: "
        "No such file or directory")
    assert diagnosis.classification == "NATIVE_DEPENDENCY"
    assert "libgl1" in diagnosis.next_action


def test_user_file_not_found_exact_path():
    diagnosis = diagnose(
        "START_SERVICE",
        "FileNotFoundError: [Errno 2] No such file or directory: "
        "'templates/index.html'")
    assert diagnosis.owner == "USER"
    assert "templates/index.html" in diagnosis.next_action


# ── Policy gate: typed package parameter ───────────────────────────────────

def test_package_param_canonicalizes_and_rejects_arbitrary():
    spec, params = validate_request({
        "remediationId": "INSTALL_PYTHON_PACKAGE", "owner": "INFRA",
        "confidence": 0.95,
        "params": {"release": RELEASE, "package": "yaml"}})
    assert params["package"] == "PyYAML"
    command = render_command(spec, params, PLAN)
    assert ".venv/bin/pip install" in command and "PyYAML" in command
    for evil in ("requests; rm -rf /", "https://evil.example/pkg.whl",
                 "requests==2.0", "totally-unknown-package", "yaml[extra]"):
        with pytest.raises(PolicyViolation):
            validate_request({
                "remediationId": "INSTALL_PYTHON_PACKAGE", "owner": "INFRA",
                "confidence": 0.95,
                "params": {"release": RELEASE, "package": evil}})
    # The allowlist covers every mapping the Doctor taxonomy promises.
    for import_name in ("yaml", "PIL", "cv2", "sklearn", "dotenv", "jose",
                        "multipart", "email_validator", "jwt", "Crypto",
                        "bs4", "dateutil", "MySQLdb", "psycopg2", "redis",
                        "celery", "uvicorn", "gunicorn", "fastapi", "flask",
                        "django", "httpx", "requests", "pydantic",
                        "sqlalchemy", "alembic", "passlib", "bcrypt",
                        "cryptography", "aiofiles", "jinja2", "starlette",
                        "websockets", "uvloop", "httptools", "watchfiles",
                        "orjson", "ujson", "numpy", "pandas"):
        assert import_name in PYTHON_PACKAGE_ALLOWLIST


def test_new_templates_are_valid_shell():
    for remediation_id, params in (
            ("REPAIR_ENTRYPOINT", {"service": "launchforge-demo",
                                   "release": RELEASE, "slug": "demo",
                                   "port": 30500}),
            ("INSTALL_PYTHON_PACKAGE", {"release": RELEASE,
                                        "package": "PyYAML"})):
        spec, validated = validate_request({
            "remediationId": remediation_id, "owner": "LAUNCHFORGE",
            "confidence": 0.95, "params": params})
        command = render_command(spec, validated, PLAN)
        result = subprocess.run(["bash", "-n"], input=command,
                                capture_output=True, text=True)
        assert result.returncode == 0, result.stderr


# ── Template execution against temp release layouts ────────────────────────

def write(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def snapshot(release: Path) -> dict[str, str]:
    return {
        str(p.relative_to(release)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(release.rglob("*"))
        if p.is_file() and "deploy" not in p.relative_to(release).parts
        and ".venv" not in p.relative_to(release).parts
    }


def run_entrypoint_repair(tmp_path: Path, release: Path):
    stub_bin = tmp_path / "stub-bin"
    stub_bin.mkdir(exist_ok=True)
    log = tmp_path / "systemctl.log"
    for tool in ("systemctl", "journalctl"):
        stub = write(stub_bin / tool,
                     "#!/bin/sh\n"
                     f'echo "{tool} $@" >> {log}\n'
                     'if [ "$1" = "is-active" ]; then echo active; fi\n'
                     "exit 0\n")
        stub.chmod(0o755)
    unit_dir = tmp_path / "units"
    unit_dir.mkdir(exist_ok=True)
    unit = write(unit_dir / "launchforge-demo.service",
                 "[Unit]\nDescription=demo\nAfter=network.target\n\n"
                 "[Service]\nType=simple\nUser=launchforge-demo\n"
                 "Environment=FOO=bar\n"
                 f"WorkingDirectory={release}/old\n"
                 "ExecStart=/bin/sh -c 'uvicorn app.main:app'\n"
                 "Restart=on-failure\n\n"
                 "[Install]\nWantedBy=multi-user.target\n")
    spec, params = validate_request({
        "remediationId": "REPAIR_ENTRYPOINT", "owner": "LAUNCHFORGE",
        "confidence": 0.95,
        "params": {"service": "launchforge-demo", "release": str(release),
                   "slug": "demo", "port": 30500}})
    command = render_command(spec, params, PLAN)
    env = dict(os.environ)
    env["PATH"] = f"{stub_bin}:{env['PATH']}"
    env["LAUNCHFORGE_SYSTEMD_UNIT_DIR"] = str(unit_dir)
    before = snapshot(release)
    result = subprocess.run(["bash", "-c", command], capture_output=True,
                            text=True, env=env, timeout=60)
    return result, unit, log, before


def assert_repaired(tmp_path, release, result, unit, log, before,
                    target, framework, pythonpath):
    assert result.returncode == 0, result.stdout + result.stderr
    assert "LAUNCHFORGE_ENTRYPOINT_DISCOVERED" in result.stdout
    assert f"target={target}" in result.stdout
    marker = json.loads(
        (release / "deploy/launchforge-entrypoint.json").read_text())
    assert marker["target"] == target
    assert marker["framework"] == framework
    assert marker["pythonpath"] == pythonpath
    assert marker["port"] == 30500
    launcher = release / "deploy/launchforge-launcher.sh"
    content = launcher.read_text()
    assert "\r" not in content
    assert 'PORT="${PORT:-30500}"' in content
    assert "0.0.0.0" in content
    assert stat.S_IMODE(launcher.stat().st_mode) & 0o111
    check = subprocess.run(["bash", "-n", str(launcher)],
                           capture_output=True, text=True)
    assert check.returncode == 0, check.stderr
    unit_text = unit.read_text()
    assert f"ExecStart=/bin/sh {release}/deploy/launchforge-launcher.sh" \
        in unit_text
    assert f"WorkingDirectory={release}" in unit_text
    assert "Environment=PORT=30500" in unit_text
    assert "User=launchforge-demo" in unit_text       # preserved
    assert "Environment=FOO=bar" in unit_text          # preserved
    assert "app.main:app" not in unit_text             # old target gone
    calls = log.read_text()
    assert "systemctl daemon-reload" in calls
    assert "systemctl reset-failed launchforge-demo" in calls
    assert "systemctl restart launchforge-demo" in calls
    assert snapshot(release) == before                 # user code untouched
    return content


def test_repair_main_py_fastapi_and_launcher_executes(tmp_path):
    release = tmp_path / "release"
    write(release / "main.py",
          "from fastapi import FastAPI\n\napp = FastAPI()\n")
    write(release / "requirements.txt", "fastapi\nuvicorn\n")
    # Fake venv uvicorn proves the launcher execs the right server/target.
    uvicorn = write(release / ".venv/bin/uvicorn",
                    '#!/bin/sh\necho "UVICORN $@ PORT=$PORT PYTHONPATH=$PYTHONPATH"\n')
    uvicorn.chmod(0o755)
    result, unit, log, before = run_entrypoint_repair(tmp_path, release)
    content = assert_repaired(tmp_path, release, result, unit, log, before,
                              "main:app", "fastapi", ".")
    assert "main:app" in content and ".venv/bin/uvicorn" in content
    env = dict(os.environ, PORT="3999")
    run = subprocess.run(
        ["/bin/sh", str(release / "deploy/launchforge-launcher.sh")],
        capture_output=True, text=True, env=env, timeout=30)
    assert run.returncode == 0, run.stderr
    assert "UVICORN main:app --host 0.0.0.0 --port 3999" in run.stdout
    assert f"PYTHONPATH={release}" in run.stdout


def test_repair_src_app_py_flask(tmp_path):
    release = tmp_path / "release"
    write(release / "src/app.py",
          "from flask import Flask\n\napplication = Flask(__name__)\n")
    result, unit, log, before = run_entrypoint_repair(tmp_path, release)
    content = assert_repaired(tmp_path, release, result, unit, log, before,
                              "app:application", "flask", "src")
    assert f"cd {release}/src" in content
    assert "gunicorn" in content and "flask" in content


def test_repair_backend_server_py_fastapi(tmp_path):
    release = tmp_path / "release"
    write(release / "backend/server.py",
          "from fastapi import FastAPI\n\napi = FastAPI()\n")
    write(release / "backend/utils.py", "VALUE = 1\n")
    result, unit, log, before = run_entrypoint_repair(tmp_path, release)
    content = assert_repaired(tmp_path, release, result, unit, log, before,
                              "server:api", "fastapi", "backend")
    assert f"PYTHONPATH={release}/backend" in content


def test_repair_package_layout_and_django_wsgi(tmp_path):
    release = tmp_path / "release"
    write(release / "app/__init__.py", "")
    write(release / "app/main.py",
          "from fastapi import FastAPI\n\napp = FastAPI()\n")
    result, unit, log, before = run_entrypoint_repair(tmp_path, release)
    assert_repaired(tmp_path, release, result, unit, log, before,
                    "app.main:app", "fastapi", ".")

    django_release = tmp_path / "django-release"
    write(django_release / "myproject/__init__.py", "")
    write(django_release / "myproject/wsgi.py",
          "import os\nfrom django.core.wsgi import get_wsgi_application\n"
          "os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'myproject.settings')\n"
          "application = get_wsgi_application()\n")
    write(django_release / "manage.py", "#!/usr/bin/env python\n")
    result, unit, log, before = run_entrypoint_repair(tmp_path, django_release)
    content = assert_repaired(tmp_path, django_release, result, unit, log,
                              before, "myproject.wsgi:application",
                              "django-wsgi", ".")
    assert "gunicorn" in content


def test_repair_node_package_json_main_and_fallback(tmp_path):
    release = tmp_path / "release"
    write(release / "package.json",
          json.dumps({"name": "demo", "main": "src/index.js",
                      "scripts": {"start": "node src/index.js"}}))
    write(release / "src/index.js", "require('http').createServer().listen(process.env.PORT);\n")
    result, unit, log, before = run_entrypoint_repair(tmp_path, release)
    content = assert_repaired(tmp_path, release, result, unit, log, before,
                              "src/index.js", "node", ".")
    assert f"exec node {release}/src/index.js" in content

    fallback = tmp_path / "fallback-release"
    write(fallback / "server.js", "console.log('hi');\n")
    result, unit, log, before = run_entrypoint_repair(tmp_path, fallback)
    assert_repaired(tmp_path, fallback, result, unit, log, before,
                    "server.js", "node", ".")


def test_repair_flask_factory_and_node_start_script(tmp_path):
    release = tmp_path / "release"
    write(release / "app.py",
          "from flask import Flask\n\n"
          "def create_app():\n    return Flask(__name__)\n")
    result, unit, log, before = run_entrypoint_repair(tmp_path, release)
    content = assert_repaired(tmp_path, release, result, unit, log, before,
                              "app:create_app", "factory", ".")
    assert "app:create_app()" in content  # gunicorn factory call syntax

    node_release = tmp_path / "node-release"
    write(node_release / "package.json",
          json.dumps({"name": "demo", "main": "missing.js",
                      "scripts": {"start": "node server.js"}}))
    write(node_release / "server.js", "console.log('hi');\n")
    result, unit, log, before = run_entrypoint_repair(tmp_path, node_release)
    assert_repaired(tmp_path, node_release, result, unit, log, before,
                    "server.js", "node", ".")


def test_repair_no_entrypoint_exits_1_with_candidate_evidence(tmp_path):
    release = tmp_path / "release"
    write(release / "utils.py", "VALUE = 1\n")
    write(release / "README.md", "# demo\n")
    result, unit, log, before = run_entrypoint_repair(tmp_path, release)
    assert result.returncode == 1
    assert "LAUNCHFORGE_ENTRYPOINT_NOT_FOUND" in result.stderr
    assert "utils.py" in result.stderr          # candidate evidence listed
    assert not (release / "deploy/launchforge-launcher.sh").exists()
    assert not (release / "deploy/launchforge-entrypoint.json").exists()
    assert "restart" not in (log.read_text() if log.exists() else "")
    assert snapshot(release) == before


def test_install_python_package_template_executes_into_venv(tmp_path):
    release = tmp_path / "release"
    release.mkdir()
    pip_log = tmp_path / "pip.log"
    pip = write(release / ".venv/bin/pip",
                f'#!/bin/sh\necho "pip $@" >> {pip_log}\n')
    pip.chmod(0o755)
    spec, params = validate_request({
        "remediationId": "INSTALL_PYTHON_PACKAGE", "owner": "INFRA",
        "confidence": 0.95,
        "params": {"release": str(release), "package": "yaml"}})
    result = subprocess.run(
        ["bash", "-c", render_command(spec, params, PLAN)],
        capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "install --disable-pip-version-check PyYAML" in pip_log.read_text()
    assert "installed PyYAML into the release venv" in result.stdout
