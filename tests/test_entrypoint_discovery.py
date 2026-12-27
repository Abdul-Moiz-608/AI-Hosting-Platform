"""Entrypoint auto-discovery: the app object that actually exists wins.

Regression context: analysis hardcoded ``uvicorn app.main:app`` (and
``flask --app app``), so a FastAPI repository with ``main.py`` at the root
crash-looped with "Could not import module app.main".
"""
import json
from pathlib import Path

from app.deployment_artifacts import TemplateContext
from app.deployment_models import DeploymentStrategy, ResourceAssignment
from app.entrypoint_discovery import (
    best_entrypoint, discover_entrypoints, start_command_for,
)
from app.repository_analysis import analyze_repository


def _write(root: Path, files: dict[str, str]) -> Path:
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    return root


FASTAPI_APP = "from fastapi import FastAPI\n\napp = FastAPI()\n\n\n@app.get('/')\ndef root():\n    return {'ok': True}\n"
FLASK_APP = "from flask import Flask\n\napp = Flask(__name__)\n\n\n@app.route('/')\ndef root():\n    return 'ok'\n"


# ── Python layouts ─────────────────────────────────────────────────────────

def test_fastapi_main_at_root(tmp_path: Path) -> None:
    _write(tmp_path, {"main.py": FASTAPI_APP, "requirements.txt": "fastapi\nuvicorn\n"})
    entry = best_entrypoint(tmp_path, "FastAPI")
    assert entry is not None
    assert entry["module"] == "main" and entry["attr"] == "app"
    assert entry["working_subdir"] == "" and entry["pythonpath"] == ""
    assert start_command_for(entry) == "uvicorn main:app --host 0.0.0.0 --port ${PORT}"

    detection = analyze_repository(tmp_path)
    assert detection.framework == "FastAPI"
    assert detection.start_cmd == "uvicorn main:app --host 0.0.0.0 --port ${PORT}"
    assert "app.main" not in (detection.start_cmd or "")
    assert detection.entrypoint["file"] == "main.py"


def test_fastapi_src_layout(tmp_path: Path) -> None:
    _write(tmp_path, {"src/app.py": FASTAPI_APP, "requirements.txt": "fastapi\nuvicorn\n"})
    detection = analyze_repository(tmp_path)
    assert detection.entrypoint["module"] == "app"
    assert detection.entrypoint["pythonpath"] == "src"
    assert detection.entrypoint["working_subdir"] == "src"
    assert detection.start_cmd == "PYTHONPATH=src uvicorn app:app --host 0.0.0.0 --port ${PORT}"


def test_fastapi_backend_server(tmp_path: Path) -> None:
    _write(tmp_path, {
        "backend/server.py": FASTAPI_APP + "\nimport models  # sibling import\n",
        "backend/models.py": "",
        "requirements.txt": "fastapi\nuvicorn\n",
    })
    detection = analyze_repository(tmp_path)
    assert detection.entrypoint["file"] == "backend/server.py"
    assert detection.start_cmd == \
        "PYTHONPATH=backend uvicorn server:app --host 0.0.0.0 --port ${PORT}"


def test_fastapi_app_package(tmp_path: Path) -> None:
    _write(tmp_path, {
        "app/__init__.py": "",
        "app/main.py": FASTAPI_APP,
        "requirements.txt": "fastapi\nuvicorn\n",
    })
    detection = analyze_repository(tmp_path)
    assert detection.entrypoint["module"] == "app.main"
    assert detection.entrypoint["pythonpath"] == ""
    # app.main is correct here because that is where the app really is.
    assert detection.start_cmd == "uvicorn app.main:app --host 0.0.0.0 --port ${PORT}"


def test_fastapi_src_package(tmp_path: Path) -> None:
    _write(tmp_path, {
        "src/myapp/__init__.py": "",
        "src/myapp/main.py": FASTAPI_APP,
        "requirements.txt": "fastapi\nuvicorn\n",
    })
    entry = best_entrypoint(tmp_path, "FastAPI")
    assert entry is not None
    assert entry["module"] == "myapp.main" and entry["pythonpath"] == "src"
    assert start_command_for(entry) == \
        "PYTHONPATH=src uvicorn myapp.main:app --host 0.0.0.0 --port ${PORT}"


def test_custom_attr_and_uvicorn_run_reference_rank_first(tmp_path: Path) -> None:
    _write(tmp_path, {
        "main.py": (
            "import uvicorn\nfrom fastapi import FastAPI\n\n"
            "application = FastAPI()\n\n"
            "if __name__ == '__main__':\n    uvicorn.run(application, port=8000)\n"
        ),
        "other.py": "from fastapi import FastAPI\napp = FastAPI()\n",
        "requirements.txt": "fastapi\nuvicorn\n",
    })
    entry = best_entrypoint(tmp_path, "FastAPI")
    assert entry is not None
    assert entry["file"] == "main.py" and entry["attr"] == "application"


def test_starlette_app(tmp_path: Path) -> None:
    _write(tmp_path, {
        "main.py": "from starlette.applications import Starlette\napp = Starlette()\n",
        "requirements.txt": "starlette\nuvicorn\n",
    })
    entry = best_entrypoint(tmp_path, "Starlette")
    assert entry is not None and entry["framework"] == "Starlette"
    assert start_command_for(entry) == "uvicorn main:app --host 0.0.0.0 --port ${PORT}"


def test_discovery_never_executes_repository_code(tmp_path: Path) -> None:
    _write(tmp_path, {
        "main.py": (
            "import os\nos.system('touch PWNED')\nraise RuntimeError('boom')\n"
            + FASTAPI_APP
        ),
    })
    entry = best_entrypoint(tmp_path, "FastAPI")
    assert entry is not None and entry["module"] == "main"
    assert not (tmp_path / "PWNED").exists()


def test_router_only_module_is_not_an_entrypoint(tmp_path: Path) -> None:
    _write(tmp_path, {
        "routers.py": "from fastapi import APIRouter\nrouter = APIRouter()\n",
        "main.py": FASTAPI_APP,
    })
    files = [e["file"] for e in discover_entrypoints(tmp_path)]
    assert files == ["main.py"]


# ── Flask ──────────────────────────────────────────────────────────────────

def test_flask_instance_app_py(tmp_path: Path) -> None:
    _write(tmp_path, {"app.py": FLASK_APP, "requirements.txt": "flask\n"})
    detection = analyze_repository(tmp_path)
    assert detection.framework == "Flask"
    assert detection.start_cmd == \
        "python -m flask --app app:app run --host 0.0.0.0 --port ${PORT}"


def test_flask_factory(tmp_path: Path) -> None:
    _write(tmp_path, {
        "app.py": (
            "from flask import Flask\n\n\ndef create_app():\n"
            "    app = Flask(__name__)\n    return app\n"
        ),
        "requirements.txt": "flask\n",
    })
    detection = analyze_repository(tmp_path)
    assert detection.entrypoint["attr"] == "create_app"
    assert detection.entrypoint["factory"] is True
    assert detection.start_cmd == \
        "python -m flask --app app:create_app run --host 0.0.0.0 --port ${PORT}"


def test_flask_package_factory(tmp_path: Path) -> None:
    _write(tmp_path, {
        "app/__init__.py": (
            "from flask import Flask\n\n\ndef create_app():\n"
            "    app = Flask(__name__)\n    return app\n"
        ),
        "requirements.txt": "flask\n",
    })
    detection = analyze_repository(tmp_path)
    assert detection.start_cmd == \
        "python -m flask --app app:create_app run --host 0.0.0.0 --port ${PORT}"


def test_flask_subdir_instance(tmp_path: Path) -> None:
    _write(tmp_path, {"backend/app.py": FLASK_APP, "requirements.txt": "flask\n"})
    detection = analyze_repository(tmp_path)
    assert detection.start_cmd == (
        "PYTHONPATH=backend python -m flask --app app:app "
        "run --host 0.0.0.0 --port ${PORT}"
    )


# ── Django ─────────────────────────────────────────────────────────────────

def test_django_wsgi_preferred_over_asgi(tmp_path: Path) -> None:
    _write(tmp_path, {
        "manage.py": "#!/usr/bin/env python\n",
        "mysite/__init__.py": "",
        "mysite/wsgi.py": (
            "import os\nfrom django.core.wsgi import get_wsgi_application\n"
            "os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'mysite.settings')\n"
            "application = get_wsgi_application()\n"
        ),
        "mysite/asgi.py": (
            "from django.core.asgi import get_asgi_application\n"
            "application = get_asgi_application()\n"
        ),
        "requirements.txt": "django\ngunicorn\n",
    })
    detection = analyze_repository(tmp_path)
    assert detection.framework == "Django"
    assert detection.entrypoint["kind"] == "django-wsgi"
    assert detection.start_cmd == "gunicorn mysite.wsgi:application --bind 0.0.0.0:${PORT}"


# ── Node ───────────────────────────────────────────────────────────────────

def test_node_server_js(tmp_path: Path) -> None:
    _write(tmp_path, {
        "server.js": "const express = require('express');\n"
                     "express().listen(process.env.PORT);\n",
        "package.json": json.dumps({"dependencies": {"express": "^4.0.0"}}),
    })
    detection = analyze_repository(tmp_path)
    assert detection.entrypoint["file"] == "server.js"
    assert detection.start_cmd == "node server.js"


def test_node_package_main(tmp_path: Path) -> None:
    _write(tmp_path, {
        "package.json": json.dumps({
            "main": "src/index.js", "dependencies": {"express": "^4.0.0"},
        }),
        "src/index.js": "require('express')().listen(process.env.PORT);\n",
    })
    detection = analyze_repository(tmp_path)
    assert detection.entrypoint["source"] == "package.json"
    assert detection.start_cmd == "node src/index.js"


def test_explicit_scripts_start_is_never_overridden(tmp_path: Path) -> None:
    _write(tmp_path, {
        "package.json": json.dumps({
            "scripts": {"start": "node api/boot.js --cluster"},
            "dependencies": {"express": "^4.0.0"},
        }),
        "api/boot.js": "require('express')().listen(process.env.PORT);\n",
        "server.js": "require('express')().listen(process.env.PORT);\n",
    })
    entry = best_entrypoint(tmp_path, "Express")
    assert entry is not None and entry["source"] == "scripts.start"
    detection = analyze_repository(tmp_path)
    assert detection.start_cmd == "node api/boot.js --cluster"


def test_explicit_procfile_is_never_overridden(tmp_path: Path) -> None:
    _write(tmp_path, {
        "main.py": FASTAPI_APP,
        "requirements.txt": "fastapi\nuvicorn\ngunicorn\n",
        "Procfile": "web: gunicorn main:app --bind 0.0.0.0:${PORT} --workers 2\n",
    })
    detection = analyze_repository(tmp_path)
    assert detection.start_cmd == \
        "gunicorn main:app --bind 0.0.0.0:${PORT} --workers 2"
    # Discovery still records where the app actually lives.
    assert detection.entrypoint["module"] == "main"


def test_next_and_nest_detection(tmp_path: Path) -> None:
    _write(tmp_path, {
        "package.json": json.dumps({"dependencies": {"next": "14.0.0"}}),
    })
    entry = best_entrypoint(tmp_path, "Next.js")
    assert entry is not None and entry["framework"] == "Next.js"
    assert start_command_for(entry) == "npm run start"
    assert analyze_repository(tmp_path).start_cmd == "npm run start"

    nest = tmp_path / "nest"
    _write(nest, {
        "package.json": json.dumps({
            "dependencies": {"@nestjs/core": "^10.0.0"},
            "scripts": {"start": "node dist/main"},
        }),
        "src/main.ts": "import { NestFactory } from '@nestjs/core';\n",
    })
    entry = best_entrypoint(nest, "NestJS")
    assert entry is not None and entry["framework"] == "NestJS"
    assert start_command_for(entry) == "node dist/main"


def test_react_browser_entry_is_not_a_server(tmp_path: Path) -> None:
    _write(tmp_path, {
        "package.json": json.dumps({"dependencies": {"react": "^18.0.0"}}),
        "src/index.js": "import { createRoot } from 'react-dom/client';\n"
                        "createRoot(document.getElementById('root')).render(null);\n",
    })
    assert best_entrypoint(tmp_path, "React") is None
    assert discover_entrypoints(tmp_path) == []


# ── start_command_for validation ───────────────────────────────────────────

def test_start_command_for_rejects_unsafe_paths() -> None:
    assert start_command_for(None) == ""
    assert start_command_for({}) == ""
    assert start_command_for({
        "kind": "fastapi", "module": "main; rm -rf /", "attr": "app",
    }) == ""
    assert start_command_for({
        "kind": "fastapi", "module": "main", "attr": "app",
        "pythonpath": "../etc",
    }) == ""
    assert start_command_for({
        "kind": "fastapi", "module": "main", "attr": "app",
        "pythonpath": "src;id",
    }) == ""
    assert start_command_for({"kind": "node", "file": "../../etc/passwd"}) == ""
    assert start_command_for({"kind": "node", "file": "server.js; id"}) == ""
    assert start_command_for({
        "kind": "django-wsgi", "module": "mysite.wsgi", "attr": "application",
    }) == "gunicorn mysite.wsgi:application --bind 0.0.0.0:${PORT}"


# ── deployment artifacts fallback ──────────────────────────────────────────

def _resources() -> ResourceAssignment:
    return ResourceAssignment(
        app_slug="site", service_name="launchforge-site",
        service_user="launchforge-site", container_name="launchforge-site-app",
        image_name="launchforge-site:abc", app_port=8000, host_port=30500,
        deployment_path="/opt/launchforge/site",
        release_directory="/opt/launchforge/site/releases/abc123",
        current_symlink="/opt/launchforge/site/current",
        env_file_path="/opt/launchforge/site/shared/.env",
        reverse_proxy_host="site.apps.local", health_check_path="/",
    )


def test_artifacts_fallback_uses_discovered_entrypoint(tmp_path: Path) -> None:
    _write(tmp_path, {"main.py": FASTAPI_APP, "requirements.txt": "fastapi\nuvicorn\n"})
    detection = analyze_repository(tmp_path).model_dump()
    detection["start_cmd"] = None  # force the artifact fallback path
    ctx = TemplateContext(detection, _resources(), DeploymentStrategy.NATIVE)
    assert ctx.start_cmd == "uvicorn main:app --host 0.0.0.0 --port ${PORT}"


def test_artifacts_entrypoint_beats_stale_hardcoded_default() -> None:
    detection = {
        "runtime": "python", "framework": "FastAPI",
        "start_cmd": "uvicorn app.main:app --host 0.0.0.0 --port ${PORT}",
        "entrypoint": {
            "kind": "fastapi", "framework": "FastAPI", "file": "backend/server.py",
            "module": "server", "attr": "app", "working_subdir": "backend",
            "pythonpath": "backend", "source": "ast",
        },
    }
    ctx = TemplateContext(detection, _resources(), DeploymentStrategy.NATIVE)
    assert ctx.start_cmd == \
        "PYTHONPATH=backend uvicorn server:app --host 0.0.0.0 --port ${PORT}"


def test_artifacts_keep_explicit_start_command() -> None:
    detection = {
        "runtime": "node.js", "framework": "Express",
        "start_cmd": "node api/boot.js --cluster",
        "entrypoint": {
            "kind": "express", "framework": "Express", "file": "server.js",
            "module": "", "attr": "", "working_subdir": "", "pythonpath": "",
            "source": "filename",
        },
    }
    ctx = TemplateContext(detection, _resources(), DeploymentStrategy.NATIVE)
    assert ctx.start_cmd == "node api/boot.js --cluster"
