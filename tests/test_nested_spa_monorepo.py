"""Nested SPA monorepo: build the frontend, serve dist, admin off.

Reproduced live 2026-12-28 deploying rejs-testing
(inventory-node-react/frontend Vite + backend): analysis classified
Static HTML, Doctor served the unbuilt source index.html, and the
per-app Caddy bound admin :2019 so the system proxy could not start.
"""
import json
from pathlib import Path

from app.command_policy import _repair_static_root
from app.repository_analysis import analyze_rules, detect_static_output_dir


def _repo(tmp_path: Path) -> Path:
    frontend = tmp_path / "inventory-node-react" / "frontend"
    (frontend / "src").mkdir(parents=True)
    (frontend / "package.json").write_text(json.dumps({
        "name": "frontend",
        "scripts": {"dev": "vite", "build": "vite build"},
        "dependencies": {"react": "^18.0.0", "react-dom": "^18.0.0"},
        "devDependencies": {"vite": "^5.0.0"},
    }))
    (frontend / "package-lock.json").write_text("{}")
    (frontend / "index.html").write_text(
        '<div id="root"></div><script type="module" src="/src/main.jsx">')
    (frontend / "vite.config.js").write_text("export default {}")
    backend = tmp_path / "inventory-node-react" / "backend"
    backend.mkdir(parents=True)
    (backend / "package.json").write_text(json.dumps({
        "name": "backend", "scripts": {"start": "node src/index.js"},
        "dependencies": {"express": "^4.0.0"}}))
    (tmp_path / "README.md").write_text("# inventory")
    return tmp_path


def test_nested_frontend_is_built_and_dist_served(tmp_path):
    detection, _context = analyze_rules(_repo(tmp_path))
    assert detection.app_directory == "inventory-node-react/frontend"
    assert detection.framework == "React"
    assert detection.build_cmd == (
        "cd inventory-node-react/frontend && npm run build")
    assert "caddy file-server" in detection.start_cmd
    assert "--root inventory-node-react/frontend/dist" in detection.start_cmd
    assert detect_static_output_dir(tmp_path, "React") == \
        "inventory-node-react/frontend/dist"


def test_static_repair_config_disables_admin_endpoint():
    cmd = _repair_static_root(
        {"service": "launchforge-x", "release": "/opt/launchforge/x/releases/abc",
         "port": 30443}, {})
    assert "admin off" in cmd
