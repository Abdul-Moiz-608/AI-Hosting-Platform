"""Deterministic entrypoint auto-discovery for checked-out repositories.

The analyzer used to assume every FastAPI app lives at ``app.main:app`` and
every Flask app at ``--app app``; a repository with ``main.py`` at the root
(or ``src/app.py``, ``backend/server.py`` ...) then crash-looped under
systemd with "Could not import module app.main".  This module finds the
*actual* application object instead:

* Python files are parsed with :mod:`ast` only -- repository code is never
  imported or executed -- looking for module-level ``FastAPI()`` /
  ``Flask()`` / ``Starlette()`` instances, Flask/FastAPI factory functions
  and Django ``application = get_wsgi_application()`` / ``get_asgi_application()``
  assignments, in any layout (root, ``src/``, ``backend/``, ``server/``,
  packages with ``__init__.py`` ...).
* Node entrypoints come from ``package.json`` (``scripts.start`` first,
  then ``main``), Next.js / NestJS dependency detection, and the
  conventional ``server.js`` / ``index.js`` / ``app.js`` / ``main.js``
  filenames.

Candidates are ranked (entrypoint filenames, shallow paths, route
decorator counts, ``uvicorn.run`` references, conventional attribute
names) and the winner is turned into a start command by
:func:`start_command_for`.  Every path interpolated into a command is
validated shell-safe first; anything that does not validate yields ``""``
rather than a command.
"""
from __future__ import annotations

import ast
import json
import os
import re
from pathlib import Path
from typing import Any

MAX_DEPTH = 5
MAX_FILES = 600
MAX_FILE_BYTES = 256 * 1024
IGNORED_DIRS = {
    ".git", "node_modules", "vendor", "dist", "build", ".next", ".venv",
    "venv", "target", "__pycache__", "tests", "test", "fixtures",
    "migrations",
}

_PYTHON_ENTRY_NAMES = {"main.py", "app.py", "server.py", "wsgi.py", "asgi.py"}
_NODE_ENTRY_NAMES = {
    "server.js", "index.js", "app.js", "main.js",
    "server.mjs", "index.mjs", "app.mjs", "main.mjs",
    "server.cjs", "index.cjs", "app.cjs", "main.cjs",
}
_ROUTE_METHODS = {
    "get", "post", "put", "delete", "patch", "options", "head",
    "route", "api_route", "websocket",
}
_CONVENTIONAL_DIRS = {"src", "backend", "server", "app", "api"}
# Constructor name -> (framework label, kind, modules it may be imported from)
_CONSTRUCTORS = {
    "FastAPI": ("FastAPI", "fastapi", {"fastapi"}),
    "Flask": ("Flask", "flask", {"flask"}),
    "Starlette": ("Starlette", "starlette", {"starlette", "starlette.applications"}),
}
_DJANGO_FACTORIES = {
    "get_wsgi_application": ("Django", "django-wsgi"),
    "get_asgi_application": ("Django", "django-asgi"),
}
_FACTORY_NAMES = {"create_app", "make_app", "create_application", "make_application"}

_IDENT = r"[A-Za-z_][A-Za-z0-9_]*"
_MODULE_RE = re.compile(rf"^{_IDENT}(\.{_IDENT})*$")
_ATTR_RE = re.compile(rf"^{_IDENT}$")
# Relative paths that are safe to interpolate into a shell command verbatim:
# no spaces, quotes, $, ;, &, |, backticks, and no parent traversal.
_SAFE_PATH_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_./-]*$")

# Start commands the rule engine / artifact templates used to hardcode.
# A discovered entrypoint that contradicts one of these wins; an explicit
# user command (package.json scripts.start, Procfile) never matches here
# unless it literally is the assumed default.
_ASSUMED_DEFAULT_RES = (
    re.compile(r"^(?:python3?\s+-m\s+)?uvicorn\s+app\.main:app\b"),
    re.compile(r"^(?:python3?\s+-m\s+)?flask\s+--app\s+app(?::app)?(?:\s|$)"),
    re.compile(r"^python3?\s+manage\.py\s+runserver\b"),
    re.compile(r"^node\s+(?:\./)?server\.js$"),
    re.compile(r"^npm\s+(?:run\s+)?start$"),
)


def is_assumed_default_start(command: str | None) -> bool:
    """True when *command* is one of the hardcoded guesses, not user intent."""
    text = (command or "").strip()
    return bool(text) and any(pattern.search(text) for pattern in _ASSUMED_DEFAULT_RES)


def _safe_rel_path(value: Any) -> str:
    """Return *value* if it is a shell-safe relative path, else ``""``."""
    text = str(value or "").strip().replace("\\", "/").strip("/")
    if not text or text == ".":
        return ""
    if not _SAFE_PATH_RE.match(text):
        return ""
    if any(part in {"", ".", ".."} for part in text.split("/")):
        return ""
    return text


def start_command_for(entrypoint: dict | None) -> str:
    """Build the start command for a discovered entrypoint dict.

    Returns ``""`` when the entrypoint is missing or any interpolated
    module/attribute/path fails validation, so callers fall back to their
    previous behaviour instead of running a malformed command.
    """
    if not isinstance(entrypoint, dict) or not entrypoint:
        return ""
    kind = str(entrypoint.get("kind") or "").strip().lower()
    if not kind:
        # Tolerate hand-built / older stored dicts that name only a framework.
        kind = {
            "fastapi": "fastapi", "starlette": "starlette", "flask": "flask",
            "django": "django-wsgi", "express": "express", "node.js": "node",
            "node": "node", "next.js": "next", "nestjs": "nest",
        }.get(str(entrypoint.get("framework") or "").strip().lower(), "")
    source = str(entrypoint.get("source") or "").strip().lower()

    # An explicit scripts.start is the user's own command; keep it verbatim
    # (single line only -- it is stored in a systemd unit / Procfile).
    if source == "scripts.start":
        command = str(entrypoint.get("start_command") or "").strip()
        return command if command and "\n" not in command and "\r" not in command else ""

    if kind in {"fastapi", "starlette", "flask", "django-wsgi", "django-asgi"}:
        module = str(entrypoint.get("module") or "").strip()
        attr = str(entrypoint.get("attr") or "").strip()
        if not _MODULE_RE.match(module) or not _ATTR_RE.match(attr):
            return ""
        pythonpath = _safe_rel_path(entrypoint.get("pythonpath"))
        if entrypoint.get("pythonpath") and not pythonpath:
            return ""
        prefix = f"PYTHONPATH={pythonpath} " if pythonpath else ""
        if kind in {"fastapi", "starlette", "django-asgi"}:
            return f"{prefix}uvicorn {module}:{attr} --host 0.0.0.0 --port ${{PORT}}"
        if kind == "flask":
            return (
                f"{prefix}python -m flask --app {module}:{attr} "
                "run --host 0.0.0.0 --port ${PORT}"
            )
        return f"{prefix}gunicorn {module}:{attr} --bind 0.0.0.0:${{PORT}}"

    if kind in {"node", "express", "nest"}:
        file = _safe_rel_path(entrypoint.get("file"))
        return f"node {file}" if file else ""

    if kind == "next":
        subdir = _safe_rel_path(entrypoint.get("working_subdir"))
        if entrypoint.get("working_subdir") and not subdir:
            return ""
        return f"cd {subdir} && npm run start" if subdir else "npm run start"

    # Unknown kind: only trust a stored command from our own discovery.
    command = str(entrypoint.get("start_command") or "").strip()
    return command if command and "\n" not in command else ""


# ── bounded tree walk ──────────────────────────────────────────────────────

def _walk(root: Path) -> list[Path]:
    files: list[Path] = []
    if not root.is_dir():
        return files
    for current, dirs, names in os.walk(root):
        current_path = Path(current)
        try:
            depth = len(current_path.relative_to(root).parts)
        except ValueError:
            continue
        dirs[:] = sorted(
            d for d in dirs if d not in IGNORED_DIRS and not d.startswith(".")
        )
        if depth >= MAX_DEPTH:
            dirs[:] = []
        for name in sorted(names):
            if len(files) >= MAX_FILES:
                return files
            path = current_path / name
            if path.is_symlink():
                continue
            files.append(path)
    return files


def _read(path: Path) -> str:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return ""
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


# ── Python (AST only, never import/exec) ───────────────────────────────────

def _module_for(root: Path, rel: Path, imported_tops: set[str]) -> tuple[str, str]:
    """Derive (module, pythonpath_subdir) for a Python file.

    Package chains (directories containing ``__init__.py``) are imported
    from the first non-package ancestor: ``app/main.py`` with
    ``app/__init__.py`` -> ``app.main`` from the root, ``src/myapp/main.py``
    -> ``myapp.main`` with ``PYTHONPATH=src``.  A bare directory such as
    ``backend/server.py`` or ``src/app.py`` becomes the PYTHONPATH root so
    sibling imports (``import models``) keep working, unless the file
    imports its own top-level package (``from backend.db import ...``),
    in which case it is imported as a namespace package from the root.
    """
    parts = list(rel.parts)
    dir_parts, filename = parts[:-1], parts[-1]
    stem = filename[:-3] if filename.endswith(".py") else filename

    # Walk up over the package chain.
    i = len(dir_parts)
    while i > 0 and (root.joinpath(*dir_parts[:i]) / "__init__.py").is_file():
        i -= 1
    if i < len(dir_parts):
        module_parts = dir_parts[i:] + ([] if stem == "__init__" else [stem])
        return ".".join(module_parts), "/".join(dir_parts[:i])

    if not dir_parts:
        return ("" if stem == "__init__" else stem), ""
    if stem == "__init__":
        # A package without __init__ evidence cannot happen (this file is
        # one), but keep the derivation total.
        return ".".join(dir_parts), ""
    if dir_parts[0] in imported_tops:
        return ".".join(dir_parts + [stem]), ""
    if "src" in dir_parts:
        cut = dir_parts.index("src") + 1
        return ".".join(dir_parts[cut:] + [stem]), "/".join(dir_parts[:cut])
    return stem, "/".join(dir_parts)


class _PythonFile:
    """AST facts about one Python file."""

    def __init__(self, tree: ast.Module) -> None:
        # local name -> (module, original name); module aliases -> module
        self.from_imports: dict[str, tuple[str, str]] = {}
        self.module_aliases: dict[str, str] = {}
        self.imported_tops: set[str] = set()
        self.route_counts: dict[str, int] = {}
        self.total_routes = 0
        self.run_refs: set[str] = set()        # attr names passed to a runner
        self.run_string_refs: set[str] = set()  # "module:attr" runner strings
        self.reexports: list[tuple[str, str, int]] = []  # (module, attr, level)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    local = alias.asname or alias.name.split(".")[0]
                    self.module_aliases[local] = alias.name if alias.asname else local
                    self.imported_tops.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0 and node.module:
                    self.imported_tops.add(node.module.split(".")[0])
                    for alias in node.names:
                        self.from_imports[alias.asname or alias.name] = (
                            node.module, alias.name,
                        )
        self._scan_calls(tree)

    def _scan_calls(self, tree: ast.Module) -> None:
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for decorator in node.decorator_list:
                    if (
                        isinstance(decorator, ast.Call)
                        and isinstance(decorator.func, ast.Attribute)
                        and decorator.func.attr in _ROUTE_METHODS
                        and isinstance(decorator.func.value, ast.Name)
                    ):
                        base = decorator.func.value.id
                        self.route_counts[base] = self.route_counts.get(base, 0) + 1
                        self.total_routes += 1
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if isinstance(func, ast.Attribute):
                if func.attr in {"add_api_route", "include_router", "register_blueprint"} \
                        and isinstance(func.value, ast.Name):
                    base = func.value.id
                    self.route_counts[base] = self.route_counts.get(base, 0) + 1
                    self.total_routes += 1
                # uvicorn.run(app) / uvicorn.run("main:app") / app.run(...)
                if func.attr == "run" and isinstance(func.value, ast.Name):
                    runner = self.module_aliases.get(func.value.id, func.value.id)
                    if node.args:
                        first = node.args[0]
                        if runner == "uvicorn" and isinstance(first, ast.Constant) \
                                and isinstance(first.value, str):
                            self.run_string_refs.add(first.value)
                        elif isinstance(first, ast.Name):
                            self.run_refs.add(first.id)
                    if runner != "uvicorn":
                        # Flask's app.run() (or similar) marks that attr.
                        self.run_refs.add(func.value.id)

    def constructor(self, value: ast.expr) -> tuple[str, str, bool] | None:
        """(framework, kind, import_evidence) if *value* builds an app."""
        if not isinstance(value, ast.Call):
            return None
        func = value.func
        if isinstance(func, ast.Name):
            imported = self.from_imports.get(func.id)
            if imported:
                module, original = imported
                info = _CONSTRUCTORS.get(original)
                if info and module in info[2]:
                    return info[0], info[1], True
                django = _DJANGO_FACTORIES.get(original)
                if django and module.startswith("django"):
                    return django[0], django[1], True
                return None
            info = _CONSTRUCTORS.get(func.id)
            if info:  # bare FastAPI()/Flask() with no import in file
                return info[0], info[1], False
            django = _DJANGO_FACTORIES.get(func.id)
            if django:
                return django[0], django[1], False
        elif isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            module = self.module_aliases.get(func.value.id)
            info = _CONSTRUCTORS.get(func.attr)
            if info and module in info[2]:
                return info[0], info[1], True
        return None


def _factory_framework(info: _PythonFile, node: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[str, str] | None:
    """Framework built and returned by a factory function, if any."""
    built: dict[str, tuple[str, str]] = {}
    for child in ast.walk(node):
        if isinstance(child, ast.Assign) and len(child.targets) == 1 \
                and isinstance(child.targets[0], ast.Name):
            found = info.constructor(child.value)
            if found:
                built[child.targets[0].id] = (found[0], found[1])
        elif isinstance(child, ast.Return) and child.value is not None:
            found = info.constructor(child.value)
            if found:
                return found[0], found[1]
            if isinstance(child.value, ast.Name) and child.value.id in built:
                return built[child.value.id]
    return None


def _python_candidates(root: Path, files: list[Path]) -> list[dict]:
    candidates: list[dict] = []
    # rel posix -> candidates, for resolving `from .main import app` re-exports
    by_file: dict[str, list[dict]] = {}
    pending_reexports: list[tuple[Path, str, str, int, _PythonFile]] = []

    for path in files:
        if path.suffix != ".py":
            continue
        rel = path.relative_to(root)
        if rel.name.startswith("test_") or rel.name.endswith("_test.py") \
                or rel.name == "conftest.py":
            continue
        source = _read(path)
        if not source:
            continue
        try:
            tree = ast.parse(source)
        except (SyntaxError, ValueError):
            continue
        info = _PythonFile(tree)
        module, pythonpath = _module_for(root, rel, info.imported_tops)
        if not module or not _MODULE_RE.match(module):
            continue
        working_subdir = rel.parent.as_posix() if rel.parent != Path(".") else ""
        depth = len(rel.parts) - 1

        # Factories first: `app = create_app()` needs them resolved.
        factories: dict[str, tuple[str, str]] = {}
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                found = _factory_framework(info, node)
                if found:
                    factories[node.name] = found

        def add(attr: str, framework: str, kind: str, *, factory: bool = False,
                evidence: bool = True) -> None:
            if not _ATTR_RE.match(attr):
                return
            score = 100
            if rel.name in _PYTHON_ENTRY_NAMES:
                score += 30
            elif rel.name == "__init__.py":
                score += 10
            score += max(0, 20 - 8 * depth)
            if working_subdir.split("/")[0] in _CONVENTIONAL_DIRS:
                score += 5
            if attr == "app":
                score += 25
            elif attr == "application":
                score += 30 if kind.startswith("django") else 20
            elif attr in _FACTORY_NAMES:
                score += 15
            elif attr in {"main", "asgi", "wsgi", "server"}:
                score += 10
            routes = info.route_counts.get(attr, 0)
            if factory:
                routes = max(routes, info.total_routes)
                score -= 5
            score += min(routes, 10) * 4
            if attr in info.run_refs:
                score += 40
            if f"{module}:{attr}" in info.run_string_refs:
                score += 50
            if kind == "django-wsgi":
                score += 20  # gunicorn/WSGI preferred over ASGI when both exist
            if rel.name in {"wsgi.py", "asgi.py"} and kind.startswith("django"):
                score += 15
            if not evidence:
                score -= 20
            candidate = {
                "framework": framework,
                "runtime": "Python",
                "kind": kind,
                "file": rel.as_posix(),
                "module": module,
                "attr": attr,
                "working_subdir": working_subdir,
                "pythonpath": pythonpath,
                "factory": factory,
                "source": "ast",
                "score": score,
            }
            candidate["start_command"] = start_command_for(candidate)
            if candidate["start_command"]:
                candidates.append(candidate)
                by_file.setdefault(rel.as_posix(), []).append(candidate)

        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if node.name in factories:
                    framework, kind = factories[node.name]
                    # A helper that merely builds an app is only an
                    # entrypoint when conventionally named or referenced.
                    if node.name in _FACTORY_NAMES or node.name in info.run_refs:
                        add(node.name, framework, kind, factory=True)
                continue
            targets: list[ast.expr] = []
            value: ast.expr | None = None
            if isinstance(node, ast.Assign):
                targets, value = list(node.targets), node.value
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                targets, value = [node.target], node.value
            elif isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    if (alias.asname or alias.name) in {"app", "application"}:
                        pending_reexports.append(
                            (rel, node.module or "", alias.asname or alias.name,
                             node.level, info)
                        )
                continue
            if value is None:
                continue
            found = info.constructor(value)
            if found is None and isinstance(value, ast.Call) \
                    and isinstance(value.func, ast.Name) \
                    and value.func.id in factories:
                framework, kind = factories[value.func.id]
                found = (framework, kind, True)
            if found is None:
                continue
            framework, kind, evidence = found
            for target in targets:
                if isinstance(target, ast.Name):
                    add(target.id, framework, kind, evidence=evidence)

    # `from .main import app` in a package __init__ / shim module: the
    # importing module is itself a valid entrypoint, ranked below the
    # module that actually defines the app.
    for rel, source_module, attr, level, info in pending_reexports:
        target_rel = _resolve_module_file(root, rel, source_module, level, by_file)
        if not target_rel or target_rel == rel.as_posix():
            continue
        for original in by_file.get(target_rel, []):
            module, pythonpath = _module_for(root, rel, info.imported_tops)
            if not module or not _MODULE_RE.match(module):
                continue
            candidate = dict(original)
            candidate.update({
                "file": rel.as_posix(),
                "module": module,
                "attr": attr,
                "working_subdir": rel.parent.as_posix() if rel.parent != Path(".") else "",
                "pythonpath": pythonpath,
                "source": "ast",
                "score": original["score"] - 15,
            })
            candidate["start_command"] = start_command_for(candidate)
            if candidate["start_command"]:
                candidates.append(candidate)
    return candidates


def _resolve_module_file(root: Path, rel: Path, module: str, level: int,
                         by_file: dict[str, list[dict]]) -> str:
    if level:
        base = list(rel.parts[:-1])
        if level - 1 > len(base):
            return ""
        base = base[: len(base) - (level - 1)] if level > 1 else base
        parts = base + (module.split(".") if module else [])
    else:
        parts = module.split(".") if module else []
    if not parts:
        return ""
    for suffix in (".py", "/__init__.py"):
        candidate = "/".join(parts) + suffix
        if candidate in by_file:
            return candidate
    # Source-root layouts: src/<module>.py, backend/<module>.py ...
    tail = "/".join(parts)
    for known in by_file:
        if known.endswith("/" + tail + ".py") or known.endswith("/" + tail + "/__init__.py"):
            return known
    return ""


# ── Node ───────────────────────────────────────────────────────────────────

def _node_file_from_script(script: str) -> str:
    match = re.search(r"\bnode\s+(?:--[\w-]+(?:=\S+)?\s+)*(\.?/?[\w./-]+\.(?:js|mjs|cjs))", script)
    return match.group(1).lstrip("./") if match else ""


def _join_rel(subdir: str, name: str) -> str:
    name = name.strip().lstrip("./")
    return f"{subdir}/{name}" if subdir else name


def _node_candidates(root: Path, files: list[Path]) -> list[dict]:
    candidates: list[dict] = []
    referenced: set[str] = set()  # files named by package.json main/start

    for path in files:
        if path.name != "package.json":
            continue
        rel = path.relative_to(root)
        subdir = rel.parent.as_posix() if rel.parent != Path(".") else ""
        depth = len(rel.parts) - 1
        try:
            package = json.loads(_read(path) or "{}")
        except json.JSONDecodeError:
            continue
        if not isinstance(package, dict):
            continue
        deps: set[str] = set()
        for key in ("dependencies", "devDependencies", "peerDependencies"):
            values = package.get(key)
            if isinstance(values, dict):
                deps.update(str(k).lower() for k in values)
        scripts = package.get("scripts") if isinstance(package.get("scripts"), dict) else {}
        start_script = str(scripts.get("start") or "").strip()
        main_field = str(package.get("main") or "").strip()

        if "next" in deps:
            framework, kind = "Next.js", "next"
        elif "@nestjs/core" in deps:
            framework, kind = "NestJS", "nest"
        elif "express" in deps:
            framework, kind = "Express", "express"
        else:
            framework, kind = "Node.js", "node"
        base_score = 90 + max(0, 20 - 8 * depth)

        if start_script and "\n" not in start_script:
            script_file = _node_file_from_script(start_script)
            file_rel = _join_rel(subdir, script_file) if script_file else ""
            if file_rel:
                referenced.add(file_rel)
            command = start_script
            if subdir:
                command = f"cd {_safe_rel_path(subdir)} && {start_script}" \
                    if _safe_rel_path(subdir) else ""
            if command:
                candidates.append({
                    "framework": framework, "runtime": "Node.js", "kind": kind,
                    "file": file_rel, "module": "", "attr": "",
                    "working_subdir": subdir, "pythonpath": "",
                    "factory": False, "source": "scripts.start",
                    "score": base_score + 90, "start_command": command,
                })
        elif kind == "next":
            candidate = {
                "framework": framework, "runtime": "Node.js", "kind": "next",
                "file": "", "module": "", "attr": "",
                "working_subdir": subdir, "pythonpath": "",
                "factory": False, "source": "package.json",
                "score": base_score + 40,
            }
            candidate["start_command"] = start_command_for(candidate)
            if candidate["start_command"]:
                candidates.append(candidate)

        if main_field and kind != "next":
            file_rel = _join_rel(subdir, main_field)
            if _safe_rel_path(file_rel) and Path(file_rel).suffix in {".js", ".mjs", ".cjs"}:
                referenced.add(file_rel)
                candidate = {
                    "framework": framework, "runtime": "Node.js",
                    "kind": "nest" if kind == "nest" else kind,
                    "file": file_rel, "module": "", "attr": "",
                    "working_subdir": subdir, "pythonpath": "",
                    "factory": False, "source": "package.json",
                    "score": base_score + 60,
                }
                candidate["start_command"] = start_command_for(candidate)
                if candidate["start_command"]:
                    candidates.append(candidate)

    for path in files:
        rel = path.relative_to(root)
        is_nest_main = rel.name == "main.ts"
        if rel.name not in _NODE_ENTRY_NAMES and not is_nest_main:
            continue
        if rel.name.endswith((".test.js", ".spec.js")):
            continue
        content = _read(path)
        if is_nest_main:
            if "@nestjs" not in content and "NestFactory" not in content:
                continue
            subdir = rel.parent.parent.as_posix() \
                if rel.parent.name == "src" and rel.parent.parent != Path(".") else ""
            dist_file = _join_rel(subdir, "dist/main.js")
            candidate = {
                "framework": "NestJS", "runtime": "Node.js", "kind": "nest",
                "file": dist_file, "module": "", "attr": "",
                "working_subdir": subdir, "pythonpath": "",
                "factory": False, "source": "filename",
                "score": 90 + 25 + max(0, 20 - 8 * (len(rel.parts) - 1)),
            }
            candidate["start_command"] = start_command_for(candidate)
            if candidate["start_command"]:
                candidates.append(candidate)
            continue
        # A React/Vite browser entry is not a server.
        if re.search(r"react-dom|createRoot|document\.getElementById", content) \
                and ".listen(" not in content:
            continue
        depth = len(rel.parts) - 1
        score = 90 + max(0, 20 - 8 * depth)
        score += 30 if rel.name.startswith("server.") else 20
        if ".listen(" in content:
            score += 20
        framework, kind = ("Express", "express") if "express" in content else ("Node.js", "node")
        if framework == "Express":
            score += 10
        if rel.as_posix() in referenced:
            score += 15
        subdir = rel.parent.as_posix() if rel.parent != Path(".") else ""
        if subdir.split("/")[0] in _CONVENTIONAL_DIRS:
            score += 5
        candidate = {
            "framework": framework, "runtime": "Node.js", "kind": kind,
            "file": rel.as_posix(), "module": "", "attr": "",
            "working_subdir": subdir, "pythonpath": "",
            "factory": False, "source": "filename", "score": score,
        }
        candidate["start_command"] = start_command_for(candidate)
        if candidate["start_command"]:
            candidates.append(candidate)
    return candidates


# ── public API ─────────────────────────────────────────────────────────────

def discover_entrypoints(root: Path) -> list[dict]:
    """All ranked entrypoint candidates in *root*, best first.

    Read-only and bounded; repository code is parsed, never executed.
    """
    root = Path(root)
    files = _walk(root)
    candidates = _python_candidates(root, files) + _node_candidates(root, files)
    # Dedupe identical targets, keeping the highest-ranked (an explicit
    # scripts.start candidate therefore shadows the bare filename one).
    # When two candidates name the same target, explicit user intent
    # (scripts.start, package.json main) shadows a filename heuristic.
    source_priority = {"scripts.start": 3, "package.json": 2, "ast": 1, "filename": 0}
    best: dict[tuple, dict] = {}
    for candidate in candidates:
        key = (
            candidate["kind"], candidate["file"], candidate["module"],
            candidate["attr"], candidate["start_command"],
        )
        # scripts.start with the same file but its own command is distinct
        # intent; keying on the command keeps both and ranking decides.
        rank = (source_priority.get(candidate["source"], 0), candidate["score"])
        if key not in best or rank > (
            source_priority.get(best[key]["source"], 0), best[key]["score"]
        ):
            best[key] = candidate
    ranked = sorted(
        best.values(),
        key=lambda c: (-c["score"], len(c["file"].split("/")), c["file"],
                       c["module"], c["attr"]),
    )
    return ranked


_FRAMEWORK_KINDS: dict[str, tuple[str, ...]] = {
    "fastapi": ("fastapi", "starlette"),
    "starlette": ("starlette", "fastapi"),
    "flask": ("flask",),
    "django": ("django-wsgi", "django-asgi"),
    "express": ("express", "node"),
    "node": ("node", "express", "nest", "next"),
    "nodejs": ("node", "express", "nest", "next"),
    "javascript": ("node", "express", "nest", "next"),
    "typescript": ("nest", "next", "node", "express"),
    "next": ("next", "node", "express"),
    "nextjs": ("next", "node", "express"),
    "nest": ("nest", "node"),
    "nestjs": ("nest", "node"),
    "python": ("fastapi", "flask", "django-wsgi", "starlette", "django-asgi"),
}
# SPA frameworks are served as static output; a stray server file must not
# become their start command.
_NO_ENTRYPOINT_FRAMEWORKS = {"react", "vue", "angular", "svelte", "static", "statichtml"}


def best_entrypoint(root: Path, framework: str = "") -> dict | None:
    """The best entrypoint for *framework* (or overall when unspecified)."""
    normalized = re.sub(r"[^a-z]", "", str(framework or "").lower())
    if normalized in _NO_ENTRYPOINT_FRAMEWORKS:
        return None
    candidates = discover_entrypoints(root)
    if not candidates:
        return None
    kinds = _FRAMEWORK_KINDS.get(normalized)
    if kinds is None:
        # Unknown / unspecified framework: overall best.  A named framework
        # we do not model (Laravel, Rails ...) gets nothing rather than a
        # Python/Node guess.
        return candidates[0] if normalized in {"", "unknown"} else None
    for kind in kinds:
        for candidate in candidates:
            if candidate["kind"] == kind:
                return candidate
    return None
