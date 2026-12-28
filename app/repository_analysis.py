"""Read-only repository analysis used by the deployment worker.

This module never imports, installs, or executes anything from a checked-out
repository.  It only reads bounded text files and static manifests.
"""
from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python 3.10 fallback
    tomllib = None

from pydantic import BaseModel, ConfigDict, Field, ValidationError

try:
    from .config import get_settings
    from .entrypoint_discovery import (
        best_entrypoint, is_assumed_default_start, start_command_for,
    )
    from .env_schema import classify as classify_environment, discover_environment_schema
    from .package_managers import detect_package_manager, normalize_manager
    from .runtime_requirements import detect_runtime_requirements
except ImportError:
    from config import get_settings
    from entrypoint_discovery import (
        best_entrypoint, is_assumed_default_start, start_command_for,
    )
    from env_schema import classify as classify_environment, discover_environment_schema
    from package_managers import detect_package_manager, normalize_manager
    from runtime_requirements import detect_runtime_requirements

logger = logging.getLogger(__name__)

MAX_FILE_BYTES = 256 * 1024
MAX_TOTAL_BYTES = 2 * 1024 * 1024
MAX_DEPTH = 5
MAX_TREE_ENTRIES = 600
MAX_README_BYTES = 12 * 1024
CONFIDENCE_THRESHOLD = 0.78
IGNORED_DIRS = {".git", "node_modules", "vendor", "dist", "build", ".next", ".venv", "venv", "target"}

# Groq meters prompt + completion against a single 8000 tokens-per-minute ceiling.
# The prompt used to inline every manifest body, so one repository with a
# committed lock file asked for 27_628 tokens and took a hard 413. Detection only
# ever needed names, dependency lists and a few indicator lines, so summarise to
# that and keep a wide margin under the limit for the 800-token reply.
_LLM_PROMPT_TOKEN_BUDGET = 3_500
# Manifests are JSON and code, which tokenize nearer 3 characters per token than
# the ~4 of prose. Under-estimating tightens the cap, which is the safe direction.
_LLM_PROMPT_CHARS_PER_TOKEN = 3
_LLM_PROMPT_CHAR_BUDGET = _LLM_PROMPT_TOKEN_BUDGET * _LLM_PROMPT_CHARS_PER_TOKEN
_LLM_MAX_DEPS = 60
_LLM_MAX_TREE_ENTRIES = 120
_LLM_MAX_README_CHARS = 1_000
# Resolved-version pins: the bulk of the payload, and never framework evidence.
# Their *names* still matter, so they are reported as filenames only.
_LOCK_FILES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
    "Pipfile.lock", "composer.lock", "Cargo.lock",
}
_ENTRY_POINT_NAMES = {
    "main.py", "app.py", "manage.py", "wsgi.py", "asgi.py", "server.js", "index.js",
    "app.js", "main.js", "index.ts", "main.ts", "server.ts", "main.go", "main.rs",
    "Program.cs", "index.html", "artisan",
}
# The dependency names analyze_rules keys on. Capping a dependency list must never
# drop these: an alphabetical cut on a repository with 200 dependencies would
# otherwise hide "fastapi" behind eighty packages beginning with "a".
_FRAMEWORK_INDICATORS = {
    "next", "@angular/core", "vue", "react", "react-dom", "@nestjs/core", "express",
    "typescript", "fastapi", "flask", "django", "laravel/framework", "uvicorn",
    "gunicorn", "spring-boot", "svelte", "nuxt", "vite", "webpack",
}


# Bump when detection logic changes: cached analyses from older
# analyzers must never be reused after a platform upgrade (live
# 2026-12-28: nested-SPA fix never applied because the pre-fix Static
# HTML detection was cached for the same commit).
ANALYSIS_VERSION = 2


class Detection(BaseModel):
    model_config = ConfigDict(extra="forbid")
    analysis_version: int = ANALYSIS_VERSION
    runtime: str = "unknown"
    framework: str = "unknown"
    language: str = "unknown"
    package_manager: str = "unknown"
    build_cmd: str | None = None
    start_cmd: str | None = None
    port: int | None = Field(default=None, ge=1, le=65535)
    services: list[str] = Field(default_factory=list)
    env_vars_required: list[str] = Field(default_factory=list)
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    # Runtime versions the repository itself declared, read from authoritative
    # files only. Filled in deterministically after detection, so the LLM can
    # never invent or overwrite a version the project did not ask for.
    runtime_requirements: list[dict] = Field(default_factory=list)
    # Environment variable *schema* discovered in the repository: names, sources,
    # confidence and secret flags, never values. See app/env_schema.py.
    env_schema: list[dict] = Field(default_factory=list)
    env_discovery: dict = Field(default_factory=dict)
    # Health endpoint detected deterministically from the repository's own
    # routes (never from the LLM); "" when none was found, in which case
    # planning falls back to framework defaults + runtime auto-discovery.
    health_path: str = ""
    # All GET routes detected deterministically (for verified live URL).
    routes: list[str] = Field(default_factory=list)
    # Build-output dir for SPA frameworks (dist/build/out/public or "").
    static_output_dir: str = ""
    # Nested application directory (monorepo frontend/client) when the
    # deployable app does not live at the repository root; "" = root.
    app_directory: str = ""
    # Application entrypoint discovered deterministically from the
    # repository's own files (AST / package.json, never executed): module,
    # attribute, working/PYTHONPATH subdir and the derived start command.
    # {} when nothing was discovered. See app/entrypoint_discovery.py.
    entrypoint: dict = Field(default_factory=dict)


class RepositoryAnalysisError(RuntimeError):
    pass


class AnalysisTimeout(RepositoryAnalysisError):
    pass


def _read_file(path: Path, remaining: int) -> str:
    if remaining <= 0 or not path.is_file():
        return ""
    try:
        if path.stat().st_size > min(MAX_FILE_BYTES, remaining):
            return ""
        return path.read_text(encoding="utf-8", errors="replace")
    except (OSError, UnicodeError):
        return ""


def _repository_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for current, dirs, names in os.walk(root):
        current_path = Path(current)
        depth = len(current_path.relative_to(root).parts)
        dirs[:] = sorted(d for d in dirs if d not in IGNORED_DIRS and not d.startswith("."))
        if depth >= MAX_DEPTH:
            dirs[:] = []
        for name in sorted(names):
            path = current_path / name
            if len(files) >= MAX_TREE_ENTRIES:
                return files
            if path.is_symlink():
                continue
            files.append(path)
    return files


def repository_inventory(root: Path) -> list[str]:
    """Return the bounded, repository-relative file list Part D plans against.

    The same walk bounds the analyzer uses apply, so a huge checkout can never
    turn into an unbounded inventory.
    """
    return [path.relative_to(root).as_posix() for path in _repository_files(root)]


def _load_manifests(root: Path) -> tuple[dict[str, str], str, list[str]]:
    files = _repository_files(root)
    total = 0
    manifests: dict[str, str] = {}
    selected_names = {
        "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock",
        "pyproject.toml", "requirements.txt", "Pipfile", "Pipfile.lock", "poetry.lock", "uv.lock",
        "composer.json", "composer.lock", "Cargo.toml", "Cargo.lock", "go.mod",
        "Gemfile", "Gemfile.lock", "pom.xml", "build.gradle", "build.gradle.kts",
        "Dockerfile", "docker-compose.yml", "docker-compose.yaml",
        "Procfile", "README", "README.md", "README.rst", "README.txt",
    }
    for path in files:
        if path.name not in selected_names and not path.name.endswith(".csproj"):
            continue
        content = _read_file(path, min(MAX_FILE_BYTES, MAX_TOTAL_BYTES - total))
        if not content:
            continue
        total += len(content.encode("utf-8", errors="ignore"))
        relative = path.relative_to(root).as_posix()
        if path.name.lower().startswith("readme"):
            manifests.setdefault("README", content[:MAX_README_BYTES])
        else:
            manifests[relative] = content
        if total >= MAX_TOTAL_BYTES:
            break
    tree = "\n".join(p.relative_to(root).as_posix() for p in files)
    return manifests, tree[:40_000], files


def _deps(package: dict[str, Any]) -> set[str]:
    result: set[str] = set()
    for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        values = package.get(key, {})
        if isinstance(values, dict):
            result.update(str(k).lower() for k in values)
    return result


def _python_dependencies(manifests: dict[str, str]) -> set[str]:
    deps: set[str] = set()
    text = "\n".join(v for k, v in manifests.items() if k.endswith(("requirements.txt", "Pipfile", "poetry.lock")))
    deps.update(re.findall(r"(?im)^\s*([a-zA-Z][\w-]+)", text))
    pyproject = manifests.get("pyproject.toml", "")
    if pyproject and tomllib:
        try:
            data = tomllib.loads(pyproject)
            project = data.get("project", {})
            deps.update(str(x).split("[", 1)[0].split("=", 1)[0].lower() for x in project.get("dependencies", []))
            for values in data.get("tool", {}).get("poetry", {}).get("dependencies", {}).keys():
                deps.add(str(values).lower())
        except (tomllib.TOMLDecodeError, AttributeError):
            pass
    return {x.lower().replace("_", "-") for x in deps}


def _port_from_text(text: str) -> int | None:
    match = re.search(r"(?im)(?:PORT|EXPOSE|--port\s+|port\s*[:=])\s*[\"']?(\d{2,5})", text)
    return int(match.group(1)) if match and 1 <= int(match.group(1)) <= 65535 else None


def _required_env(text: str) -> list[str]:
    names = set(re.findall(r"\bprocess\.env\.([A-Z][A-Z0-9_]*)", text))
    names.update(re.findall(r"\bos\.getenv\(\s*[\"']([A-Z][A-Z0-9_]*)", text))
    names.update(re.findall(r"\b(?:os\.environ|ENV)\[\s*[\"']([A-Z][A-Z0-9_]*)", text))
    names.update(re.findall(r"\$\{([A-Z][A-Z0-9_]*)\}", text))
    return sorted(names)


def _services(text: str) -> list[str]:
    found = []
    for service in ("postgres", "redis", "mysql", "mongodb"):
        if re.search(rf"\b(?:{service}|postgresql|mongo)\b", text, re.IGNORECASE):
            found.append(service)
    return found


def analyze_rules(root: Path) -> tuple[Detection, dict[str, Any]]:
    manifests, tree, files = _load_manifests(root)
    source_parts: list[str] = []
    source_bytes = 0
    source_suffixes = {".js", ".jsx", ".ts", ".tsx", ".py", ".php", ".rb", ".java", ".go", ".rs", ".cs", ".yml", ".yaml"}
    for path in files:
        if path.suffix.lower() not in source_suffixes or path.name in {"package.json", "pyproject.toml"}:
            continue
        excerpt = _read_file(path, min(MAX_FILE_BYTES, 512 * 1024 - source_bytes))
        if excerpt:
            source_parts.append(excerpt)
            source_bytes += len(excerpt.encode("utf-8", errors="ignore"))
        if source_bytes >= 512 * 1024:
            break
    all_text = "\n".join(manifests.values()) + "\n" + "\n".join(source_parts)
    source_text = "\n".join(source_parts)
    package: dict[str, Any] = {}
    package_raw = manifests.get("package.json", "")
    if package_raw:
        try:
            package = json.loads(package_raw)
        except json.JSONDecodeError:
            logger.warning("Invalid package.json; continuing with other manifests")
    # Nested SPA (monorepo): no root package.json, but a frontend/client
    # package with a build script (rejs-testing: inventory-node-react/
    # frontend, Vite). Root-only analysis classified it Static HTML and
    # served the unbuilt source index.html. Select the nested app so it
    # is installed, built, and its dist/ served instead.
    app_directory = ""
    if not package:
        candidates = []
        for rel, raw in manifests.items():
            if not rel.endswith("/package.json"):
                continue
            try:
                nested = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if not isinstance(nested, dict):
                continue
            nested_deps = _deps(nested)
            nested_scripts = nested.get("scripts") if isinstance(
                nested.get("scripts"), dict) else {}
            spa = bool(nested_deps & {"vite", "react-scripts", "vue",
                                      "@angular/core", "svelte", "react"})
            if not spa or not nested_scripts.get("build"):
                continue
            directory = rel.rsplit("/", 1)[0]
            leaf = directory.rsplit("/", 1)[-1].lower()
            rank = (0 if leaf in {"frontend", "client", "web", "ui", "app"}
                    else 1, directory.count("/"), directory)
            candidates.append((rank, directory, nested))
        if candidates:
            candidates.sort(key=lambda item: item[0])
            _rank, app_directory, package = candidates[0]
    deps = _deps(package)
    pydeps = _python_dependencies(manifests)
    scripts = package.get("scripts", {}) if isinstance(package.get("scripts"), dict) else {}
    framework = "unknown"
    language = "unknown"
    runtime = "unknown"
    package_manager = "unknown"
    build_cmd: str | None = None
    start_cmd: str | None = None
    port: int | None = None

    if "next" in deps:
        framework, language, runtime, port = "Next.js", "TypeScript" if "typescript" in deps else "JavaScript", "Node.js", 3000
    elif "@angular/core" in deps:
        framework, language, runtime, port = "Angular", "TypeScript", "Node.js", 4200
    elif "vue" in deps:
        framework, language, runtime, port = "Vue", "TypeScript" if "typescript" in deps else "JavaScript", "Node.js", 5173
    elif "react" in deps or "react-dom" in deps:
        framework, language, runtime, port = "React", "TypeScript" if "typescript" in deps else "JavaScript", "Node.js", 3000
    elif "@nestjs/core" in deps:
        framework, language, runtime, port = "NestJS", "TypeScript", "Node.js", 3000
    elif "express" in deps:
        framework, language, runtime, port = "Express", "JavaScript", "Node.js", 3000
    elif "fastapi" in pydeps or re.search(r"(?:from\s+fastapi|import\s+fastapi|FastAPI\s*\()", source_text, re.IGNORECASE):
        framework, language, runtime, port = "FastAPI", "Python", "Python", 8000
    elif "flask" in pydeps or re.search(r"(?:from\s+flask|import\s+flask|Flask\s*\()", source_text, re.IGNORECASE):
        framework, language, runtime, port = "Flask", "Python", "Python", 5000
    elif "django" in pydeps or "manage.py" in [p.name for p in files]:
        framework, language, runtime, port = "Django", "Python", "Python", 8000
    elif "laravel/framework" in deps:
        framework, language, runtime, port = "Laravel", "PHP", "PHP", 8000
    elif "spring-boot" in all_text or "springframework.boot" in all_text:
        framework, language, runtime, port = "Spring Boot", "Java", "Java", 8080
    elif any(p.name.endswith(".csproj") for p in files) or "microsoft.net.sdk" in all_text.lower():
        framework, language, runtime, port = "ASP.NET", "C#", ".NET", 5000
    elif "Cargo.toml" in manifests:
        framework, language, runtime, port = "unknown", "Rust", "Rust", None
    elif "go.mod" in manifests:
        framework, language, runtime, port = "unknown", "Go", "Go", 8080
    elif "Gemfile" in manifests:
        framework, language, runtime, port = "unknown", "Ruby", "Ruby", 3000
    elif "pom.xml" in manifests or "build.gradle" in manifests:
        framework, language, runtime, port = "unknown", "Java", "Java", 8080
    elif "index.html" in [p.name for p in files]:
        framework, language, runtime, port = "Static HTML", "HTML", "static", 8080

    # Package-manager intelligence: lockfiles/manifests in root AND
    # subdirectories (monorepo), packageManager pin, pyproject tables;
    # no lockfile defaults by runtime — never "unknown" for a known runtime,
    # which previously deadlocked the Doctor gate (MISSING_PACKAGE_MANAGER).
    _pm = detect_package_manager(
        [path.relative_to(root).as_posix() for path in files], manifests, runtime)
    package_manager = _pm["manager"]

    build_cmd = str(scripts.get("build")) if scripts.get("build") else None
    start_cmd = str(scripts.get("start")) if scripts.get("start") else None
    if app_directory:
        # Build inside the nested app; serve its build output, never the
        # unbuilt source tree. Manager from the lockfile beside it.
        manager_cmd = "npm"
        for lock, name in (("pnpm-lock.yaml", "pnpm"), ("yarn.lock", "yarn"),
                           ("bun.lockb", "bun"), ("bun.lock", "bun")):
            if f"{app_directory}/{lock}" in manifests:
                manager_cmd = name
                break
        out = "build" if "react-scripts" in deps else "dist"
        build_cmd = f"cd {app_directory} && {manager_cmd} run build"
        start_cmd = (f"caddy file-server --listen :${{PORT}} "
                     f"--root {app_directory}/{out}")
    if framework == "Next.js" and not start_cmd:
        start_cmd = "npm run start"
    if framework == "FastAPI" and not start_cmd:
        start_cmd = "uvicorn app.main:app --host 0.0.0.0 --port ${PORT}"
    if framework == "Flask" and not start_cmd:
        start_cmd = "python -m flask --app app run --host 0.0.0.0 --port ${PORT}"
    if framework == "Django" and not start_cmd:
        start_cmd = "python manage.py runserver 0.0.0.0:8000"
    dockerfile = manifests.get("Dockerfile", "")
    port = _port_from_text(dockerfile) or _port_from_text(all_text) or port
    env_vars = _required_env(all_text)
    services = _services(all_text)
    manifest_count = sum(1 for name in manifests if name != "README")
    monorepo = len([p for p in files if p.name == "package.json"]) > 1 or len({p.parent for p in files if p.name in {"package.json", "pyproject.toml", "pom.xml"}}) > 1
    conflicts = bool(package and pydeps)
    confidence = 0.92 if framework != "unknown" else (0.62 if manifest_count else 0.3)
    if monorepo or conflicts:
        confidence = min(confidence, 0.65)
    detection = Detection(runtime=runtime, framework=framework, language=language, package_manager=package_manager, build_cmd=build_cmd, start_cmd=start_cmd, port=port, services=services, env_vars_required=env_vars, confidence=confidence, app_directory=app_directory)
    context = {"tree": tree, "manifests": manifests, "readme": manifests.get("README", ""), "monorepo": monorepo, "conflicts": conflicts, "package_manager_evidence": _pm["evidence"], "package_manager_directory": _pm["directory"], "needs_llm": confidence < CONFIDENCE_THRESHOLD or monorepo or conflicts or manifest_count == 0 or framework == "unknown"}
    return detection, context


def _capped_deps(deps: set[str]) -> list[str]:
    """Framework indicators first, then alphabetical, then cut to the cap."""
    ranked = sorted(deps, key=lambda d: (d not in _FRAMEWORK_INDICATORS, d))
    return sorted(ranked[:_LLM_MAX_DEPS])


def _indicator_lines(text: str, pattern: str, limit: int) -> list[str]:
    """The lines of a config file that name a stack, without the file itself."""
    lines = [line.strip() for line in text.splitlines() if re.match(pattern, line.strip(), re.IGNORECASE)]
    return lines[:limit]


def _bounded_tree(tree: str) -> list[str]:
    """Entry points first, then shallowest paths: the most diagnostic subset."""
    paths = [p for p in tree.splitlines() if p]
    if len(paths) <= _LLM_MAX_TREE_ENTRIES:
        return paths
    ranked = sorted(paths, key=lambda p: (Path(p).name not in _ENTRY_POINT_NAMES, p.count("/"), p))
    return sorted(ranked[:_LLM_MAX_TREE_ENTRIES])


def _llm_payload(context: dict[str, Any]) -> str:
    """Summarise the analyzer context into a prompt body under the token budget.

    Manifest *bodies* never reach the model -- only filenames, dependency names,
    scripts, and a handful of Docker and entry-point indicator lines. Dependency
    names are what the rule engine already classifies on, so the model is asked to
    adjudicate the same evidence rather than re-read the repository.
    """
    manifests: dict[str, str] = context.get("manifests") or {}
    named = sorted(name for name in manifests if name != "README")
    payload: dict[str, Any] = {
        "manifest_files": named,
        "lock_files": sorted(n for n in named if Path(n).name in _LOCK_FILES),
        "monorepo": bool(context.get("monorepo")),
        "conflicting_stacks": bool(context.get("conflicts")),
        "tree": _bounded_tree(context.get("tree") or ""),
    }

    package_raw = manifests.get("package.json", "")
    if package_raw:
        try:
            package = json.loads(package_raw)
        except json.JSONDecodeError:
            package = {}
        if isinstance(package, dict):
            payload["node_dependencies"] = _capped_deps(_deps(package))
            scripts = package.get("scripts")
            if isinstance(scripts, dict):
                payload["npm_scripts"] = {str(k): str(v)[:120] for k, v in list(scripts.items())[:15]}
            if package.get("engines"):
                payload["node_engines"] = package["engines"]

    python_deps = _python_dependencies(manifests)
    if python_deps:
        payload["python_dependencies"] = _capped_deps(python_deps)

    for name, content in manifests.items():
        base = Path(name).name
        if base == "Dockerfile":
            payload.setdefault("dockerfile_indicators", {})[name] = _indicator_lines(
                content, r"(FROM|EXPOSE|CMD|ENTRYPOINT|WORKDIR)\b", 20
            )
        elif base in {"docker-compose.yml", "docker-compose.yaml"}:
            payload.setdefault("compose_indicators", {})[name] = _indicator_lines(
                content, r"(services:|image:|ports:|build:|-\s*[\"']?\d{2,5}:)", 30
            )
        elif base == "Procfile":
            payload["procfile"] = content[:300]

    readme = (context.get("readme") or "")[:_LLM_MAX_README_CHARS]
    if readme:
        payload["readme_excerpt"] = readme

    # Shed the least diagnostic sections first so an unusual repository degrades
    # by losing prose before it loses dependency names. The slice is the floor.
    body = json.dumps(payload, ensure_ascii=False, default=str)
    for section in ("readme_excerpt", "tree", "npm_scripts", "compose_indicators"):
        if len(body) <= _LLM_PROMPT_CHAR_BUDGET:
            break
        payload.pop(section, None)
        body = json.dumps(payload, ensure_ascii=False, default=str)
    return body[:_LLM_PROMPT_CHAR_BUDGET]


def _llm_detection(context: dict[str, Any], fallback: Detection) -> Detection:
    settings = get_settings()
    if not settings.groq_api_key.strip():
        logger.warning("GROQ_API_KEY is not configured; using rule-engine result")
        return fallback
    try:
        from groq import Groq
        client = Groq(api_key=settings.groq_api_key.strip(), timeout=settings.analysis_timeout_seconds)
        prompt = (
            "Return STRICT JSON ONLY with exactly these fields: runtime, framework, language, "
            "package_manager, build_cmd, start_cmd, port, services, env_vars_required, confidence. "
            "Do not execute or infer secrets.\n"
            "Bounded repository summary (lock files and manifest bodies are omitted by design):\n"
            + _llm_payload(context)
        )
        logger.debug(
            "Groq analysis prompt is %s chars (~%s tokens)",
            len(prompt), len(prompt) // _LLM_PROMPT_CHARS_PER_TOKEN,
        )
        for attempt in range(2):
            try:
                response = client.chat.completions.create(model=settings.groq_model, messages=[{"role": "system", "content": "You are a repository manifest classifier."}, {"role": "user", "content": prompt}], temperature=0.1, max_tokens=800, response_format={"type": "json_object"})
                return Detection.model_validate(json.loads(response.choices[0].message.content or "{}"))
            except (json.JSONDecodeError, ValidationError, TypeError, AttributeError) as exc:
                logger.warning("Invalid Groq analysis JSON on attempt %s: %s", attempt + 1, exc)
        return fallback
    except Exception:
        logger.exception("Groq repository analysis failed; retaining rule-engine result")
        return fallback


_HEALTH_ROUTE_NAMES = ("health", "healthz", "ready", "readiness", "live", "liveness", "ping")
_ROUTE_PATTERNS = (
    # FastAPI / Flask / Starlette decorators and route registrations.
    re.compile(r"""@\w+(?:\.\w+)?\.(?:get|route|api_route)\(\s*["']([^"']+)["']"""),
    re.compile(r"""add_api_route\(\s*["']([^"']+)["']"""),
    # Express / NestJS / Koa style.
    re.compile(r"""\b(?:app|router|server)\.(?:get|use)\(\s*["']([^"']+)["']"""),
    re.compile(r"""@(?:Get|Controller)\(\s*["']([^"']*)["']\s*\)"""),
    # Django urls.py path()/re_path().
    re.compile(r"""\b(?:path|re_path)\(\s*r?["']([^"']*)["']"""),
)


def detect_routes(root: Path) -> list[str]:
    """All concrete GET routes in repo (deterministic, bounded)."""
    found: list[str] = []
    patterns = list(_ROUTE_PATTERNS) + [re.compile(r"""path\s*=\s*["']([^"']+)["']""")]
    for path in _repository_files(root):
        if path.suffix.lower() not in {".py", ".js", ".ts", ".mjs", ".cjs", ".tsx", ".jsx", ".php", ".rb", ".go", ".html"}:
            continue
        content = _read_file(path, MAX_FILE_BYTES)
        if not content:
            continue
        for pattern in patterns:
            for match in pattern.finditer(content):
                route = match.group(1).strip()
                if not route or "{" in route or "<" in route or "*" in route or ":" in route:
                    continue
                route = "/" + route.strip("/")
                if route == "/":
                    route = "/"
                if re.fullmatch(r"/[A-Za-z0-9._/-]*", route) and route not in found:
                    found.append(route)
    # Root first, then health, then shortest concrete routes.
    found.sort(key=lambda r: (r != "/", r.rsplit("/",1)[-1].lower() not in _HEALTH_ROUTE_NAMES, len(r), r))
    return found[:40]


def detect_static_output_dir(root: Path, framework: str = "") -> str:
    """SPA build-output hint from repo files/deps (generated config only)."""
    names = {p.name for p in _repository_files(root)}
    pkg = ""
    try:
        pkg = (root / "package.json").read_text(encoding="utf-8", errors="ignore")
    except OSError:
        pass
    if "react-scripts" in pkg:
        return "build"
    if "vite" in pkg or (root / "vite.config.js").is_file() \
            or (root / "vite.config.ts").is_file():
        return "dist"
    # Nested SPA: vite config / package.json below the root.
    for path in _repository_files(root):
        rel = path.relative_to(root).as_posix()
        if path.name in {"vite.config.js", "vite.config.ts",
                         "vite.config.mjs"} and "/" in rel:
            return rel.rsplit("/", 1)[0] + "/dist"
        if path.name == "package.json" and "/" in rel:
            try:
                nested = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            directory = rel.rsplit("/", 1)[0]
            if "react-scripts" in nested:
                return directory + "/build"
            if '"vite"' in nested:
                return directory + "/dist"
    if framework.lower() in {"react", "vue", "angular", "svelte"}:
        return "dist"
    if "index.html" in names:
        # locate shallowest index.html
        cands = [p.relative_to(root).as_posix() for p in _repository_files(root) if p.name == "index.html"]
        cands.sort(key=lambda x: (x.count("/"), x))
        if cands:
            d = cands[0].rsplit("/",1)[0] if "/" in cands[0] else ""
            return d
    return ""


def detect_health_path(root: Path) -> str:
    """Detect a health endpoint from the repository's own routes.

    Read-only and deterministic: scans bounded source files for route
    registrations whose final segment names a health endpoint
    (``/api/health``, ``/healthz`` ...). Returns "" when none is found;
    planning then uses framework defaults and VERIFY_HEALTH
    auto-discovers at runtime. The user is never asked to add a route.
    """
    found: list[str] = []
    for path in _repository_files(root):
        if path.suffix.lower() not in {".py", ".js", ".ts", ".mjs", ".cjs", ".tsx", ".jsx", ".php", ".rb", ".go"}:
            continue
        content = _read_file(path, MAX_FILE_BYTES)
        if not content:
            continue
        for pattern in _ROUTE_PATTERNS:
            for match in pattern.finditer(content):
                route = match.group(1).strip()
                if not route or "{" in route or "<" in route or ":" in route.split("/")[-1]:
                    continue
                route = "/" + route.strip("/")
                segment = route.rsplit("/", 1)[-1].lower()
                if segment in _HEALTH_ROUTE_NAMES and route not in found:
                    found.append(route)
    if not found:
        return ""
    # Prefer the most conventional spelling when several exist.
    for preferred in ("/health", "/api/health", "/healthz", "/ready"):
        if preferred in found:
            return preferred
    return sorted(found, key=len)[0]


def analyze_repository(root: Path) -> Detection:
    return analyze_repository_with_source(root)[0]


def _explicit_start_commands(root: Path) -> tuple[set[str], str]:
    """Start commands the user declared themselves (never overridden).

    ``package.json`` ``scripts.start`` and a Procfile ``web:`` line are
    explicit intent; the hardcoded ``app.main:app`` / ``--app app`` guesses
    are not.  Returns (all explicit commands, the Procfile web command).
    """
    explicit: set[str] = set()
    package_raw = _read_file(root / "package.json", MAX_FILE_BYTES)
    if package_raw:
        try:
            package = json.loads(package_raw)
            scripts = package.get("scripts") if isinstance(package, dict) else None
            if isinstance(scripts, dict) and scripts.get("start"):
                explicit.add(str(scripts["start"]).strip())
        except json.JSONDecodeError:
            pass
    procfile_command = ""
    procfile = _read_file(root / "Procfile", MAX_FILE_BYTES)
    for line in procfile.splitlines():
        match = re.match(r"\s*web\s*:\s*(.+?)\s*$", line)
        if match:
            procfile_command = match.group(1)
            explicit.add(procfile_command)
    return explicit, procfile_command


def _command_module_ref(command: str) -> str:
    """The ``module:attr`` a uvicorn/gunicorn/flask command points at."""
    match = re.search(
        r"(?:uvicorn|gunicorn)\s+(?:--[\w-]+(?:=\S+|\s+\S+)?\s+)*"
        r"([A-Za-z_][\w.]*:[A-Za-z_]\w*)",
        command,
    )
    if match:
        return match.group(1)
    match = re.search(r"--app\s+([A-Za-z_][\w.]*(?::[A-Za-z_]\w*)?)", command)
    return match.group(1) if match else ""


def _apply_entrypoint(payload: dict[str, Any], root: Path) -> None:
    """Fill ``entrypoint`` and let it correct an assumed start command.

    The rule engine (and the LLM) guess ``uvicorn app.main:app`` /
    ``flask --app app`` / ``manage.py runserver`` without looking at where
    the application object actually lives; that guess crash-looped real
    deployments.  A discovered entrypoint therefore wins over a hardcoded
    default, over a missing command, and over any Python command pointing
    at a different ``module:attr`` than the one that exists.  An explicit
    ``scripts.start`` / Procfile command is user intent and is kept.
    """
    framework = str(payload.get("framework") or "")
    entrypoint = best_entrypoint(root, framework)
    payload["entrypoint"] = entrypoint or {}
    explicit, procfile_command = _explicit_start_commands(root)
    current = str(payload.get("start_cmd") or "").strip()
    if procfile_command and current not in explicit and (
        not current or is_assumed_default_start(current)
    ):
        # The user's own Procfile beats both the hardcoded guess and the
        # discovered command; discovery still fills `entrypoint` above.
        payload["start_cmd"] = procfile_command
        if not entrypoint:
            return
        command = start_command_for(entrypoint)
        if command:
            payload["entrypoint"] = {**entrypoint, "start_command": command}
        return
    if not entrypoint:
        return
    command = start_command_for(entrypoint)
    if not command:
        payload["entrypoint"] = {}
        return
    # Keep the stored entrypoint's command in sync with the validated one.
    entrypoint = {**entrypoint, "start_command": command}
    payload["entrypoint"] = entrypoint

    if framework.strip().lower() in {"", "unknown"}:
        # Deterministic evidence beats an unknown classification.
        payload["framework"] = entrypoint.get("framework") or framework
        if str(payload.get("runtime") or "unknown").lower() == "unknown":
            payload["runtime"] = entrypoint.get("runtime") or payload.get("runtime")
        if str(payload.get("language") or "unknown").lower() == "unknown":
            payload["language"] = (
                "Python" if entrypoint.get("runtime") == "Python" else "JavaScript"
            )

    if current and current in explicit:
        return
    if not current or is_assumed_default_start(current):
        payload["start_cmd"] = command
        return
    if entrypoint.get("runtime") == "Python":
        discovered_ref = f"{entrypoint.get('module')}:{entrypoint.get('attr')}"
        current_ref = _command_module_ref(current)
        if current_ref and current_ref != discovered_ref:
            payload["start_cmd"] = command


def _apply_deterministic_findings(detection: Detection, root: Path) -> Detection:
    """Overwrite the model-influenced fields that must never be guessed.

    Runtime versions and the environment schema are read from the repository's own
    files, so they are resolved *after* detection and always overwrite whatever the
    rule engine or the LLM produced. A hallucinated Java version installs the wrong
    JDK; a hallucinated variable name blocks a deployment on a variable that does
    not exist. Neither is acceptable, so neither is taken from a model.
    """
    settings = get_settings()
    payload = detection.model_dump()
    # Package manager is deterministic (lockfiles/defaults), never LLM-guessed
    # and never "unknown" for a known runtime.
    try:
        _manifests, _tree, _files = _load_manifests(root)
        _pm = detect_package_manager(
            [f.relative_to(root).as_posix() for f in _files], _manifests,
            str(payload.get("runtime") or ""))
        if _pm["manager"] != "unknown":
            payload["package_manager"] = _pm["manager"]
        else:
            payload["package_manager"] = normalize_manager(
                str(payload.get("package_manager") or ""),
                str(payload.get("runtime") or ""))
    except Exception:
        payload["package_manager"] = normalize_manager(
            str(payload.get("package_manager") or ""),
            str(payload.get("runtime") or ""))
    try:
        payload["health_path"] = detect_health_path(root)
        payload["routes"] = detect_routes(root)
        payload["static_output_dir"] = detect_static_output_dir(root, str(payload.get("framework") or ""))
    except Exception:
        logger.exception("Health endpoint detection failed; runtime auto-discovery will handle it")
        payload["health_path"] = ""
        payload["routes"] = []
        payload["static_output_dir"] = ""

    try:
        requirements = detect_runtime_requirements(root)
        payload["runtime_requirements"] = [item.to_dict() for item in requirements]
    except Exception:  # Detection must never fail because of one unreadable file.
        logger.exception("Runtime version detection failed; continuing without declared versions")
        payload["runtime_requirements"] = []

    try:
        schema = discover_environment_schema(
            root, allow_repo_dotenv=bool(getattr(settings, "environment_allow_repo_dotenv", False)),
        )
        payload["env_schema"] = schema.to_payload()
        payload["env_discovery"] = schema.to_dict()
        classified = classify_environment(schema.variables)
        # `env_vars_required` keeps its existing meaning for every consumer, but
        # is now the classified HIGH-confidence required set rather than a regex
        # sweep over every string in the repository.
        payload["env_vars_required"] = [item.name for item in classified if item.required]
    except Exception:
        logger.exception("Environment discovery failed; continuing without an environment schema")
        payload["env_schema"] = []
        payload["env_discovery"] = {"reliable": False, "notes": [
            "Environment discovery could not complete for this repository. Define the variables "
            "manually in LaunchForge before deploying."
        ]}

    try:
        _apply_entrypoint(payload, root)
    except Exception:
        logger.exception("Entrypoint discovery failed; keeping detected start command")
        payload["entrypoint"] = {}

    return Detection.model_validate(payload)


def analyze_repository_with_source(root: Path) -> tuple[Detection, str]:
    rules, context = analyze_rules(root)
    use_ai = context["needs_llm"] and bool(get_settings().groq_api_key.strip())
    result = _llm_detection(context, rules) if use_ai else rules
    detection = Detection.model_validate(result.model_dump())
    return _apply_deterministic_findings(detection, root), "groq" if use_ai else "rule_engine"


def shallow_clone(repository_url: str, destination: Path, timeout_seconds: int, branch: str | None = None) -> str:
    if not shutil.which("git"):
        raise RepositoryAnalysisError("Git is not installed on the worker.")
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    try:
        clone_cmd = ["git", "clone", "--depth", "1", "--single-branch", "--no-tags"]
        if branch:
            # Only the branch the user explicitly selected and validated.
            clone_cmd += ["--branch", branch]
        clone_cmd += [repository_url, str(destination)]
        subprocess.run(clone_cmd, check=True, capture_output=True, text=True, timeout=timeout_seconds, env=env)
        result = subprocess.run(["git", "-C", str(destination), "rev-parse", "HEAD"], check=True, capture_output=True, text=True, timeout=10, env=env)
    except subprocess.TimeoutExpired as exc:
        raise AnalysisTimeout("Repository analysis timed out while cloning.") from exc
    except (OSError, subprocess.CalledProcessError) as exc:
        raise RepositoryAnalysisError("The repository could not be cloned for analysis.") from exc
    sha = result.stdout.strip()
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise RepositoryAnalysisError("Git returned an invalid commit SHA.")
    return sha


def analyze_cloned_repository(repository_url: str) -> tuple[str, Detection]:
    settings = get_settings()
    with tempfile.TemporaryDirectory(prefix="repo-analysis-") as temp:
        root = Path(temp) / "repository"
        sha = shallow_clone(repository_url, root, settings.analysis_timeout_seconds)
        return sha, analyze_repository(root)
