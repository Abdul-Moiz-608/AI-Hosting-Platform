"""Authoritative runtime version requirements read from the repository.

Part C classifies *which* stack a repository uses; this module answers the
narrower question "which runtime **version** did the project actually declare".
It reads only the files that are authoritative for that answer:

    Python   .python-version, pyproject.toml (requires-python), runtime.txt
    Node.js  .nvmrc, package.json (engines.node)
    Java     pom.xml, build.gradle(.kts), toolchain declarations
    Go       go.mod (go / toolchain directives)

A version found in one of those files is a declaration by the project's authors,
so it outranks anything inferred from prose or produced by the LLM.  Nothing here
executes, imports, or installs anything: it is bounded text parsing over a
checkout that already exists, exactly like :mod:`app.repository_analysis`.

The result travels in the plan's ``detection`` block as ``runtime_requirements``,
which the capability scan and the runtime provisioning step both read.
"""
from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python 3.10 fallback
    tomllib = None

logger = logging.getLogger(__name__)

# One manifest is never large enough to need more than this, and the cap keeps a
# hostile repository from turning detection into a memory problem.
MAX_FILE_BYTES = 64 * 1024
# A polyglot repository keeps its Java module in backend/ and its frontend in
# frontend/, so the search covers the root and one level below it.
MAX_DEPTH = 1

# Directories that never hold a project's own declaration.
_SKIP_DIRS = frozenset({
    ".git", "node_modules", "vendor", "dist", "build", ".next", ".venv", "venv",
    "target", "__pycache__", ".gradle", ".m2", ".idea", ".vscode", "test", "tests",
    "example", "examples", "fixtures", "testdata",
})


@dataclass(frozen=True)
class RuntimeRequirement:
    """One declared runtime version, and the file that declared it."""

    # Canonical runtime id, matching app.runtime_matrix.RUNTIME_SPECS.
    runtime: str
    # Normalised dotted version the project needs at minimum: "3.11", "20", "21".
    version: str
    # Repository-relative file the declaration came from.
    source: str
    # The raw text as written, kept so the audit trail can show the declaration.
    expression: str = ""

    @property
    def floor(self) -> tuple[int, ...]:
        """The version tuple an installed runtime must be greater or equal to."""
        return tuple(int(part) for part in self.version.split(".") if part.isdigit())

    def to_dict(self) -> dict[str, Any]:
        return {
            "runtime": self.runtime, "version": self.version,
            "source": self.source, "expression": self.expression,
        }


def requirement_from_dict(value: Any) -> RuntimeRequirement | None:
    """Rebuild one requirement from a plan's stored ``detection`` block."""
    if not isinstance(value, dict):
        return None
    runtime = str(value.get("runtime") or "").strip().lower()
    version = _normalise(str(value.get("version") or ""))
    if not runtime or not version:
        return None
    return RuntimeRequirement(
        runtime=runtime, version=version,
        source=str(value.get("source") or ""), expression=str(value.get("expression") or ""),
    )


def requirements_from_detection(detection: dict[str, Any] | None) -> list[RuntimeRequirement]:
    """Every declared requirement recorded in a detection block, in order."""
    raw = (detection or {}).get("runtime_requirements") or []
    if not isinstance(raw, (list, tuple)):
        return []
    resolved = [requirement_from_dict(item) for item in raw]
    return [item for item in resolved if item is not None]


# ── Version normalisation ──────────────────────────────────────────────────

# A version specifier's lower bound: ">=3.11,<4" -> 3.11, "^20.11.0" -> 20.11.0.
_LOWER_BOUND = re.compile(r"(?:>=|~=|\^|~|==|>)?\s*v?(\d+(?:\.\d+)*)")
# Java writes 8 as "1.8"; every later release dropped the "1." prefix.
_LEGACY_JAVA = re.compile(r"^1\.([5-9])$")


def _normalise(text: str, keep_parts: int = 2) -> str:
    """Reduce a raw declaration to the dotted floor this platform installs against.

    Only the parts that decide which package to install are kept: a patch level
    never selects a different Node.js or JDK package, and keeping it would make
    an exact-match comparison fail against a perfectly compatible runtime.
    """
    match = _LOWER_BOUND.search(str(text or "").strip())
    if not match:
        return ""
    version = match.group(1)
    legacy = _LEGACY_JAVA.match(version)
    if legacy:
        return legacy.group(1)
    parts = [part for part in version.split(".") if part.isdigit()][:keep_parts]
    while len(parts) > 1 and parts[-1] == "0" and len(parts) > keep_parts:
        parts.pop()
    return ".".join(parts)


def _java_version(text: str) -> str:
    """Java declares a major release only, never a dotted version."""
    return _normalise(text, keep_parts=1)


def _read(path: Path) -> str:
    try:
        if not path.is_file() or path.stat().st_size > MAX_FILE_BYTES:
            return ""
        return path.read_text(encoding="utf-8", errors="replace")
    except (OSError, UnicodeError):
        return ""


# ── Per-runtime parsers ────────────────────────────────────────────────────

def _python_version_file(text: str) -> str:
    """`.python-version` as pyenv writes it. Non-CPython entries are ignored."""
    for line in text.splitlines():
        candidate = line.strip()
        if not candidate or candidate.startswith("#"):
            continue
        # "pypy3.10-7.3.12" / "graalpy-23" declare a different interpreter, and
        # this platform provisions CPython only.
        if not re.match(r"^(?:python-?)?\d", candidate):
            continue
        version = _normalise(candidate)
        if version:
            return version
    return ""


def _runtime_txt(text: str) -> str:
    """`runtime.txt` as the Heroku/Buildpack convention writes it."""
    match = re.search(r"(?im)^\s*python-?\s*(\d+(?:\.\d+)*)", text)
    return _normalise(match.group(1)) if match else ""


def _pyproject_python(text: str) -> tuple[str, str]:
    """``requires-python`` (PEP 621) or Poetry's ``python`` dependency."""
    if tomllib:
        try:
            data = tomllib.loads(text)
        except (tomllib.TOMLDecodeError, ValueError):
            data = {}
        if isinstance(data, dict):
            declared = ((data.get("project") or {}) if isinstance(data.get("project"), dict) else {}).get("requires-python")
            if isinstance(declared, str) and declared.strip():
                return _normalise(declared), declared.strip()
            poetry = (((data.get("tool") or {}).get("poetry") or {}).get("dependencies") or {})
            candidate = poetry.get("python") if isinstance(poetry, dict) else None
            if isinstance(candidate, dict):
                candidate = candidate.get("version")
            if isinstance(candidate, str) and candidate.strip():
                return _normalise(candidate), candidate.strip()
            return "", ""
    # tomllib is unavailable: fall back to the two lines that carry the answer.
    match = re.search(r"(?im)^\s*requires-python\s*=\s*[\"']([^\"']+)[\"']", text)
    if not match:
        match = re.search(r"(?im)^\s*python\s*=\s*[\"']([^\"']+)[\"']", text)
    return (_normalise(match.group(1)), match.group(1)) if match else ("", "")


def _nvmrc(text: str) -> str:
    """`.nvmrc`. Codename aliases (`lts/iron`) name no version we can install."""
    candidate = next((line.strip() for line in text.splitlines() if line.strip()), "")
    if not candidate or not re.match(r"^v?\d", candidate):
        return ""
    return _normalise(candidate, keep_parts=1)


def _package_engines(text: str) -> tuple[str, str]:
    """``engines.node`` from package.json."""
    try:
        package = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return "", ""
    if not isinstance(package, dict):
        return "", ""
    engines = package.get("engines")
    declared = engines.get("node") if isinstance(engines, dict) else None
    if not isinstance(declared, str) or not declared.strip():
        return "", ""
    # "*" and ">=0" declare no floor at all.
    version = _normalise(declared, keep_parts=1)
    return (version, declared.strip()) if version and version != "0" else ("", "")


# Maven properties that decide the bytecode level, most specific first.
_MAVEN_PROPERTIES = (
    r"<maven\.compiler\.release>\s*([\w.]+)\s*</maven\.compiler\.release>",
    r"<java\.version>\s*([\w.]+)\s*</java\.version>",
    r"<maven\.compiler\.target>\s*([\w.]+)\s*</maven\.compiler\.target>",
    r"<maven\.compiler\.source>\s*([\w.]+)\s*</maven\.compiler\.source>",
    # Inside the compiler plugin's <configuration> block.
    r"<release>\s*(\d[\w.]*)\s*</release>",
    r"<target>\s*(\d[\w.]*)\s*</target>",
    r"<source>\s*(\d[\w.]*)\s*</source>",
)


def _pom_java(text: str) -> tuple[str, str]:
    for pattern in _MAVEN_PROPERTIES:
        match = re.search(pattern, text, re.IGNORECASE)
        if not match:
            continue
        version = _java_version(match.group(1))
        if version:
            return version, match.group(0).strip()
    return "", ""


# Gradle's several spellings of the same declaration, plus the toolchain block.
_GRADLE_PROPERTIES = (
    r"languageVersion\s*(?:\.set\()?\s*=?\s*JavaLanguageVersion\.of\(\s*(\d+)\s*\)",
    r"jvmToolchain\s*\(\s*(?:jdkVersion\s*=\s*)?(\d+)\s*\)",
    r"(?:sourceCompatibility|targetCompatibility)\s*=?\s*JavaVersion\.VERSION_(\d+(?:_\d+)?)",
    r"(?:sourceCompatibility|targetCompatibility)\s*=?\s*[\"']?(\d+(?:\.\d+)?)[\"']?",
    r"jvmTarget\s*=?\s*[\"']?(\d+(?:\.\d+)?)[\"']?",
)


def _gradle_java(text: str) -> tuple[str, str]:
    for pattern in _GRADLE_PROPERTIES:
        match = re.search(pattern, text)
        if not match:
            continue
        # JavaVersion.VERSION_1_8 spells 8 as "1_8".
        version = _java_version(match.group(1).replace("_", "."))
        if version:
            return version, match.group(0).strip()
    return "", ""


def _go_mod(text: str) -> tuple[str, str]:
    """The `toolchain` directive is exact; the `go` directive is the floor."""
    toolchain = re.search(r"(?im)^\s*toolchain\s+go(\d+(?:\.\d+)*)", text)
    if toolchain:
        return _normalise(toolchain.group(1)), toolchain.group(0).strip()
    directive = re.search(r"(?im)^\s*go\s+(\d+(?:\.\d+)*)", text)
    return (_normalise(directive.group(1)), directive.group(0).strip()) if directive else ("", "")


# asdf/mise `.tool-versions`: a real toolchain declaration covering every runtime.
_TOOL_VERSION_NAMES: dict[str, str] = {
    "python": "python", "nodejs": "node.js", "node": "node.js",
    "java": "java", "golang": "go", "go": "go",
    "kotlin": "kotlin", "scala": "scala",
    "bun": "bun", "deno": "deno",
}


def _tool_versions(text: str) -> list[tuple[str, str, str]]:
    """Return ``(runtime_id, version, raw_line)`` for every recognised tool."""
    found: list[tuple[str, str, str]] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split()
        if len(parts) < 2:
            continue
        runtime = _TOOL_VERSION_NAMES.get(parts[0].strip().lower())
        if not runtime:
            continue
        # "temurin-21.0.1" and "openjdk-17" both name a JDK major release.
        raw = parts[1].strip()
        version = _java_version(raw.split("-")[-1]) if runtime == "java" else _normalise(
            raw.split("-")[-1], keep_parts=1 if runtime == "node.js" else 2,
        )
        if version:
            found.append((runtime, version, stripped))
    return found


# ── Repository scan ────────────────────────────────────────────────────────

# Filename -> (runtime id, parser). A parser returns either a version string or
# a ``(version, expression)`` pair.
_SINGLE_VALUE_FILES: dict[str, tuple[str, Any]] = {
    ".python-version": ("python", _python_version_file),
    "runtime.txt": ("python", _runtime_txt),
    ".nvmrc": ("node.js", _nvmrc),
    ".node-version": ("node.js", _nvmrc),
}
_PAIR_FILES: dict[str, tuple[str, Any]] = {
    "pyproject.toml": ("python", _pyproject_python),
    "package.json": ("node.js", _package_engines),
    "pom.xml": ("java", _pom_java),
    "build.gradle": ("java", _gradle_java),
    "build.gradle.kts": ("java", _gradle_java),
    "go.mod": ("go", _go_mod),
}

# The order a runtime's own sources are trusted in: an exact pin beats a range.
_SOURCE_PRECEDENCE: tuple[str, ...] = (
    ".tool-versions", ".python-version", ".node-version", ".nvmrc", "runtime.txt",
    "go.mod", "pom.xml", "build.gradle", "build.gradle.kts", "pyproject.toml", "package.json",
)


def _precedence(source: str) -> int:
    name = source.rsplit("/", 1)[-1]
    return _SOURCE_PRECEDENCE.index(name) if name in _SOURCE_PRECEDENCE else len(_SOURCE_PRECEDENCE)


def _candidate_files(root: Path) -> list[Path]:
    """Every declaration file at the release root or one directory below it."""
    wanted = set(_SINGLE_VALUE_FILES) | set(_PAIR_FILES) | {".tool-versions"}
    found: list[Path] = []
    for path in sorted(root.iterdir()) if root.is_dir() else []:
        if path.is_symlink():
            continue
        if path.is_file() and path.name in wanted:
            found.append(path)
        elif path.is_dir() and path.name not in _SKIP_DIRS and not path.name.startswith("."):
            for child in sorted(path.iterdir()):
                if child.is_file() and not child.is_symlink() and child.name in wanted:
                    found.append(child)
    return found


def detect_runtime_requirements(root: Path) -> list[RuntimeRequirement]:
    """Read every declared runtime version in ``root``, highest floor per runtime.

    When a project declares the same runtime in several files, the *highest*
    declared version wins: a project whose ``pom.xml`` targets 21 cannot be built
    by a JDK 17 named somewhere else, and choosing the lower value is exactly the
    silent downgrade this platform must never perform.
    """
    best: dict[str, RuntimeRequirement] = {}

    def offer(runtime: str, version: str, source: str, expression: str) -> None:
        if not runtime or not version:
            return
        candidate = RuntimeRequirement(
            runtime=runtime, version=version, source=source, expression=expression or version,
        )
        current = best.get(runtime)
        if current is None:
            best[runtime] = candidate
            return
        # Higher floor wins; an equal floor keeps the more authoritative source.
        if candidate.floor > current.floor:
            best[runtime] = candidate
        elif candidate.floor == current.floor and _precedence(source) < _precedence(current.source):
            best[runtime] = candidate

    for path in _candidate_files(root):
        try:
            relative = path.relative_to(root).as_posix()
        except ValueError:  # pragma: no cover - paths come from the walk above.
            continue
        text = _read(path)
        if not text:
            continue
        name = path.name
        if name == ".tool-versions":
            for runtime, version, raw in _tool_versions(text):
                offer(runtime, version, relative, raw)
            continue
        if name in _SINGLE_VALUE_FILES:
            runtime, parser = _SINGLE_VALUE_FILES[name]
            offer(runtime, parser(text), relative, "")
            continue
        runtime, parser = _PAIR_FILES[name]
        version, expression = parser(text)
        offer(runtime, version, relative, expression)

    ordered = sorted(best.values(), key=lambda item: (_precedence(item.source), item.runtime))
    if ordered:
        logger.info(
            "Declared runtime versions: %s",
            ", ".join(f"{item.runtime} {item.version} ({item.source})" for item in ordered),
        )
    return ordered


def describe(requirements: Iterable[RuntimeRequirement]) -> str:
    """A one-line, log-safe summary of what the repository declared."""
    parts = [f"{item.runtime} {item.version} from {item.source}" for item in requirements]
    return "; ".join(parts) or "no runtime version was declared by the repository"
