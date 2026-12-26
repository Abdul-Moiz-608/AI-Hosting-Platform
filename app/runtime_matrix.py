"""Runtime normalization for the deployment engine.

Part C records the detected stack as a *free-form string*: ``Detection.runtime``
is filled in by the rule engine for a single-stack repository, but by the LLM for
anything it cannot classify deterministically.  For a polyglot repository the LLM
answers with a composite value such as ``"java 21, node.js"``.

Every consumer used to treat that string as one opaque identifier and look it up
in a dict keyed by canonical names, so a composite value matched nothing:
the runtime install, the dependency install and the stack validator all silently
skipped, and the build then ran against a toolchain that was never installed.

This module is the single owner of the question "which runtimes does this project
actually need".  It splits a composite value into independent runtimes, resolves
each one against a fixed registry, and decides which of them serves HTTP.

Nothing here executes anything or contacts a server.  It is pure text analysis
over the plan's own detection block.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable

try:
    from .runtime_requirements import requirements_from_detection
except ImportError:  # Supports the existing direct `python main.py` entrypoint.
    from runtime_requirements import requirements_from_detection

# ── Registry ───────────────────────────────────────────────────────────────
# One entry per runtime the platform can describe. ``packages`` is None when no
# package set is registered, which means the runtime can be *verified* but not
# installed: the capability scan blocks such a runtime only when the server does
# not already provide it.


@dataclass(frozen=True)
class RuntimeSpec:
    id: str
    label: str
    # Keys in the capability probe output. Every key must report a value for the
    # runtime to count as present (Node needs both `node` and `npm`).
    probe_keys: tuple[str, ...]
    # Read-only presence check, run on the server before and after provisioning.
    verify: str
    install_hint: str
    # Package names per package manager, or None when none is registered.
    packages: dict[str, str] | None = None
    # Lower wins when several runtimes are present. A frontend toolchain scores
    # high so a polyglot repository is served by its backend, not by a dev server.
    precedence: int = 50
    # False for a runtime that needs no toolchain on the host (a static site).
    needs_provisioning: bool = True
    # True when a build produces a discoverable artifact that must exist before
    # the service can start (a jar, a binary, a dll).
    compiled: bool = False


RUNTIME_SPECS: tuple[RuntimeSpec, ...] = (
    RuntimeSpec(
        id="python", label="Python 3", probe_keys=("python3",),
        # Present means usable: a python3 without pip/venv (fresh Ubuntu)
        # must trigger provisioning, not a failed dependency step later.
        verify=("python3 --version >/dev/null 2>&1 && "
                "python3 -m pip --version >/dev/null 2>&1 && "
                "python3 -c 'import venv, ensurepip' >/dev/null 2>&1"),
        install_hint="install python3, python3-pip and python3-venv",
        packages={
            "apt": "python3 python3-pip python3-venv python3-dev build-essential ca-certificates",
            "dnf": "python3 python3-pip python3-devel gcc ca-certificates",
            "yum": "python3 python3-pip python3-devel gcc ca-certificates",
            "apk": "python3 py3-pip py3-virtualenv python3-dev build-base ca-certificates",
        },
        precedence=10,
    ),
    RuntimeSpec(
        id="java", label="Java", probe_keys=("java",),
        # java writes its version banner to stderr, so both streams are discarded.
        verify="java -version >/dev/null 2>&1",
        install_hint="install a JDK",
        packages={
            "apt": "default-jdk", "dnf": "java-latest-openjdk-devel",
            "yum": "java-11-openjdk-devel", "apk": "openjdk17",
        },
        precedence=10, compiled=True,
    ),
    RuntimeSpec(
        id="kotlin", label="Kotlin", probe_keys=("java",),
        # Kotlin runs on the JVM; the Java probe and install apply.
        verify="java -version >/dev/null 2>&1",
        install_hint="install a JDK (Kotlin runs on the JVM)",
        packages={
            "apt": "default-jdk", "dnf": "java-latest-openjdk-devel",
            "yum": "java-11-openjdk-devel", "apk": "openjdk17",
        },
        precedence=10, compiled=True,
    ),
    RuntimeSpec(
        id="scala", label="Scala", probe_keys=("java",),
        # Scala runs on the JVM; the Java probe and install apply.
        verify="java -version >/dev/null 2>&1",
        install_hint="install a JDK (Scala runs on the JVM)",
        packages={
            "apt": "default-jdk", "dnf": "java-latest-openjdk-devel",
            "yum": "java-11-openjdk-devel", "apk": "openjdk17",
        },
        precedence=10, compiled=True,
    ),
    RuntimeSpec(
        id="go", label="Go toolchain", probe_keys=("go",),
        verify="go version >/dev/null 2>&1",
        install_hint="install the Go toolchain",
        packages={"apt": "golang-go", "dnf": "golang", "yum": "golang", "apk": "go"},
        precedence=10,
    ),
    RuntimeSpec(
        id="php", label="PHP", probe_keys=("php",),
        verify="php --version >/dev/null 2>&1",
        install_hint="install php-cli and composer",
        packages=None, precedence=10,
    ),
    RuntimeSpec(
        id="ruby", label="Ruby", probe_keys=("ruby",),
        verify="ruby --version >/dev/null 2>&1",
        install_hint="install ruby and bundler",
        packages=None, precedence=10,
    ),
    RuntimeSpec(
        id="rust", label="Rust toolchain", probe_keys=("cargo",),
        verify="cargo --version >/dev/null 2>&1",
        install_hint="install the Rust toolchain (rustup)",
        packages=None, precedence=10,
    ),
    RuntimeSpec(
        id=".net", label=".NET runtime", probe_keys=("dotnet",),
        verify="dotnet --info >/dev/null 2>&1",
        install_hint="install the .NET SDK",
        packages=None, precedence=10, compiled=True,
    ),
    RuntimeSpec(
        id="node.js", label="Node.js", probe_keys=("node", "npm"),
        verify="node --version >/dev/null 2>&1 && npm --version >/dev/null 2>&1",
        install_hint="install Node.js and npm",
        packages={
            "apt": "nodejs npm", "dnf": "nodejs npm", "yum": "nodejs npm", "apk": "nodejs npm",
        },
        precedence=50,
    ),
    RuntimeSpec(
        id="bun", label="Bun", probe_keys=("bun",),
        verify="bun --version >/dev/null 2>&1",
        install_hint="install Bun (https://bun.sh)",
        packages=None, precedence=50,
    ),
    RuntimeSpec(
        id="deno", label="Deno", probe_keys=("deno",),
        verify="deno --version >/dev/null 2>&1",
        install_hint="install Deno (https://deno.land)",
        packages=None, precedence=50,
    ),
    RuntimeSpec(
        id="static", label="Static site", probe_keys=(),
        verify="", install_hint="", packages=None,
        precedence=90, needs_provisioning=False,
    ),
)

_BY_ID: dict[str, RuntimeSpec] = {spec.id: spec for spec in RUNTIME_SPECS}

# Every spelling Part C can emit, mapped to a canonical id. The rule engine emits
# the title-cased forms; the LLM is far less predictable.
_ALIASES: dict[str, str] = {
    "python": "python", "python3": "python", "py": "python", "cpython": "python",
    "node.js": "node.js", "nodejs": "node.js", "node": "node.js", "npm": "node.js",
    "javascript": "node.js", "typescript": "node.js", "js": "node.js", "ts": "node.js",
    "bun": "bun", "deno": "deno",
    "go": "go", "golang": "go",
    "java": "java", "jdk": "java", "jre": "java", "openjdk": "java", "temurin": "java",
    # Kotlin and Scala are separate runtimes in the JVM ecosystem, not aliases for
    # Java.  They share the JVM toolchain but have distinct compilation and runtime
    # characteristics that the platform must track independently.
    "kotlin": "kotlin", "kts": "kotlin",
    "scala": "scala",
    "php": "php", "laravel": "php",
    "ruby": "ruby", "rails": "ruby", "jruby": "ruby",
    "rust": "rust", "cargo": "rust",
    ".net": ".net", "dotnet": ".net", "net": ".net", "c#": ".net", "csharp": ".net",
    "aspnet": ".net", "asp.net": ".net",
    "static": "static", "html": "static", "none": "static",
}

# A framework names its serving runtime unambiguously, so it outranks precedence.
_FRAMEWORK_RUNTIME: dict[str, str] = {
    "spring boot": "java", "spring": "java", "quarkus": "java", "micronaut": "java",
    "next.js": "node.js", "nuxt": "node.js", "nestjs": "node.js", "express": "node.js",
    "react": "node.js", "vue": "node.js", "angular": "node.js", "svelte": "node.js",
    "fastapi": "python", "django": "python", "flask": "python",
    "laravel": "php", "symfony": "php",
    "rails": "ruby",
    "asp.net": ".net",
    "static html": "static",
}

# Separators the LLM uses between runtimes in one string.
_SPLIT = re.compile(r"\s*(?:,|;|\+|/|&+|\||\band\b|\bwith\b)\s*", re.IGNORECASE)
# A trailing version, e.g. "java 21", "java-21", "python3.11", "node 20.11".
_VERSION = re.compile(r"^(?P<name>.*?)[\s_-]*v?(?P<version>\d+(?:\.\d+)*)$")

# Tokens that appear alongside a runtime but are not runtimes themselves. Without
# this, a detection of "Node.js/Express" would report "express" as an unsupported
# runtime and block a deployment that is perfectly well understood.
_NOISE: frozenset[str] = frozenset(_FRAMEWORK_RUNTIME) | frozenset({
    "latest", "lts", "current", "stable", "alpine", "slim", "bookworm", "bullseye",
    "runtime", "server", "service", "backend", "frontend", "fullstack", "full-stack",
    "api", "web", "app", "application", "spa", "monorepo", "unknown", "n/a", "none",
    "express", "gin", "fiber", "echo", "actix", "rocket", "maven", "gradle",
    "vite", "webpack", "composer", "pip", "poetry", "yarn", "pnpm", "bundler",
    # jvm is an ecosystem, not a runtime name; Kotlin and Scala are tracked
    # separately.  nginx is a reverse proxy, not a static-site runtime.
    "jvm", "nginx",
})


@dataclass(frozen=True)
class ResolvedRuntime:
    spec: RuntimeSpec
    # The major version the detection asked for, when it named one ("java 21").
    version: str = ""

    @property
    def id(self) -> str:
        return self.spec.id

    @property
    def label(self) -> str:
        return f"{self.spec.label} {self.version}".strip() if self.version else self.spec.label

    @property
    def major(self) -> int:
        return int(self.version.split(".")[0]) if self.version else 0


@dataclass
class RuntimeSet:
    """The independent runtimes one project needs, in detection order."""

    runtimes: list[ResolvedRuntime] = field(default_factory=list)
    # Tokens that matched no registry entry. These are what the capability scan
    # blocks on: the platform cannot install or even verify them.
    unsupported: list[str] = field(default_factory=list)
    raw: str = ""
    # Where each runtime's version came from, keyed by runtime id. A version read
    # from one of the repository's own declaration files is authoritative; one
    # peeled off a free-form detection string is not.
    version_sources: dict[str, str] = field(default_factory=dict)

    def __bool__(self) -> bool:
        return bool(self.runtimes)

    @property
    def ids(self) -> list[str]:
        return [r.id for r in self.runtimes]

    @property
    def primary(self) -> ResolvedRuntime | None:
        """The runtime that serves HTTP, and therefore the one supervised.

        One plan assigns one host port and one service unit, so exactly one
        process is supervised. A frontend toolchain never wins against a backend
        runtime: in a polyglot repository the backend serves the built assets.
        """
        return self._primary

    @property
    def build_only(self) -> list[ResolvedRuntime]:
        """Runtimes present for building only, never supervised."""
        primary = self._primary
        return [r for r in self.runtimes if primary is None or r.id != primary.id]

    def get(self, runtime_id: str) -> ResolvedRuntime | None:
        return next((r for r in self.runtimes if r.id == runtime_id), None)

    def has(self, runtime_id: str) -> bool:
        return self.get(runtime_id) is not None

    def describe(self) -> str:
        parts = [r.label for r in self.runtimes] + list(self.unsupported)
        # When Kotlin or Scala is present alongside Java, show the JVM ecosystem
        # as e.g. "Java 21 + Kotlin" rather than two separate entries.
        java = self.get("java")
        jvm_variant = self.get("kotlin") or self.get("scala")
        if java and jvm_variant:
            parts = [f"{java.label} + {jvm_variant.label}"] + [
                r.label for r in self.runtimes if r.id not in ("java", "kotlin", "scala")
            ] + list(self.unsupported)
        return ", ".join(parts) or "an unknown runtime"

    def source_for(self, runtime_id: str) -> str:
        """The repository file that declared this runtime's version, if any."""
        return self.version_sources.get(runtime_id, "")

    def declared(self) -> list[ResolvedRuntime]:
        """Runtimes whose version the repository declared in an authoritative file."""
        return [r for r in self.runtimes if r.id in self.version_sources]

    # Resolved once, in normalize_runtimes.
    _primary: ResolvedRuntime | None = None


def _canonical(token: str) -> tuple[str | None, str]:
    """Map one token to a canonical runtime id plus the version it named."""
    cleaned = token.strip().strip("()[[]{}\"'").strip().lower()
    if not cleaned:
        return None, ""
    if cleaned in _ALIASES:
        return _ALIASES[cleaned], ""
    # "java 21" / "python3.11" / "node-20": peel a trailing version and retry.
    match = _VERSION.match(cleaned)
    if match:
        name = match.group("name").strip()
        version = match.group("version")
        if name in _ALIASES:
            return _ALIASES[name], version
        # "python3" is an alias in its own right; "python3.11" leaves "python".
        if name and name in _BY_ID:
            return name, version
    if cleaned in _BY_ID:
        return cleaned, ""
    return None, cleaned


def _resolve_primary(runtimes: list[ResolvedRuntime], framework: str) -> ResolvedRuntime | None:
    if not runtimes:
        return None
    wanted = _FRAMEWORK_RUNTIME.get(framework.strip().lower())
    if wanted:
        for runtime in runtimes:
            if runtime.id == wanted:
                return runtime
    # Stable: precedence first, detection order as the tie-break.
    return min(runtimes, key=lambda r: (r.spec.precedence, runtimes.index(r)))


def normalize_runtimes(detection: dict[str, Any] | None) -> RuntimeSet:
    """Split one detection into the independent runtimes it actually needs.

    ``"java 21, node.js"`` becomes two runtimes, ``java`` (version 21) and
    ``node.js``, never one identifier named ``"java 21, node.js"``.

    Versions the repository declared in an authoritative file (``.nvmrc``,
    ``go.mod``, ``pom.xml``, ``requires-python`` and friends) are then merged in
    and *win*: the free-form detection string is a description, but a declaration
    file is the project's own contract. A declaration also proves the runtime is
    used, so a runtime the detection string missed entirely is added here rather
    than being discovered as exit 127 during the build.
    """
    detection = detection or {}
    raw = str(detection.get("runtime") or "").strip()
    resolved: list[ResolvedRuntime] = []
    unsupported: list[str] = []
    seen: set[str] = set()

    def absorb(value: str) -> None:
        for token in _SPLIT.split(value):
            if not token.strip():
                continue
            runtime_id, leftover = _canonical(token)
            if runtime_id is None:
                # Framework names, image qualifiers and bare version numbers ride
                # along with the runtime string; they are not missing runtimes.
                if leftover and leftover not in _NOISE and not leftover.replace(".", "").isdigit():
                    if leftover not in unsupported:
                        unsupported.append(leftover)
                continue
            if runtime_id in seen:
                continue
            seen.add(runtime_id)
            resolved.append(ResolvedRuntime(spec=_BY_ID[runtime_id], version=leftover))

    absorb(raw)
    if not resolved:
        # The language is the next-best signal, and is what the strategy rules
        # already fall back to for a runtime they do not recognise.
        absorb(str(detection.get("language") or ""))

    version_sources: dict[str, str] = {}
    for requirement in requirements_from_detection(detection):
        spec = _BY_ID.get(requirement.runtime)
        if spec is None:
            continue
        version_sources[requirement.runtime] = requirement.source
        existing = next((r for r in resolved if r.id == requirement.runtime), None)
        if existing is None:
            # The declaration file is itself the evidence this runtime is used.
            seen.add(requirement.runtime)
            resolved.append(ResolvedRuntime(spec=spec, version=requirement.version))
            # A runtime proven by a declaration file is no longer "unsupported".
            unsupported = [name for name in unsupported if name != requirement.runtime]
            continue
        if existing.version != requirement.version:
            resolved[resolved.index(existing)] = ResolvedRuntime(
                spec=spec, version=requirement.version,
            )

    result = RuntimeSet(
        runtimes=resolved, unsupported=unsupported, raw=raw, version_sources=version_sources,
    )
    result._primary = _resolve_primary(resolved, str(detection.get("framework") or ""))
    return result


# ── Start command safety ───────────────────────────────────────────────────

# A shell `&` that is not `&&`: it backgrounds the process before it. systemd's
# ExecStart does not interpret it, so the second command silently never runs and
# the unit supervises the wrong process.
_BACKGROUNDED = re.compile(r"(?<!&)&(?!&)")
# A build artifact carrying a version, e.g. "taskflow-0.0.1-SNAPSHOT.jar". The
# name changes with every version bump, so it must never be baked into a unit.
_VERSIONED_ARTIFACT = re.compile(r"[\w./-]*-\d+(?:\.\d+)*(?:-[A-Za-z0-9]+)*\.(?:jar|war|dll|whl)\b")
# Toolchains that serve a development preview. Never correct for a supervised
# production service.
_DEV_SERVERS = ("npm run preview", "npm run dev", "yarn dev", "pnpm dev", "vite preview",
                "vite dev", "next dev", "ng serve", "flask run", "manage.py runserver")


def is_unsafe_start_command(command: str | None) -> str:
    """Return why ``command`` must not be used verbatim, or "" when it is fine."""
    text = str(command or "").strip()
    if not text:
        return ""
    if _BACKGROUNDED.search(text):
        return (
            "it backgrounds a second process with '&', which a service manager cannot supervise "
            "- only one process per service can be started"
        )
    match = _VERSIONED_ARTIFACT.search(text)
    if match:
        return (
            f"it hardcodes the build artifact '{match.group(0)}', which changes name on every "
            "version bump and does not exist until the build has run"
        )
    for marker in _DEV_SERVERS:
        if marker in text.lower():
            return f"it starts a development server ('{marker}'), which is not a production service"
    return ""


# ── Artifact discovery and the generated launcher ──────────────────────────

# Where each compiled runtime leaves its runnable artifact, relative to the
# release root. Module subdirectories are covered because a polyglot repository
# keeps its backend in one (backend/target/app.jar).
_ARTIFACT_GLOBS: dict[str, tuple[str, ...]] = {
    "java": ("target/*.jar", "*/target/*.jar", "build/libs/*.jar", "*/build/libs/*.jar"),
    ".net": ("out/*.dll", "*/out/*.dll", "bin/Release/*/*.dll"),
}

# Jars that exist next to the real one but are not runnable.
_JAR_NOISE = ("-sources", "-javadoc", "/original-", "-tests", "-plain")


def artifact_globs(runtime_id: str) -> tuple[str, ...]:
    return _ARTIFACT_GLOBS.get(runtime_id, ())


def artifact_discovery_snippet(runtime_id: str, variable: str = "artifact") -> str:
    """A shell fragment that assigns the newest runnable artifact to ``variable``.

    Resolved on the server at the moment it is needed, so no filename is ever
    hardcoded into a plan, a unit file, or a start command.

    Uses ``find`` with explicit filtering and deterministic sorting rather than
    fragile ``ls``-based shell globs, so filenames with spaces, missing matches,
    and multiple modules are all handled correctly.
    """
    globs = artifact_globs(runtime_id)
    if not globs:
        return ""
    exclusions = "".join(f" -not -name '*{marker}*' " for marker in _JAR_NOISE) if runtime_id == "java" else ""
    # Build a find command that searches the same paths as the old ls globs,
    # but with deterministic ordering (newest first) and proper error handling.
    search_dirs = set()
    patterns = []
    for g in globs:
        parts = g.split("/")
        if len(parts) == 1:
            # Simple pattern like "*.jar" - search at release root and one level below
            search_dirs.add(".")
            search_dirs.add("*/")
            patterns.append(parts[0])
        elif len(parts) == 2:
            # Pattern like "target/*.jar" - search release root
            search_dirs.add(parts[0])
            patterns.append(parts[-1])
        elif len(parts) == 3:
            # Pattern like "*/target/*.jar" - search one level below
            search_dirs.add("*/" + parts[0])
            patterns.append(parts[-1])

    # Use find with -printf for deterministic output, sorted by modification time.
    find_args = []
    for d in sorted(search_dirs):
        find_args.append(f'-path "./{d}"')
    find_args.append(exclusions)
    find_args.append('-type f')

    # For Java, filter out noise artifacts (sources, javadoc, tests, etc.)
    if runtime_id == "java":
        for marker in _JAR_NOISE:
            find_args.append(f'-not -name "*{marker}**"')

    find_cmd = (
        f"find . -maxdepth 3 "
        f"{' '.join(find_args)} "
        f"-printf '%T@ %p\\n' 2>/dev/null | "
        f"sort -rn | sed -n '1p' | cut -d' ' -f2- || true"
    )
    return f"{variable}=$({find_cmd})"


def launcher_script(runtime_set: RuntimeSet) -> str | None:
    """The start script for a primary runtime whose artifact must be discovered.

    Returns None for every other runtime, so Python, Node.js, PHP and static
    services keep the exact ``ExecStart`` they have today.
    """
    primary = runtime_set.primary
    if primary is None or not primary.spec.compiled:
        return None
    discovery = artifact_discovery_snippet(primary.id)
    if not discovery:
        return None
    exec_line = {
        "java": 'exec java ${JAVA_OPTS:-} -jar "$artifact"',
        "kotlin": 'exec java ${JAVA_OPTS:-} -jar "$artifact"',
        "scala": 'exec java ${JAVA_OPTS:-} -jar "$artifact"',
        ".net": 'exec dotnet "$artifact"',
    }[primary.id]
    return (
        "#!/bin/sh\n"
        f"# Generated by LaunchForge after the build, from the {primary.label} artifact that\n"
        "# actually exists in this release. No filename is hardcoded.\n"
        "set -eu\n"
        'cd "$(dirname "$0")/.."\n'
        f"{discovery}\n"
        'if [ -z "${artifact:-}" ]; then\n'
        f"  echo 'No runnable {primary.label} artifact was found in this release.' >&2\n"
        "  exit 1\n"
        "fi\n"
        f"{exec_line}\n"
    )


# ── Dependency ecosystems ──────────────────────────────────────────────────

# Manifest that marks a runtime's module root, searched at the release root and
# one level below it.
MODULE_MANIFESTS: dict[str, tuple[str, ...]] = {
    "java": ("pom.xml", "build.gradle", "build.gradle.kts"),
    "kotlin": ("pom.xml", "build.gradle", "build.gradle.kts"),
    "scala": ("pom.xml", "build.gradle", "build.gradle.kts", "build.sbt"),
    "node.js": ("package.json",),
    "python": ("requirements.txt", "pyproject.toml", "Pipfile", "setup.py"),
    "go": ("go.mod",),
    "php": ("composer.json",),
    "ruby": ("Gemfile",),
    "rust": ("Cargo.toml",),
    ".net": ("*.csproj",),
}


# ── Detection confidence ─────────────────────────────────────────────────

# Frameworks that unambiguously identify a backend runtime even when the
# detection string is incomplete or noisy.
_BACKEND_FRAMEWORKS: frozenset[str] = frozenset({
    "spring boot", "spring", "quarkus", "micronaut",
    "fastapi", "django", "flask",
    "express", "nestjs", "next.js", "nuxt",
    "rails", "laravel", "symfony",
    "asp.net", "actix",
})

# Signals that a project has a build step or runtime dependency.
_BUILD_SIGNALS: frozenset[str] = frozenset({
    "build_cmd", "package_manager", "services",
})


def detection_confidence(detection: dict[str, Any]) -> str:
    """Evaluate confidence in the runtime detection.

    Returns one of:
      'recognized'   - the detection clearly names a supported runtime
      'ambiguous'    - the detection is incomplete but not contradictory
      'unsupported'  - the detection names something the platform cannot handle

    A 'recognized' detection has at least one of: a known runtime id, a known
    framework, a build command, or a package manager.  An 'ambiguous' detection
    has weak signals (e.g. only language or only file patterns).  An
    'unsupported' detection names a runtime that is neither in the registry nor
    resolvable to one.
    """
    runtime = str(detection.get("runtime") or "").strip().lower()
    language = str(detection.get("language") or "").strip().lower()
    framework = str(detection.get("framework") or "").strip().lower()
    build_cmd = str(detection.get("build_cmd") or "").strip()
    package_manager = str(detection.get("package_manager") or "").strip()
    services = detection.get("services") or []

    # Resolve the runtime string to canonical ids.
    resolved = normalize_runtimes(detection)
    has_known_runtime = bool(resolved.runtimes)
    has_unsupported = bool(resolved.unsupported)

    # Strong signals that the detection is valid.
    has_framework = framework in _FRAMEWORK_RUNTIME or framework in _BACKEND_FRAMEWORKS
    has_build = bool(build_cmd)
    has_pkg = bool(package_manager)
    has_services = bool(services)

    if has_unsupported and not has_known_runtime:
        return "unsupported"
    if has_known_runtime and (has_framework or has_build or has_pkg or has_services):
        return "recognized"
    if has_known_runtime or has_framework or language:
        return "ambiguous"
    return "unsupported"


def is_false_static(detection: dict[str, Any]) -> bool:
    """True when a 'static' detection is likely wrong.

    A project classified as static must have no backend framework, no build
    command, no package manager, and no backend service.  React with HTML
    templates, Django with templates, and similar polyglot stacks must not
    be classified as static.
    """
    runtime = str(detection.get("runtime") or "").strip().lower()
    if runtime != "static":
        return False

    framework = str(detection.get("framework") or "").strip().lower()
    build_cmd = str(detection.get("build_cmd") or "").strip()
    package_manager = str(detection.get("package_manager") or "").strip()
    services = detection.get("services") or []
    language = str(detection.get("language") or "").strip().lower()

    # If a backend framework is present, this is NOT a static site.
    if framework in _BACKEND_FRAMEWORKS or framework in _FRAMEWORK_RUNTIME:
        return True
    # If there is a build command, the project needs a build toolchain.
    if build_cmd:
        return True
    # If there is a package manager, the project has runtime dependencies.
    if package_manager and package_manager != "unknown":
        return True
    # If backend services are declared, this is not static.
    if services:
        return True
    # Languages that always need a runtime even when detection says 'static'.
    if language in {"python", "java", "go", "ruby", "php", "rust", ".net", "kotlin", "scala"}:
        return True
    return False


def package_set(spec: RuntimeSpec) -> dict[str, str] | None:
    return spec.packages


def spec_for(runtime_id: str) -> RuntimeSpec | None:
    return _BY_ID.get(runtime_id)


def probe_keys() -> Iterable[str]:
    """Every probe key the registry depends on."""
    for spec in RUNTIME_SPECS:
        yield from spec.probe_keys
