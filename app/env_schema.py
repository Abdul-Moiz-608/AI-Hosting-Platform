"""Environment discovery: repository -> schema -> classification.

This module implements the discovery and classification half of the environment
pipeline.  It answers "which environment variables does this project declare, how
sure are we, and which of them are secrets" - and it answers it from *names and
schema only*.

    .env.example   README/docs   Source/config   Docker/Compose   Framework config
          \\             |              |               |                /
           `-------------+--------------+---------------+---------------'
                                       |
                        MERGE + NORMALIZE + DEDUPLICATE
                                       |
                          SOURCE CONFIDENCE (max across sources)
                                       |
                                CLASSIFY VARIABLE

Confidence rules, exactly as the pipeline specifies:

    .env.example entry ................................ HIGH
    Docker/Compose ${VAR} ............................. HIGH
    Framework-required ................................ HIGH
    README explicitly marked "required" ............... HIGH
    os.getenv("VAR") / os.environ["VAR"] ............ MEDIUM
    process.env.VAR ................................. MEDIUM
    weak / heuristic string match ...................... LOW

    HIGH   -> auto-require
    MEDIUM -> require user confirmation before enforcing
    LOW    -> surface for review only, NEVER auto-require

Nothing here reads a configured *value*.  A ``.env`` committed to the repository
is treated as sensitive: it is not opened at all unless deployment policy allows
it, and even then only its variable names are taken, never its values.  Storage
of actual values is the separate concern of :mod:`app.env_store`.
"""
from __future__ import annotations

import json
import logging
import os
import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Iterable

logger = logging.getLogger(__name__)

# Bounds mirroring app/repository_analysis.py: discovery must stay cheap and can
# never be turned into a memory problem by a hostile repository.
MAX_FILE_BYTES = 256 * 1024
MAX_TOTAL_BYTES = 4 * 1024 * 1024
MAX_DEPTH = 6
MAX_FILES = 1_500
MAX_DESCRIPTION_CHARS = 240
MAX_DEFAULT_CHARS = 120
# One variable never needs more evidence than this to be believed, and the cap
# keeps a repository that reads the same variable in 400 files from producing a
# 400-entry source list in the API response.
MAX_SOURCES_PER_VARIABLE = 12

IGNORED_DIRS = frozenset({
    ".git", ".hg", ".svn", "node_modules", "bower_components", "vendor", "dist",
    "build", ".next", ".nuxt", ".venv", "venv", "env", "__pycache__", ".pytest_cache",
    ".mypy_cache", ".ruff_cache", ".tox", "target", ".gradle", ".m2", ".idea",
    ".vscode", "coverage", ".turbo", ".cache", "site-packages",
})

SOURCE_SUFFIXES = frozenset({
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte",
    ".go", ".java", ".kt", ".rb", ".php", ".cs", ".rs", ".sh", ".env",
})
CONFIG_SUFFIXES = frozenset({".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".properties", ".json"})


class Confidence(str, Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


_CONFIDENCE_ORDER: dict[Confidence, int] = {
    Confidence.LOW: 0, Confidence.MEDIUM: 1, Confidence.HIGH: 2,
}


def _max_confidence(values: Iterable[Confidence]) -> Confidence:
    best = Confidence.LOW
    for value in values:
        if _CONFIDENCE_ORDER[value] > _CONFIDENCE_ORDER[best]:
            best = value
    return best


# ── Names ──────────────────────────────────────────────────────────────────

# A plausible environment variable name. Deliberately conservative: lowercase and
# mixed-case names exist but are rare, and accepting them turns every identifier
# in the repository into a candidate.
_ENV_NAME = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")

# Words that look like environment variables in prose but never are. Without this
# a README sentence about "the JSON API" invents two variables.
_NAME_STOPLIST = frozenset({
    "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "HTTP", "HTTPS",
    "JSON", "YAML", "XML", "HTML", "CSS", "SQL", "API", "URL", "URI", "UUID",
    "TODO", "FIXME", "NOTE", "WARNING", "ERROR", "INFO", "DEBUG", "TRACE",
    "README", "LICENSE", "MIT", "GPL", "CI", "CD", "OK", "ID", "IP", "TCP", "UDP",
    "SSH", "TLS", "SSL", "DNS", "CPU", "RAM", "GB", "MB", "KB", "OS", "VM",
    "AND", "OR", "NOT", "THE", "FOR", "WITH", "FROM", "THIS", "THAT", "ALL", "ANY",
    "NULL", "NONE", "TRUE", "FALSE", "YES", "NO", "ON", "OFF",
    "DOCKER", "COMPOSE", "NPM", "PIP", "GIT", "GITHUB", "AWS", "GCP",
})


def is_plausible_name(name: str) -> bool:
    """True when ``name`` can be an environment variable rather than prose."""
    candidate = (name or "").strip()
    if not _ENV_NAME.match(candidate) or candidate in _NAME_STOPLIST:
        return False
    # A bare word with no underscore is almost always prose or an acronym. It is
    # still accepted when another source already proved the variable exists; that
    # decision belongs to the caller, which passes ``known``.
    return True


# ── Secret classification ──────────────────────────────────────────────────

# A name matching this carries a credential, whatever its value looks like.
_SECRET_NAME = re.compile(
    r"(?:^|_)(?:"
    r"key|keys|secret|secrets|token|tokens|password|passwd|pwd|passphrase|"
    r"credential|credentials|cert|private|salt|seed|signature|dsn|auth"
    r")(?:_|$)"
    r"|(?:api[_-]?key|access[_-]?key|secret[_-]?key|private[_-]?key|"
    r"client[_-]?secret|auth[_-]?token|bearer|session[_-]?secret|encryption)",
    re.IGNORECASE,
)
# A connection string names a datastore or transport and carries credentials in
# practice, so it is treated as a secret even without a credential-ish word.
_CONNECTION_NAME = re.compile(
    r"(?:database|db|postgres|postgresql|mysql|mariadb|mongo|mongodb|redis|"
    r"amqp|rabbit|kafka|elastic|smtp|s3|sentry|vault)[_-]?(?:url|uri|dsn|host|conn|connection)"
    r"|^(?:database|db|redis|mongo|amqp|smtp)_(?:url|uri|dsn)$",
    re.IGNORECASE,
)
# Userinfo in a declared default: https://user:pass@host.
_URL_WITH_CREDENTIALS = re.compile(r"://[^/\s:@]+:[^/\s@]+@")


def is_secret_name(name: str, default: str = "") -> bool:
    """Flag a variable as a secret from its name, plus a declared-default hint."""
    candidate = (name or "").strip()
    if _SECRET_NAME.search(candidate) or _CONNECTION_NAME.search(candidate):
        return True
    if _URL_WITH_CREDENTIALS.search(default or ""):
        return True
    return False


# A placeholder in an example file is not a secret value. Anything else that sits
# under a secret-named variable is treated as one and never carried in a schema.
_PLACEHOLDER = re.compile(
    r"(?i)^(?:|-|x+|\.{3}|<[^>]*>|\{\{?[^}]*\}?\}|\$\{[^}]*\}|"
    r"your[_-]?\w*|my[_-]?\w*|some[_-]?\w*|example\w*|sample\w*|placeholder\w*|"
    r"changeme\w*|change[_-]?me\w*|replace[_-]?\w*|paste[_-]?\w*|todo|tbd|"
    r"insert[_-]?\w*|dummy\w*|fake\w*|test\w*|none|null|nil|unset|"
    r"[a-z_]*(?:key|secret|token|password)[a-z_]*_here)$"
)


def _safe_default(name: str, value: str) -> str:
    """A declared default that is safe to keep in a schema, or "".

    A template's placeholder is documentation and is kept: it is what tells a user
    what shape the value has. A concrete value under a secret-named variable is
    dropped, because a schema is never allowed to carry one.
    """
    text = (value or "").strip().strip("\"'")
    if not text:
        return ""
    if len(text) > MAX_DEFAULT_CHARS:
        text = text[:MAX_DEFAULT_CHARS]
    if is_secret_name(name, text) and not _PLACEHOLDER.match(text):
        return ""
    if _URL_WITH_CREDENTIALS.search(text):
        return ""
    return text


# ── Model ──────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class EnvSource:
    """One place a variable was found, and how much that place proves."""

    # env_example | docker | compose | framework | readme | source_python |
    # source_js | source_config | dotenv | heuristic
    kind: str
    location: str
    confidence: Confidence
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind, "location": self.location,
            "confidence": self.confidence.value, "detail": self.detail,
        }


@dataclass
class EnvVariable:
    """One discovered variable: schema only, never a configured value."""

    name: str
    sources: list[EnvSource] = field(default_factory=list)
    # True when *any* source declared a default or a code-level fallback.
    has_default: bool = False
    default: str = ""
    description: str = ""
    # A framework declared this variable with no default, so it must be present.
    framework_required: bool = False
    # A source explicitly marked the variable optional.
    optional_hint: bool = False
    # A source explicitly marked the variable required.
    required_hint: bool = False

    @property
    def confidence(self) -> Confidence:
        return _max_confidence(source.confidence for source in self.sources)

    @property
    def is_secret(self) -> bool:
        return is_secret_name(self.name, self.default)

    def merge(self, other: "EnvVariable") -> None:
        """Union this variable with another sighting of the same exact-case name."""
        seen = {(source.kind, source.location) for source in self.sources}
        for source in other.sources:
            if (source.kind, source.location) in seen:
                continue
            seen.add((source.kind, source.location))
            if len(self.sources) < MAX_SOURCES_PER_VARIABLE:
                self.sources.append(source)
            elif _CONFIDENCE_ORDER[source.confidence] > _CONFIDENCE_ORDER[self.sources[-1].confidence]:
                # The cap is reached, but a stronger source must not be lost: it
                # is what decides this variable's confidence.
                self.sources[-1] = source
        self.has_default = self.has_default or other.has_default
        if not self.default and other.default:
            self.default = other.default
        if not self.description and other.description:
            self.description = other.description
        self.framework_required = self.framework_required or other.framework_required
        self.optional_hint = self.optional_hint or other.optional_hint
        self.required_hint = self.required_hint or other.required_hint

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "confidence": self.confidence.value,
            "is_secret": self.is_secret,
            "has_default": self.has_default,
            "default": self.default,
            "description": self.description[:MAX_DESCRIPTION_CHARS],
            "framework_required": self.framework_required,
            "optional_hint": self.optional_hint,
            "required_hint": self.required_hint,
            "label": env_name_to_label(self.name),
            "sources": [source.to_dict() for source in self.sources],
        }


@dataclass
class EnvSchema:
    """The merged, deduplicated schema for one repository."""

    variables: list[EnvVariable] = field(default_factory=list)
    # Human-readable notes about the discovery itself (missing template, a `.env`
    # deliberately not read, and so on).
    notes: list[str] = field(default_factory=list)
    # True when at least one HIGH-confidence source described the schema. When
    # this is False the user is asked to add `.env.example` rather than being
    # given guessed variables.
    reliable: bool = False
    # A `.env` exists in the repository. Recorded so the user can be told why it
    # was not used; its contents are never read unless policy allows it.
    dotenv_present: bool = False
    template_files: list[str] = field(default_factory=list)

    def to_payload(self) -> list[dict[str, Any]]:
        return [variable.to_dict() for variable in self.variables]

    def to_dict(self) -> dict[str, Any]:
        return {
            "reliable": self.reliable,
            "dotenv_present": self.dotenv_present,
            "template_files": list(self.template_files),
            "notes": list(self.notes),
            "total": len(self.variables),
        }


# ── File collection ────────────────────────────────────────────────────────

_TEMPLATE_NAMES = (
    ".env.example", ".env.sample", ".env.template", ".env.dist", ".env.defaults",
    "env.example", "env.sample", ".env.local.example", ".env.example.txt",
)
_DOTENV_NAMES = (".env", ".env.local", ".env.production", ".env.development")
_README_NAMES = ("readme", "readme.md", "readme.rst", "readme.txt", "contributing.md",
                 "install.md", "installation.md", "setup.md", "deployment.md", "deploy.md",
                 "configuration.md", "config.md", "environment.md", "getting-started.md")
_COMPOSE_NAMES = ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml",
                  "docker-compose.prod.yml", "docker-compose.override.yml")
_SPRING_NAMES = ("application.yml", "application.yaml", "application.properties")


def _read(path: Path, budget: int) -> str:
    if budget <= 0:
        return ""
    try:
        if not path.is_file() or path.stat().st_size > min(MAX_FILE_BYTES, budget):
            return ""
        return path.read_text(encoding="utf-8", errors="replace")
    except (OSError, UnicodeError):
        return ""


def _walk(root: Path) -> list[Path]:
    """Bounded walk over the files discovery can learn anything from."""
    found: list[Path] = []
    for current, dirs, names in os.walk(root):
        current_path = Path(current)
        try:
            depth = len(current_path.relative_to(root).parts)
        except ValueError:  # pragma: no cover - os.walk stays under root.
            continue
        dirs[:] = sorted(d for d in dirs if d not in IGNORED_DIRS)
        if depth >= MAX_DEPTH:
            dirs[:] = []
        for name in sorted(names):
            if len(found) >= MAX_FILES:
                return found
            path = current_path / name
            if path.is_symlink():
                continue
            lowered = name.lower()
            suffix = path.suffix.lower()
            interesting = (
                lowered in _TEMPLATE_NAMES
                or lowered in _DOTENV_NAMES
                or lowered in _README_NAMES
                or lowered in _COMPOSE_NAMES
                or lowered in _SPRING_NAMES
                or lowered.startswith("dockerfile")
                or lowered.startswith(".env")
                or suffix in SOURCE_SUFFIXES
                or suffix in CONFIG_SUFFIXES
            )
            if interesting:
                found.append(path)
    return found


# ── Source 1: .env.example and friends (HIGH) ──────────────────────────────

_TEMPLATE_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$")
_OPTIONAL_MARKER = re.compile(r"(?i)\boptional\b|\bnot required\b|\bif you want\b|\bdefaults? to\b")
_REQUIRED_MARKER = re.compile(r"(?i)\brequired\b|\bmust be set\b|\bmandatory\b|\byou must\b|\bneeded\b")


def _parse_template(text: str, location: str) -> list[EnvVariable]:
    """Names, comments and declared defaults from an example env file."""
    variables: list[EnvVariable] = []
    comment: list[str] = []
    for raw in text.splitlines():
        line = raw.rstrip()
        stripped = line.strip()
        if not stripped:
            comment.clear()
            continue
        if stripped.startswith("#"):
            body = stripped.lstrip("#").strip()
            # A commented-out assignment still declares the variable, and the
            # comment convention marks it optional.
            commented = _TEMPLATE_LINE.match(body)
            if commented and is_plausible_name(commented.group(1)):
                name = commented.group(1)
                value = commented.group(2).split(" #", 1)[0].strip()
                variables.append(EnvVariable(
                    name=name,
                    sources=[EnvSource("env_example", location, Confidence.HIGH,
                                       "commented-out entry in the example file")],
                    has_default=True, default=_safe_default(name, value),
                    description=" ".join(comment)[:MAX_DESCRIPTION_CHARS],
                    optional_hint=True,
                ))
                comment.clear()
                continue
            if body:
                comment.append(body)
            continue
        match = _TEMPLATE_LINE.match(line)
        if not match:
            comment.clear()
            continue
        name = match.group(1)
        if not is_plausible_name(name):
            comment.clear()
            continue
        value = match.group(2).strip()
        note = " ".join(comment)[:MAX_DESCRIPTION_CHARS]
        variables.append(EnvVariable(
            name=name,
            sources=[EnvSource("env_example", location, Confidence.HIGH, "declared in the example file")],
            has_default=bool(value),
            default=_safe_default(name, value),
            description=note,
            optional_hint=bool(_OPTIONAL_MARKER.search(note)),
            required_hint=bool(_REQUIRED_MARKER.search(note)) or not value,
        ))
        comment.clear()
    return variables


# ── Source 2: README / docs (names only) ───────────────────────────────────

_CODE_TOKEN = re.compile(r"`([A-Z][A-Z0-9_]{1,63})`")
_BARE_TOKEN = re.compile(r"\b([A-Z][A-Z0-9]*_[A-Z0-9_]{1,60})\b")


def _parse_readme(text: str, location: str, known: set[str]) -> list[EnvVariable]:
    """Variable *names* named in documentation, plus explicit required markers.

    Documentation is prose, so this source is deliberately weak: a name is only
    accepted when it is written as code, contains an underscore, or is already
    known from a stronger source. A name a document explicitly calls required is
    promoted to HIGH; everything else stays LOW and is surfaced for review only.
    """
    variables: list[EnvVariable] = []
    seen: set[str] = set()
    for number, line in enumerate(text.splitlines(), start=1):
        candidates: list[tuple[str, bool]] = [(name, True) for name in _CODE_TOKEN.findall(line)]
        candidates.extend((name, False) for name in _BARE_TOKEN.findall(line))
        if not candidates:
            continue
        explicit = bool(_REQUIRED_MARKER.search(line))
        optional = bool(_OPTIONAL_MARKER.search(line))
        for name, in_code in candidates:
            if name in seen or not is_plausible_name(name):
                continue
            if not in_code and "_" not in name and name not in known:
                continue
            seen.add(name)
            variables.append(EnvVariable(
                name=name,
                sources=[EnvSource(
                    "readme", f"{location}:{number}",
                    Confidence.HIGH if explicit else Confidence.LOW,
                    "documented as required" if explicit else "mentioned in documentation",
                )],
                description=line.strip()[:MAX_DESCRIPTION_CHARS],
                optional_hint=optional,
                required_hint=explicit,
            ))
    return variables


# ── Source 3: source code (MEDIUM) ─────────────────────────────────────────

# os.getenv("X")            -> MEDIUM, optional when a fallback argument follows
# os.environ["X"]           -> MEDIUM, no default (raises when absent)
# os.environ.get("X", ...)  -> MEDIUM, optional when a fallback argument follows
_PY_PATTERNS: tuple[tuple[re.Pattern[str], bool], ...] = (
    (re.compile(r"os\.getenv\(\s*[\"']([A-Za-z_][A-Za-z0-9_]*)[\"']\s*(,)?"), True),
    (re.compile(r"os\.environ\.get\(\s*[\"']([A-Za-z_][A-Za-z0-9_]*)[\"']\s*(,)?"), True),
    (re.compile(r"(?<!\.)\benviron\.get\(\s*[\"']([A-Za-z_][A-Za-z0-9_]*)[\"']\s*(,)?"), True),
    (re.compile(r"os\.environ\[\s*[\"']([A-Za-z_][A-Za-z0-9_]*)[\"']\s*\]()"), False),
    (re.compile(r"(?<!\.)\benviron\[\s*[\"']([A-Za-z_][A-Za-z0-9_]*)[\"']\s*\]()"), False),
    (re.compile(r"getenv\(\s*[\"']([A-Za-z_][A-Za-z0-9_]*)[\"']\s*(,)?"), True),
)

# process.env.X / process.env["X"] / import.meta.env.VITE_X
_JS_ATTR = re.compile(r"process\.env\.([A-Za-z_][A-Za-z0-9_]*)")
_JS_INDEX = re.compile(r"process\.env\[\s*[\"']([A-Za-z_][A-Za-z0-9_]*)[\"']\s*\]")
_VITE_ATTR = re.compile(r"import\.meta\.env\.([A-Za-z_][A-Za-z0-9_]*)")
# A fallback immediately after the read makes the variable optional.
_JS_FALLBACK = re.compile(r"^\s*(?:\|\||\?\?)")

# Other ecosystems read the environment too; they are the same MEDIUM strength.
_OTHER_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"System\.getenv\(\s*\"([A-Za-z_][A-Za-z0-9_]*)\"\s*\)"),          # Java
    re.compile(r"os\.Getenv\(\s*\"([A-Za-z_][A-Za-z0-9_]*)\"\s*\)"),              # Go
    re.compile(r"ENV\[\s*[\"']([A-Za-z_][A-Za-z0-9_]*)[\"']\s*\]"),               # Ruby
    re.compile(r"getenv\(\s*[\"']([A-Za-z_][A-Za-z0-9_]*)[\"']\s*\)"),            # PHP / C
    re.compile(r"env\(\s*[\"']([A-Za-z_][A-Za-z0-9_]*)[\"']"),                    # Laravel
    re.compile(r"Environment\.GetEnvironmentVariable\(\s*\"([A-Za-z_][A-Za-z0-9_]*)\"\s*\)"),
)


def _parse_python_source(text: str, location: str) -> list[EnvVariable]:
    variables: list[EnvVariable] = []
    for pattern, may_default in _PY_PATTERNS:
        for match in pattern.finditer(text):
            name = match.group(1)
            if not is_plausible_name(name):
                continue
            has_default = bool(may_default and match.group(2))
            variables.append(EnvVariable(
                name=name,
                sources=[EnvSource("source_python", location, Confidence.MEDIUM,
                                   "read from the environment in Python source")],
                has_default=has_default,
                optional_hint=has_default,
            ))
    return variables


def _parse_js_source(text: str, location: str) -> list[EnvVariable]:
    variables: list[EnvVariable] = []
    for pattern, kind in ((_JS_ATTR, "source_js"), (_JS_INDEX, "source_js"), (_VITE_ATTR, "framework")):
        for match in pattern.finditer(text):
            name = match.group(1)
            if not is_plausible_name(name):
                continue
            tail = text[match.end(): match.end() + 8]
            has_default = bool(_JS_FALLBACK.match(tail))
            variables.append(EnvVariable(
                name=name,
                sources=[EnvSource(
                    kind, location,
                    Confidence.MEDIUM,
                    "read from import.meta.env by the frontend build"
                    if kind == "framework" else "read from process.env in source",
                )],
                has_default=has_default,
                optional_hint=has_default,
            ))
    return variables


def _parse_other_source(text: str, location: str) -> list[EnvVariable]:
    variables: list[EnvVariable] = []
    for pattern in _OTHER_PATTERNS:
        for match in pattern.finditer(text):
            name = match.group(1)
            if not is_plausible_name(name):
                continue
            variables.append(EnvVariable(
                name=name,
                sources=[EnvSource("source_config", location, Confidence.MEDIUM,
                                   "read from the environment in source")],
            ))
    return variables


# ── Source 4: Docker and Compose (HIGH for ${VAR}) ─────────────────────────

_DOCKER_ENV = re.compile(r"(?im)^\s*(?:ENV|ARG)\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*=\s*(\S*)|\s+(\S+))?")
# ${VAR}, ${VAR:-default}, ${VAR-default}, ${VAR:?message}, ${VAR?message}
_INTERPOLATION = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?[-?=]([^}]*))?\}")
_COMPOSE_ENV_ITEM = re.compile(r"^\s*-\s*([A-Za-z_][A-Za-z0-9_]*)(?:=(.*))?$")
_COMPOSE_ENV_MAP = re.compile(r"^\s{2,}([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.*)$")


def _parse_dockerfile(text: str, location: str) -> list[EnvVariable]:
    variables: list[EnvVariable] = []
    for match in _DOCKER_ENV.finditer(text):
        name = match.group(1)
        if not is_plausible_name(name):
            continue
        value = (match.group(2) or match.group(3) or "").strip()
        # A build argument with no default must be supplied at build time.
        variables.append(EnvVariable(
            name=name,
            sources=[EnvSource("docker", location, Confidence.HIGH,
                               "declared as ENV/ARG in the Dockerfile")],
            has_default=bool(value) and not value.startswith("${"),
            default=_safe_default(name, value) if not value.startswith("${") else "",
            required_hint=not value,
        ))
    variables.extend(_parse_interpolations(text, location, "docker",
                                          "referenced as ${VAR} in the Dockerfile"))
    return variables


def _parse_interpolations(text: str, location: str, kind: str, detail: str) -> list[EnvVariable]:
    """``${VAR}`` references. The strongest possible signal: without the variable
    the file itself cannot be resolved."""
    variables: list[EnvVariable] = []
    for match in _INTERPOLATION.finditer(text):
        name = match.group(1)
        if not is_plausible_name(name):
            continue
        raw_default = match.group(2)
        # ${VAR:?message} declares the variable mandatory; the text is an error
        # message, not a default.
        separator = match.group(0)[len(name) + 2: len(name) + 4]
        mandatory = "?" in separator
        has_default = raw_default is not None and not mandatory and raw_default != ""
        variables.append(EnvVariable(
            name=name,
            sources=[EnvSource(kind, location, Confidence.HIGH, detail)],
            has_default=has_default,
            default=_safe_default(name, raw_default or "") if has_default else "",
            required_hint=mandatory or raw_default is None,
        ))
    return variables


def _parse_compose(text: str, location: str) -> list[EnvVariable]:
    variables = _parse_interpolations(text, location, "compose",
                                     "referenced as ${VAR} in the compose file")
    in_environment = False
    indent = 0
    for raw in text.splitlines():
        if not raw.strip() or raw.strip().startswith("#"):
            continue
        current_indent = len(raw) - len(raw.lstrip())
        stripped = raw.strip()
        if stripped in {"environment:", "environment: "} or stripped.startswith("environment:"):
            in_environment = True
            indent = current_indent
            continue
        if in_environment and current_indent <= indent and not stripped.startswith("-"):
            in_environment = False
        if not in_environment:
            continue
        item = _COMPOSE_ENV_ITEM.match(raw) or _COMPOSE_ENV_MAP.match(raw)
        if not item:
            continue
        name = item.group(1)
        if not is_plausible_name(name):
            continue
        value = (item.group(2) or "").strip().strip("\"'")
        # `- NAME` with no value passes the host's variable straight through, so
        # the variable has to exist on the host.
        variables.append(EnvVariable(
            name=name,
            sources=[EnvSource("compose", location, Confidence.HIGH,
                               "declared in a compose service environment block")],
            has_default=bool(value) and "${" not in value,
            default=_safe_default(name, value) if "${" not in value else "",
            required_hint=not value,
        ))
    return variables


# ── Source 5: framework configuration (HIGH when framework-required) ───────

_PYDANTIC_MARKER = re.compile(r"(?:BaseSettings|pydantic_settings|SettingsConfigDict)")
# A settings field: `name: type` optionally followed by `= default`.
_PYDANTIC_FIELD = re.compile(
    r"^\s{2,}([a-z_][a-z0-9_]*)\s*:\s*([^=\n]+?)(?:\s*=\s*(.+))?$"
)
_DJANGO_MARKER = re.compile(r"(?:DJANGO_SETTINGS_MODULE|from django|INSTALLED_APPS)")
_NEXT_ENV_BLOCK = re.compile(r"env\s*:\s*\{([^}]*)\}", re.DOTALL)
_NEXT_ENV_KEY = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*:")


def _parse_pydantic_settings(text: str, location: str) -> list[EnvVariable]:
    """pydantic-settings fields. A field with no default is framework-required.

    pydantic-settings resolves ``vault_master_key`` from ``VAULT_MASTER_KEY``, so
    the environment variable name is the field name upper-cased.
    """
    if not _PYDANTIC_MARKER.search(text):
        return []
    variables: list[EnvVariable] = []
    inside = False
    for raw in text.splitlines():
        stripped = raw.strip()
        if stripped.startswith("class "):
            inside = bool(re.search(r"class\s+\w+\s*\(\s*[\w.]*BaseSettings", stripped))
            continue
        if not inside or not stripped or stripped.startswith("#"):
            continue
        # Leaving the class body ends the scan for this class.
        if raw and not raw[0].isspace():
            inside = False
            continue
        match = _PYDANTIC_FIELD.match(raw)
        if not match:
            continue
        field_name, annotation, default = match.group(1), match.group(2).strip(), match.group(3)
        if field_name.startswith("model_") or annotation.startswith("ClassVar"):
            continue
        name = field_name.upper()
        if not is_plausible_name(name):
            continue
        has_default = default is not None
        variables.append(EnvVariable(
            name=name,
            sources=[EnvSource(
                "framework", location, Confidence.HIGH,
                "pydantic settings field with a default" if has_default
                else "pydantic settings field with no default, so it is required",
            )],
            has_default=has_default,
            default=_safe_default(name, default or "") if has_default else "",
            framework_required=not has_default,
            optional_hint=has_default,
            required_hint=not has_default,
        ))
    return variables


def _parse_next_config(text: str, location: str) -> list[EnvVariable]:
    variables: list[EnvVariable] = []
    for block in _NEXT_ENV_BLOCK.findall(text):
        for name in _NEXT_ENV_KEY.findall(block):
            if not is_plausible_name(name):
                continue
            variables.append(EnvVariable(
                name=name,
                sources=[EnvSource("framework", location, Confidence.HIGH,
                                   "exposed through the Next.js env config")],
                required_hint=True,
            ))
    return variables


def _parse_spring_config(text: str, location: str) -> list[EnvVariable]:
    """Spring resolves ``${VAR}`` and ``${VAR:default}`` from the environment."""
    return _parse_interpolations(
        text, location, "framework", "referenced as ${VAR} in the Spring configuration",
    )


# ── Discovery ──────────────────────────────────────────────────────────────

def discover_environment_schema(root: Path, *, allow_repo_dotenv: bool = False) -> EnvSchema:
    """Scan ``root`` for environment variable names and schema, never values.

    ``allow_repo_dotenv`` is the deployment policy switch for a ``.env`` that is
    committed to the repository. It is off by default: a committed ``.env`` is
    treated as sensitive and is not opened at all. When it is on, only variable
    *names* are taken from the file - values never leave this function.
    """
    schema = EnvSchema()
    merged: dict[str, EnvVariable] = {}
    budget = MAX_TOTAL_BYTES
    # Two passes: strong sources first, so README name filtering can consult what
    # is already known instead of guessing from prose alone.
    readme_files: list[tuple[Path, str]] = []

    def absorb(variables: Iterable[EnvVariable]) -> None:
        for variable in variables:
            existing = merged.get(variable.name)
            if existing is None:
                merged[variable.name] = variable
            else:
                existing.merge(variable)

    for path in _walk(root):
        try:
            relative = path.relative_to(root).as_posix()
        except ValueError:  # pragma: no cover
            continue
        name = path.name.lower()
        suffix = path.suffix.lower()

        if name in _TEMPLATE_NAMES or (name.startswith(".env.") and name.endswith(
                (".example", ".sample", ".template", ".dist", ".defaults"))):
            text = _read(path, budget)
            budget -= len(text)
            if text:
                schema.template_files.append(relative)
                schema.reliable = True
                absorb(_parse_template(text, relative))
            continue

        if name in _DOTENV_NAMES or (name.startswith(".env") and name not in _TEMPLATE_NAMES):
            schema.dotenv_present = True
            if not allow_repo_dotenv:
                # Never opened: a committed `.env` is sensitive, and its presence
                # is not a substitute for a template.
                continue
            text = _read(path, budget)
            budget -= len(text)
            if not text:
                continue
            names = [
                match.group(1) for match in
                (_TEMPLATE_LINE.match(line) for line in text.splitlines())
                if match and is_plausible_name(match.group(1))
            ]
            absorb(EnvVariable(
                name=variable_name,
                sources=[EnvSource("dotenv", relative, Confidence.MEDIUM,
                                   "named in a committed .env; its value was not read")],
            ) for variable_name in names)
            continue

        if name in _README_NAMES:
            readme_files.append((path, relative))
            continue

        if name.startswith("dockerfile"):
            text = _read(path, budget)
            budget -= len(text)
            if text:
                schema.reliable = True
                absorb(_parse_dockerfile(text, relative))
            continue

        if name in _COMPOSE_NAMES:
            text = _read(path, budget)
            budget -= len(text)
            if text:
                schema.reliable = True
                absorb(_parse_compose(text, relative))
            continue

        if name in _SPRING_NAMES:
            text = _read(path, budget)
            budget -= len(text)
            if text:
                schema.reliable = True
                absorb(_parse_spring_config(text, relative))
            continue

        if name.startswith("next.config"):
            text = _read(path, budget)
            budget -= len(text)
            if text:
                schema.reliable = True
                absorb(_parse_next_config(text, relative))
                absorb(_parse_js_source(text, relative))
            continue

        if suffix == ".py":
            text = _read(path, budget)
            budget -= len(text)
            if not text:
                continue
            framework = _parse_pydantic_settings(text, relative)
            if framework:
                schema.reliable = True
                absorb(framework)
            absorb(_parse_python_source(text, relative))
            continue

        if suffix in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte"}:
            text = _read(path, budget)
            budget -= len(text)
            if text:
                absorb(_parse_js_source(text, relative))
            continue

        if suffix in SOURCE_SUFFIXES:
            text = _read(path, budget)
            budget -= len(text)
            if text:
                absorb(_parse_other_source(text, relative))
            continue

        if suffix in CONFIG_SUFFIXES and suffix != ".json":
            text = _read(path, budget)
            budget -= len(text)
            if text:
                absorb(_parse_interpolations(
                    text, relative, "source_config", "referenced as ${VAR} in a config file",
                ))
            continue

    for path, relative in readme_files:
        text = _read(path, budget)
        budget -= len(text)
        if text:
            absorb(_parse_readme(text, relative, set(merged)))

    schema.variables = sorted(merged.values(), key=lambda item: item.name)
    if schema.dotenv_present and not allow_repo_dotenv:
        schema.notes.append(
            "A .env file is committed to this repository. It was deliberately not read: a committed "
            ".env is treated as sensitive, and its presence is not a substitute for a .env.example."
        )
    if not schema.reliable:
        schema.notes.append(
            "No reliable environment schema was found. Add a .env.example to the repository, or define "
            "the variables manually in LaunchForge. Nothing was guessed."
        )
    logger.info(
        "Environment discovery found %s variable(s) across %s template file(s); reliable=%s",
        len(schema.variables), len(schema.template_files), schema.reliable,
    )
    return schema


# ── Classification ─────────────────────────────────────────────────────────

def env_name_to_label(name: str) -> str:
    """Convert an environment variable name to a human-readable label.

    Examples:
        DATABASE_URL -> Database URL
        GROQ_API_KEY -> Groq API Key
        VAULT_MASTER_KEY -> Vault Master Key
        REDIS_URL -> Redis URL
        API_HOST -> API Host
    """
    if not name:
        return ""
    words = name.split("_")
    label_parts = []
    for word in words:
        if word.upper() == word and len(word) > 1 and not word[-1].isalpha():
            label_parts.append(word)
        else:
            label_parts.append(word[0].upper() + word[1:].lower() if word else "")
    return " ".join(label_parts)


@dataclass
class ClassifiedVariable:
    """One variable after the required/optional decision has been made."""

    name: str
    required: bool
    confidence: Confidence
    sources: list[dict[str, Any]]
    is_secret: bool
    description: str = ""
    default: str = ""
    has_default: bool = False
    # True when the variable is LOW confidence: surfaced for review, never
    # enforced, never auto-required.
    review_only: bool = False

    @property
    def needs_confirmation(self) -> bool:
        """Whether medium-confidence evidence needs an explicit user decision.

        Keep this compatibility view alongside ``required``: a variable can be
        non-required while still needing confirmation before it is persisted as
        part of the runtime environment.
        """
        return self.confidence is Confidence.MEDIUM and not self.required

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "name": self.name,
            "required": self.required,
            "confidence": self.confidence.value,
            "sources": self.sources,
            "is_secret": self.is_secret,
            "description": self.description,
            "review_only": self.review_only,
            "has_default": self.has_default,
            "label": env_name_to_label(self.name),
        }
        # `default` is only present when the project declared one, matching the
        # `default?` field of the structured contract.
        if self.has_default and self.default:
            payload["default"] = self.default
        return payload


def variable_from_dict(value: dict[str, Any]) -> EnvVariable | None:
    """Rebuild a discovered variable from a stored ``detection.env_schema`` entry."""
    if not isinstance(value, dict):
        return None
    name = str(value.get("name") or "").strip()
    if not name:
        return None
    sources: list[EnvSource] = []
    for item in value.get("sources") or []:
        if not isinstance(item, dict):
            continue
        try:
            confidence = Confidence(str(item.get("confidence") or "LOW").upper())
        except ValueError:
            confidence = Confidence.LOW
        sources.append(EnvSource(
            kind=str(item.get("kind") or "heuristic"),
            location=str(item.get("location") or ""),
            confidence=confidence,
            detail=str(item.get("detail") or ""),
        ))
    if not sources:
        sources = [EnvSource("heuristic", "", Confidence.LOW, "no source was recorded")]
    return EnvVariable(
        name=name, sources=sources,
        has_default=bool(value.get("has_default")),
        default=str(value.get("default") or ""),
        description=str(value.get("description") or ""),
        framework_required=bool(value.get("framework_required")),
        optional_hint=bool(value.get("optional_hint")),
        required_hint=bool(value.get("required_hint")),
    )


def schema_from_detection(detection: dict[str, Any] | None) -> list[EnvVariable]:
    """Every discovered variable recorded in a plan's detection block."""
    raw = (detection or {}).get("env_schema") or []
    if not isinstance(raw, (list, tuple)):
        return []
    resolved = [variable_from_dict(item) for item in raw]
    return [item for item in resolved if item is not None]


def classify(
    variables: Iterable[EnvVariable],
) -> list[ClassifiedVariable]:
    """Apply the required/optional rules to every discovered variable.

    Binary decision:
      REQUIRED = genuinely needed to run AND no usable value/default exists.
      Not required = anything else.

    A variable is genuinely required when:
      - framework_required AND no default, OR
      - required_hint (explicitly marked required by a strong source), OR
      - HIGH confidence AND no default AND not explicitly optional.

    LOW-confidence variables are never required (surfaced for review only).
    MEDIUM-confidence variables are never required by themselves (code evidence
    alone is not enough to create a user-facing requirement).
    Anything with a default, optional hint, or fallback is never required.
    """
    classified: list[ClassifiedVariable] = []
    for variable in variables:
        confidence = variable.confidence
        is_high = confidence is Confidence.HIGH

        has_fallback = variable.has_default or variable.optional_hint
        is_low = confidence is Confidence.LOW

        # Required: genuinely needed, no fallback, strong evidence.
        required = False
        if not has_fallback and not is_low:
            if variable.framework_required:
                required = True
            elif variable.required_hint:
                required = True
            elif is_high:
                required = True

        classified.append(ClassifiedVariable(
            name=variable.name,
            required=required,
            confidence=confidence,
            sources=[source.to_dict() for source in variable.sources],
            is_secret=variable.is_secret,
            description=variable.description[:MAX_DESCRIPTION_CHARS],
            default=variable.default,
            has_default=variable.has_default,
            review_only=is_low,
        ))
    return sorted(classified, key=lambda item: (not item.required, item.name))
