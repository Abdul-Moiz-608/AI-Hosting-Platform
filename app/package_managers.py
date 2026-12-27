"""Package-manager intelligence: detection, fallback chains, ensure commands.

Pro-level rule: a deployment never dies because the *preferred* package
manager is missing or undetected. Detection reads lockfiles/manifests in the
repo root AND subdirectories (monorepo frontend/backend), the
``packageManager`` field, and pyproject tool tables; no lockfile defaults
sensibly by runtime. Ensuring a manager tries a strategy chain
(corepack -> npm global -> distribution package; pip -> poetry/pipenv/uv)
and verifies ``--version``; if the preferred manager still cannot be
provided, generated install commands fall back (pnpm/yarn/bun -> npm,
poetry/pipenv/uv -> pip venv) without mutating user code or lockfiles
(``--package-lock=false``).
"""
from __future__ import annotations

import json
import re
from typing import Any, Iterable

# lockfile/manifest basename -> manager, in priority order per ecosystem.
NODE_LOCKFILES = (
    ("pnpm-lock.yaml", "pnpm"), ("yarn.lock", "yarn"),
    ("bun.lockb", "bun"), ("bun.lock", "bun"),
    ("package-lock.json", "npm"), ("npm-shrinkwrap.json", "npm"),
)
PYTHON_LOCKFILES = (
    ("uv.lock", "uv"), ("poetry.lock", "poetry"),
    ("Pipfile.lock", "pipenv"), ("Pipfile", "pipenv"),
    ("requirements.txt", "pip"),
)
OTHER_LOCKFILES = (
    ("composer.lock", "composer"), ("composer.json", "composer"),
    ("Gemfile.lock", "bundler"), ("Gemfile", "bundler"),
    ("Cargo.lock", "cargo"), ("Cargo.toml", "cargo"),
    ("go.mod", "go"), ("pom.xml", "maven"),
    ("build.gradle", "gradle"), ("build.gradle.kts", "gradle"),
)
ALL_MANAGERS = frozenset({
    "npm", "yarn", "pnpm", "bun", "pip", "poetry", "pipenv", "uv",
    "composer", "bundler", "cargo", "go", "maven", "gradle", "dotnet",
    "corepack", "none",
})

# Runtime -> sensible default manager when no lockfile declares one.
RUNTIME_DEFAULT_MANAGER = {
    "node": "npm", "node.js": "npm", "javascript": "npm", "typescript": "npm",
    "python": "pip", "php": "composer", "ruby": "bundler", "java": "maven",
    "go": "go", "golang": "go", "rust": "cargo", ".net": "dotnet",
    "dotnet": "dotnet", "c#": "dotnet", "static": "none",
}

# Strategy chain: preferred -> fallbacks that can still install the project.
FALLBACK_CHAIN: dict[str, tuple[str, ...]] = {
    "pnpm": ("pnpm", "corepack", "npm"),
    "yarn": ("yarn", "corepack", "npm"),
    "bun": ("bun", "npm"),
    "npm": ("npm",),
    "poetry": ("poetry", "pip"),
    "pipenv": ("pipenv", "pip"),
    "uv": ("uv", "pip"),
    "pip": ("pip",),
    "composer": ("composer",), "bundler": ("bundler",),
    "cargo": ("cargo",), "go": ("go",), "maven": ("maven", "gradle"),
    "gradle": ("gradle", "maven"), "dotnet": ("dotnet",),
}


def _basenames(paths: Iterable[str]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for path in paths:
        name = str(path).replace("\\", "/").rstrip("/").split("/")[-1]
        out.setdefault(name, []).append(str(path))
    return out


def _shallowest(paths: list[str]) -> str:
    return sorted(paths, key=lambda p: (p.count("/"), p))[0]


def detect_package_manager(
    paths: Iterable[str],
    manifests: dict[str, str] | None = None,
    runtime: str = "",
) -> dict[str, Any]:
    """Detect manager + evidence from repo paths (root and subdirectories).

    Returns {manager, evidence, directory, fallback_chain}. ``manager`` is
    never "unknown" when a runtime is known: it defaults by runtime.
    """
    manifests = manifests or {}
    names = _basenames(list(paths) + list(manifests.keys()))

    # packageManager field (corepack pin) wins for Node projects.
    for rel, content in manifests.items():
        if rel.replace("\\", "/").split("/")[-1] != "package.json":
            continue
        try:
            pinned = str(json.loads(content).get("packageManager") or "")
        except Exception:
            pinned = ""
        match = re.match(r"(npm|yarn|pnpm|bun)@", pinned)
        if match:
            manager = match.group(1)
            directory = rel.rsplit("/", 1)[0] if "/" in rel else ""
            return {"manager": manager, "directory": directory,
                    "evidence": f"packageManager={pinned} in {rel}",
                    "fallback_chain": list(FALLBACK_CHAIN[manager])}

    runtime_key0 = str(runtime or "").strip().lower()
    if "python" in runtime_key0:
        tables = (PYTHON_LOCKFILES, NODE_LOCKFILES, OTHER_LOCKFILES)
    elif runtime_key0 in {"php", "ruby", "java", "go", "rust", ".net", "dotnet"}:
        tables = (OTHER_LOCKFILES, NODE_LOCKFILES, PYTHON_LOCKFILES)
    else:
        tables = (NODE_LOCKFILES, PYTHON_LOCKFILES, OTHER_LOCKFILES)
    for table in tables:
        for filename, manager in table:
            if filename in names:
                rel = _shallowest(names[filename])
                directory = rel.rsplit("/", 1)[0] if "/" in rel else ""
                return {"manager": manager, "directory": directory,
                        "evidence": f"{filename} found at {rel}",
                        "fallback_chain": list(FALLBACK_CHAIN[manager])}

    # pyproject tool tables / project table.
    for rel, content in manifests.items():
        if rel.replace("\\", "/").split("/")[-1] != "pyproject.toml":
            continue
        directory = rel.rsplit("/", 1)[0] if "/" in rel else ""
        if "[tool.poetry]" in content:
            manager = "poetry"
        elif "[tool.uv]" in content:
            manager = "uv"
        else:
            manager = "pip"
        return {"manager": manager, "directory": directory,
                "evidence": f"pyproject.toml at {rel}",
                "fallback_chain": list(FALLBACK_CHAIN[manager])}

    if "package.json" in names:
        rel = _shallowest(names["package.json"])
        directory = rel.rsplit("/", 1)[0] if "/" in rel else ""
        return {"manager": "npm", "directory": directory,
                "evidence": f"package.json at {rel} (no lockfile; npm default)",
                "fallback_chain": ["npm"]}

    runtime_key = str(runtime or "").strip().lower()
    default = RUNTIME_DEFAULT_MANAGER.get(runtime_key)
    if default:
        return {"manager": default, "directory": "",
                "evidence": f"no lockfile; {default} is the {runtime} default",
                "fallback_chain": list(FALLBACK_CHAIN.get(default, (default,)))}
    return {"manager": "unknown", "directory": "",
            "evidence": "no lockfile, manifest, or known runtime",
            "fallback_chain": []}


def default_manager_for_runtime(runtime: str) -> str:
    return RUNTIME_DEFAULT_MANAGER.get(str(runtime or "").strip().lower(), "unknown")


def normalize_manager(manager: str, runtime: str = "") -> str:
    """Never return unknown/missing when a runtime default exists."""
    value = str(manager or "").strip().lower()
    if value in ALL_MANAGERS and value != "unknown":
        return value
    return default_manager_for_runtime(runtime)


# Fixed ensure templates. No user/LLM text: manager is allowlisted above.
_ENSURE: dict[str, str] = {
    "pnpm": (
        "command -v pnpm >/dev/null 2>&1 || "
        "{ command -v corepack >/dev/null 2>&1 && corepack enable >/dev/null 2>&1 && "
        "corepack prepare pnpm@latest --activate >/dev/null 2>&1; } || "
        "npm install -g pnpm --no-audit --no-fund || true; "
        "pnpm --version"),
    "yarn": (
        "command -v yarn >/dev/null 2>&1 || "
        "{ command -v corepack >/dev/null 2>&1 && corepack enable >/dev/null 2>&1 && "
        "corepack prepare yarn@stable --activate >/dev/null 2>&1; } || "
        "npm install -g yarn --no-audit --no-fund || true; "
        "yarn --version"),
    "bun": (
        "command -v bun >/dev/null 2>&1 || "
        "npm install -g bun --no-audit --no-fund || true; "
        "bun --version"),
    "corepack": (
        "command -v corepack >/dev/null 2>&1 || "
        "npm install -g corepack --no-audit --no-fund || true; "
        "corepack --version"),
    "npm": "npm --version",
    "poetry": (
        "command -v poetry >/dev/null 2>&1 || "
        "python3 -m pip install --quiet poetry || true; "
        "poetry --version"),
    "pipenv": (
        "command -v pipenv >/dev/null 2>&1 || "
        "python3 -m pip install --quiet pipenv || true; "
        "pipenv --version"),
    "uv": (
        "command -v uv >/dev/null 2>&1 || "
        "python3 -m pip install --quiet uv || true; "
        "uv --version"),
    "pip": "python3 -m pip --version",
    "composer": "composer --version",
    "bundler": "bundle --version",
    "cargo": "cargo --version",
    "go": "go version",
    "maven": "mvn --version",
    "gradle": "gradle --version",
    "dotnet": "dotnet --version",
}


def ensure_manager_command(manager: str) -> str:
    """Approved fixed command: ensure + verify a package manager.

    Tries the strategy chain in-shell and echoes which strategy worked.
    Exit 0 when the manager (or its corepack route) verifies; the caller
    may then fall back to npm/pip install commands.
    """
    value = str(manager or "").strip().lower()
    if value not in _ENSURE:
        raise ValueError(f"no approved ensure command for package manager: {manager!r}")
    return (
        f"echo '[launchforge] AI Doctor: ensuring package manager {value}'; "
        + _ENSURE[value]
        + f" && echo '[launchforge] AI Doctor: {value} verified'"
    )


def node_install_fallback(include_dev: bool) -> str:
    """npm fallback install that never creates/mutates a lockfile."""
    omit = "" if include_dev else "--omit=dev "
    return f"npm install {omit}--package-lock=false --no-audit --no-fund"
