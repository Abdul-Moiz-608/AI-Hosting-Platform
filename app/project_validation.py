"""Part E.3 - project validation.

Validates the project *as it actually landed on the server*, before any service
is started.  Checks are chosen from the detected stack and the approved strategy,
and every one of them is read-only or dry-run: this stage never modifies, fixes,
or rewrites the user's code.

When a blocking check fails the run stops here and reports the real error, the
file it came from, and the command output - so the user can fix the project and
retry rather than reading "Deployment failed".

Two properties every check here holds to:

  * **No unsafe pipelines.**  A check never pipes a validator into ``tail`` or
    ``head``: doing so replaces the validator's exit code with the pager's, so a
    failing ``tsc``, ``npm ci`` or ``go vet`` would be reported as a pass.  Full
    output is captured and truncated in Python, at display time.
  * **The project's own tooling.**  A typecheck runs the script the project
    declares, with the TypeScript the project pinned, through the package manager
    its lockfile names.
"""
from __future__ import annotations

import json
import logging
import posixpath
import re
from typing import Any

try:
    from .config import get_settings
    from .execution_models import CheckOutcome, ValidationCheck, ValidationReport
    from .execution_transport import CommandTimeout, Session, quote, truncate_output
    from .runtime_matrix import is_unsafe_start_command, normalize_runtimes
except ImportError:  # Supports the existing direct `python main.py` entrypoint.
    from config import get_settings
    from execution_models import CheckOutcome, ValidationCheck, ValidationReport
    from execution_transport import CommandTimeout, Session, quote, truncate_output
    from runtime_matrix import is_unsafe_start_command, normalize_runtimes

logger = logging.getLogger(__name__)

# Output kept per check. The full log stays in the append-only event stream.
MAX_DETAIL_CHARS = 1_200


def _detail(output: str) -> str:
    text = (output or "").strip()
    if len(text) > MAX_DETAIL_CHARS:
        return f"{text[:MAX_DETAIL_CHARS]}\n… see the audit log for the full output"
    return text


def _first_location(output: str) -> str:
    """Pull the first source location out of a compiler/linter/runtime log.

    Covers the three shapes these tools actually emit:
      * ``path/to/file.py:12``   - gcc, tsc, eslint, go
      * ``path/to/file.js(12,3)``- msbuild, some bundlers
      * ``File "path/file.py", line 12`` - Python tracebacks and compileall
    """
    import re

    patterns = (
        r'File "([^"]+)", line (\d+)',
        r"([\w./\\-]+\.\w+):(\d+)",
        r"([\w./\\-]+\.\w+)\((\d+)[,)]",
    )
    for pattern in patterns:
        match = re.search(pattern, output or "")
        if match:
            return f"{match.group(1)}:{match.group(2)}"
    return ""


def _summarise(output: str) -> str:
    """The most useful single line of a failure log, for the headline."""
    lines = [line.strip() for line in (output or "").splitlines() if line.strip()]
    if not lines:
        return ""
    # Error-ish lines are what the user needs; fall back to the last line, which
    # is where most tools put their verdict.
    for line in reversed(lines):
        if any(marker in line.lower() for marker in ("error", "failed", "cannot", "not found", "invalid", "exception")):
            return line[:300]
    return lines[-1][:300]


# Markers that mean "the server environment prevented this check", not "the
# project is wrong". PEP 668 is the canonical case: Ubuntu 24.04 marks the
# system Python externally-managed, so system pip refuses every install -
# blaming the transferred project for that (as happened on a real Linode)
# sends the user hunting for a bug that does not exist. Infrastructure
# failures route to AI Doctor remediation + a bounded preflight retry.
_INFRA_MARKERS = (
    "externally-managed-environment",
    "externally managed environment",
    "launchforge: venv creation failed",
    "ensurepip is not available",
    "no module named venv",
    "no module named pip",
    "pip: command not found",
    "python3: command not found",
    "node: command not found",
    "npm: command not found",
    "go: command not found",
    "command not found",
    "permission denied",
    "could not fetch url",
    "failed to establish a new connection",
    "temporary failure in name resolution",
    "name or service not known",
    "connection timed out",
    "connection reset",
    "network is unreachable",
    "read timed out",
    "sslcertverificationerror",
    "certificate verify failed",
    "eai_again",
    "enotfound",
    "etimedout",
    "econnreset",
    "econnrefused",
    "no space left on device",
    # pip/urllib proxy + retry exhaustion (live 2026-12-28 todo app:
    # ProxyError to files.pythonhosted.org was blamed on the project).
    "proxyerror",
    "cannot connect to proxy",
    "max retries exceeded",
    "httpsconnectionpool",
    "newconnectionerror",
    "connection aborted",
    "remote end closed connection",
)

# Markers that mean the declared dependencies genuinely cannot be resolved:
# only these are project errors the user must fix in their manifests.
_PROJECT_DEP_MARKERS = (
    "resolutionimpossible",
    "could not find a version that satisfies",
    "no matching distribution found",
    "conflicting dependencies",
    "requires a different python",
    "invalid requirement",
    "error parsing",
    "npm error code eusage",
    "can only install packages when your package.json and package-lock.json",
    "lock file's",
    "does not satisfy",
)


def classify_failure(output: str) -> str:
    """Classify a validator failure as "infrastructure" or "project".

    Infrastructure wins when both appear: a resolver that never reached the
    index (network down) also prints "no matching distribution", and that is
    the server's network, not the project's manifest.
    """
    text = (output or "").lower()
    if any(marker in text for marker in _INFRA_MARKERS):
        return "infrastructure"
    if any(marker in text for marker in _PROJECT_DEP_MARKERS):
        return "project"
    return "project"


def _check(
    key: str, label: str, ok: bool, output: str = "", *,
    detail: str = "", blocking: bool = True, skipped: bool = False, warn: bool = False,
    category: str = "project",
) -> ValidationCheck:
    if skipped:
        outcome = CheckOutcome.SKIPPED
    elif ok:
        outcome = CheckOutcome.PASS
    elif warn or not blocking:
        outcome = CheckOutcome.WARN
    else:
        outcome = CheckOutcome.FAIL
    if ok or skipped:
        resolved_detail = detail
    else:
        # A failure must carry the real error, not only the summary sentence.
        summary = _summarise(output)
        resolved_detail = " ".join(part for part in (detail, summary) if part) or _detail(output)
    return ValidationCheck(
        key=key, label=label, outcome=outcome,
        detail=resolved_detail,
        location="" if ok or skipped else _first_location(output),
        output=_detail(output), blocking=blocking, category=category,
    )


def _exists(session: Session, path: str) -> bool:
    return session.run(f"test -e {quote(path)}", timeout=120).ok


def _has_file(session: Session, release: str, *names: str) -> str:
    """Return the first of ``names`` present at the release root."""
    for name in names:
        if _exists(session, posixpath.join(release, name)):
            return name
    return ""


# ── Stack-specific validators ──────────────────────────────────────────────

def _validate_python(session: Session, release: str, detection: dict, timeout: int) -> list[ValidationCheck]:
    checks: list[ValidationCheck] = []
    # Syntax / import-time errors across the whole transferred tree.
    compiled = session.run(
        f"cd {quote(release)} && python3 -m compileall -q -x "
        f"'(^|/)(node_modules|\\.venv|venv|migrations)/' . 2>&1",
        timeout=timeout,
    )
    checks.append(_check(
        "python_syntax", "Python syntax check", compiled.ok, compiled.output,
        detail="" if compiled.ok else "Python could not compile the transferred sources.",
        category="project" if compiled.ok else classify_failure(compiled.output),
    ))

    manifest = _has_file(session, release, "requirements.txt", "pyproject.toml", "Pipfile", "setup.py")
    if not manifest:
        checks.append(_check(
            "python_manifest", "Dependency manifest", False, "",
            detail="No requirements.txt, pyproject.toml, Pipfile, or setup.py was found in the release. "
                   "Add a dependency manifest so the install step is reproducible.",
            blocking=False, warn=True,
        ))
        return checks
    checks.append(_check("python_manifest", "Dependency manifest", True, detail=f"{manifest} present"))

    if manifest == "requirements.txt":
        # --dry-run resolves the whole graph without installing anything.
        # It MUST run inside an isolated virtualenv, never against the
        # system Python: Ubuntu 24.04+ marks the system Python PEP 668
        # externally-managed, so system pip refuses with
        # "externally-managed-environment" even for a perfect project (and
        # --break-system-packages is never an acceptable fix). The build
        # installs into the release venv; preflight mirrors that in a
        # throwaway venv that is removed afterwards.
        resolved = session.run(
            f"cd {quote(release)} && lf_tmp=$(mktemp -d) && "
            f"trap 'rm -rf \"$lf_tmp\"' EXIT && "
            f"{{ python3 -m venv \"$lf_tmp/venv\" 2>&1 || "
            f"{{ echo 'launchforge: venv creation failed'; exit 97; }}; }} && "
            f"\"$lf_tmp/venv/bin/python\" -m pip install --dry-run --quiet "
            f"--disable-pip-version-check -r requirements.txt 2>&1",
            timeout=timeout,
        )
        if "no such option" in resolved.output.lower():
            checks.append(_check(
                "python_deps", "Dependency resolution", True, resolved.output,
                detail="pip on this server is too old for --dry-run; resolution is deferred to the install step.",
                blocking=False, warn=True, category="infrastructure",
            ))
        elif resolved.ok:
            checks.append(_check(
                "python_deps", "Dependency resolution", True, resolved.output,
                detail="Dependencies resolve inside an isolated virtualenv.",
            ))
        else:
            category = classify_failure(resolved.output)
            checks.append(_check(
                "python_deps", "Dependency resolution", False, resolved.output,
                detail=("The server environment prevented dependency resolution "
                        "(the AI Doctor will repair it and retry preflight)."
                        if category == "infrastructure" else
                        "pip could not resolve the declared dependencies."),
                category=category,
            ))
    return checks


def _validate_node(session: Session, release: str, detection: dict, timeout: int) -> list[ValidationCheck]:
    checks: list[ValidationCheck] = []
    # Nested monorepo app: validate inside its directory, not the root
    # (which legitimately has no package.json).
    app_directory = str(detection.get("app_directory") or "").strip("/")
    if app_directory and ".." not in app_directory.split("/"):
        release = posixpath.join(release, app_directory)
    if not _exists(session, posixpath.join(release, "package.json")):
        checks.append(_check(
            "node_manifest", "package.json", False, "",
            detail="package.json is missing from the release, so no Node project can be installed or built.",
        ))
        return checks
    # Parse package.json with Node itself, so the check matches what npm will do.
    probe = 'JSON.parse(require("fs").readFileSync("package.json","utf8"))'
    parsed = session.run(
        f"cd {quote(release)} && node -e {quote(probe)} 2>&1",
        timeout=120,
    )
    checks.append(_check(
        "node_manifest", "package.json is valid JSON", parsed.ok, parsed.output,
        detail="" if parsed.ok else "package.json could not be parsed.",
    ))
    if not parsed.ok:
        return checks

    lock = _has_file(session, release, "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml")
    checks.append(_check(
        "node_lockfile", "Lockfile present", bool(lock), "",
        detail=f"{lock} present" if lock else
               "No lockfile was found. Commit package-lock.json (or yarn.lock / pnpm-lock.yaml) so the "
               "install is reproducible.",
        blocking=False, warn=not lock,
    ))
    # Syntax-check the committed JS entry points without running them. TypeScript
    # uses its own check below: ``node --check`` cannot parse TS/TSX syntax.
    syntax = session.run(
        f"cd {quote(release)} && found=0; fail=0; "
        f"for f in $(find . -maxdepth 3 -name '*.js' -not -path './node_modules/*' "
        f"-not -path './dist/*' -not -path './build/*' -print | sed -n '1,60p'); do "
        f"found=1; node --check \"$f\" || fail=1; done; "
        f"[ \"$found\" = 0 ] && echo 'no plain JS entry points to check'; exit $fail",
        timeout=timeout,
    )
    checks.append(_check(
        "node_syntax", "JavaScript syntax check", syntax.ok, syntax.output,
        detail="" if syntax.ok else "Node reported a syntax error in the transferred sources.",
        category="project" if syntax.ok else classify_failure(syntax.output),
    ))
    if lock == "package-lock.json":
        dry = session.run(
            f"cd {quote(release)} && npm ci --dry-run", timeout=timeout,
        )
        category = "project" if dry.ok else classify_failure(dry.output)
        checks.append(_check(
            "node_deps", "Dependency resolution", dry.ok, dry.output,
            detail="" if dry.ok else (
                "The server environment prevented dependency resolution "
                "(the AI Doctor will repair it and retry preflight)."
                if category == "infrastructure" else
                "npm could not resolve the lockfile against package.json. "
                "Run 'npm install' locally and commit the updated lockfile."),
            category=category,
        ))
    checks.extend(_validate_typescript(session, release, lock, timeout))
    return checks


def _validate_typescript(session: Session, release: str, lockfile: str, timeout: int) -> list[ValidationCheck]:
    """Run the project's declared TypeScript check, or its local ``tsc``.

    This deliberately never falls back to a globally installed compiler. A
    package-manager command first uses the dependency tree selected by the
    committed lockfile; ``npx --no-install`` is only the documented fallback
    for a project that did not declare a script and still resolves the local
    binary.
    """
    source_probe = (
        "test -f tsconfig.json || find . -maxdepth 5 "
        "\\( -name '*.ts' -o -name '*.tsx' \\) -not -path './node_modules/*' -print -quit | grep -q ."
    )
    present = session.run(f"cd {quote(release)} && ({source_probe})", timeout=120)
    if not present.ok:
        return []

    script_probe = (
        'const scripts=require("./package.json").scripts||{}; '
        'process.stdout.write(scripts.typecheck ? "typecheck" : '
        '(scripts["type-check"] ? "type-check" : ""))'
    )
    script = session.run(f"cd {quote(release)} && node -e {quote(script_probe)}", timeout=120).output.strip()
    manager = "pnpm" if lockfile == "pnpm-lock.yaml" else "yarn" if lockfile == "yarn.lock" else "npm"
    if script:
        command = f"{manager} run {quote(script)}"
        label = f"Project typecheck script ({script})"
    elif manager == "npm":
        command = "npx --no-install tsc --noEmit"
        label = "TypeScript typecheck"
    else:
        command = f"{manager} exec tsc --noEmit"
        label = "TypeScript typecheck"
    result = session.run(f"cd {quote(release)} && {command}", timeout=timeout)
    if not result.ok and any(marker in result.output.lower() for marker in (
        "tsc: command not found", "command not found: tsc", "cannot find module 'typescript'",
        'cannot find module "typescript"', "could not determine executable to run",
        "not found: tsc", "missing script",
    )):
        # Preflight runs before dependencies are installed, so the project's
        # own tsc legitimately may not exist yet. That is ordering, not a
        # project error: defer to the build step, which installs first.
        return [_check(
            "typescript", label, True, result.output, blocking=False, warn=True,
            category="infrastructure",
            detail="TypeScript is not installed yet at preflight; the typecheck is "
                   "deferred to the build step after dependencies are installed.",
        )]
    return [_check(
        "typescript", label, result.ok, result.output,
        detail="" if result.ok else "The project TypeScript check failed. Fix the reported type errors and retry.",
        category="project" if result.ok else classify_failure(result.output),
    )]


def _validate_docker(session: Session, release: str, detection: dict, timeout: int) -> list[ValidationCheck]:
    checks: list[ValidationCheck] = []
    dockerfile = _has_file(session, release, "Dockerfile", "dockerfile")
    if not dockerfile:
        checks.append(_check(
            "docker_file", "Dockerfile present", False, "",
            detail="No Dockerfile was found in the release, so the container image cannot be built.",
        ))
        return checks
    checks.append(_check("docker_file", "Dockerfile present", True, detail=f"{dockerfile} present"))
    # `build --check` parses the Dockerfile and reports lint/syntax problems
    # without producing an image. Older engines do not support it.
    checked = session.run(
        f"cd {quote(release)} && docker build --check -f {quote(dockerfile)} .",
        timeout=timeout,
    )
    unsupported = any(
        marker in checked.output.lower()
        for marker in ("unknown flag", "unknown shorthand", "flag provided but not defined", "requires buildkit")
    )
    if unsupported:
        checks.append(_check(
            "docker_build_check", "Dockerfile build check", True, checked.output,
            detail="This Docker engine does not support 'build --check'; the Dockerfile was validated "
                   "statically during planning and is built in the execution phase.",
            blocking=False, warn=True,
        ))
    else:
        checks.append(_check(
            "docker_build_check", "Dockerfile build check", checked.ok, checked.output,
            detail="" if checked.ok else "Docker rejected the Dockerfile.",
        ))
    return checks


def _validate_compose(session: Session, release: str, detection: dict, timeout: int) -> list[ValidationCheck]:
    checks: list[ValidationCheck] = []
    compose = _has_file(session, release, "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml")
    if not compose:
        checks.append(_check(
            "compose_file", "Compose file present", False, "",
            detail="No compose file was found in the release, so the compose project cannot be started.",
        ))
        return checks
    checks.append(_check("compose_file", "Compose file present", True, detail=f"{compose} present"))
    # `config -q` fully resolves the compose model: YAML syntax, interpolation,
    # service references and profiles. It starts nothing.
    resolved = session.run(
        f"cd {quote(release)} && docker compose -f {quote(compose)} config -q",
        timeout=timeout,
    )
    checks.append(_check(
        "compose_config", "Compose configuration", resolved.ok, resolved.output,
        detail="" if resolved.ok else "Docker Compose rejected the configuration.",
    ))
    checks.extend(_validate_docker(session, release, detection, timeout)
                  if _has_file(session, release, "Dockerfile", "dockerfile") else [])
    return checks


def _validate_go(session: Session, release: str, detection: dict, timeout: int) -> list[ValidationCheck]:
    if not _exists(session, posixpath.join(release, "go.mod")):
        return [_check(
            "go_manifest", "go.mod present", False, "",
            detail="go.mod is missing from the release, so the Go module cannot be built.",
        )]
    vet = session.run(f"cd {quote(release)} && go vet ./...", timeout=timeout)
    return [
        _check("go_manifest", "go.mod present", True, detail="go.mod present"),
        _check(
            "go_vet", "Go build check", vet.ok, vet.output,
            detail="" if vet.ok else "go vet reported problems in the transferred sources.",
            category="project" if vet.ok else classify_failure(vet.output),
        ),
    ]


# ── Cross-stack checks ─────────────────────────────────────────────────────

def _validate_migrations(session: Session, release: str, detection: dict) -> list[ValidationCheck]:
    listing = session.run(
        f"cd {quote(release)} && find . -maxdepth 4 -type d "
        f"\\( -name migrations -o -name migration -o -name alembic -o -name prisma \\) "
        f"-not -path './node_modules/*' | head -n 20",
        timeout=60,
    )
    found = [line.strip() for line in listing.stdout.splitlines() if line.strip()]
    return [_check(
        "migrations", "Database migrations", True, "",
        detail=f"{len(found)} migration director{'y' if len(found) == 1 else 'ies'} transferred: "
               f"{', '.join(found[:5])}" if found else "No migration directory is present in this project.",
        blocking=False, skipped=not found,
    )]


def _validate_env_requirements(session: Session, release: str, detection: dict, env_file: str) -> list[ValidationCheck]:
    required = [str(name).strip() for name in (detection.get("env_vars_required") or []) if str(name).strip()]
    if not required:
        return [_check("env_vars", "Required environment variables", True, skipped=True,
                       detail="This project declares no required environment variables.", blocking=False)]
    present = session.run(
        f"if [ -f {quote(env_file)} ]; then cut -d= -f1 {quote(env_file)} | tr -d ' '; fi", timeout=120,
    )
    defined = {line.strip() for line in present.stdout.splitlines() if line.strip()}
    missing = [name for name in required if name not in defined]
    return [_check(
        "env_vars", "Required environment variables", not missing, "",
        detail="All declared variables are present." if not missing else
               f"{len(missing)} variable(s) are not set in {env_file}: {', '.join(missing[:10])}. "
               "The application may fail to start without them.",
        blocking=False, warn=bool(missing),
    )]


def _validate_start_command(session: Session, release: str, detection: dict) -> list[ValidationCheck]:
    start = str(detection.get("start_cmd") or "").strip()
    if not start:
        return [_check(
            "start_cmd", "Start command", True, skipped=True, blocking=False,
            detail="No start command was detected; the runtime default from the plan is used.",
        )]
    rejected = is_unsafe_start_command(start)
    if rejected:
        # Resolving the first token would be misleading here: this command is not
        # the one that will be used. The plan generates a safe one instead.
        return [_check(
            "start_cmd", "Start command", False, "", blocking=False, warn=True,
            detail=f"The detected start command was refused because {rejected}. The deployment generates "
                   "its own start command after the build, from the artifact that actually exists, so this "
                   "command is not used.",
        )]
    # Resolve only the executable, never run the command.
    binary = start.split()[0]
    found = session.run(
        f"cd {quote(release)} && command -v {quote(binary)} >/dev/null 2>&1 "
        f"|| test -x {quote(binary)} || test -f {quote(binary)}",
        timeout=120,
    )
    return [_check(
        "start_cmd", "Start command resolves", found.ok, "",
        detail=f"'{binary}' is available." if found.ok else
               f"The start command '{start}' begins with '{binary}', which is not on PATH and is not a file "
               "in the release. It is installed by the runtime step, or the command needs correcting.",
        blocking=False, warn=not found.ok,
    )]


_STACK_VALIDATORS = {
    "python": _validate_python,
    "node.js": _validate_node,
    "nodejs": _validate_node,
    "node": _validate_node,
    "go": _validate_go,
    "golang": _validate_go,
}


def validate_project(session: Session, plan: dict[str, Any]) -> ValidationReport:
    """Validate the transferred release for its detected stack and strategy."""
    settings = get_settings()
    timeout = settings.execution_validation_timeout_seconds
    resources = plan.get("resources") or {}
    detection = plan.get("detection") or {}
    strategy = str(((plan.get("strategy") or {}).get("strategy")) or "NATIVE").upper()
    release = str(resources.get("release_directory") or "").rstrip("/")

    report = ValidationReport(strategy=strategy)
    if not release:
        report.outcome = CheckOutcome.FAIL
        report.error = "The approved plan defines no release directory to validate."
        return report

    checks: list[ValidationCheck] = []
    try:
        if not _exists(session, release):
            report.outcome = CheckOutcome.FAIL
            report.error = f"The release directory {release} does not exist on the server."
            return report

        # Strategy-level validation of the deployment definition.
        if strategy == "DOCKER_COMPOSE":
            checks.extend(_validate_compose(session, release, detection, timeout))
        elif strategy == "DOCKER":
            checks.extend(_validate_docker(session, release, detection, timeout))

        # Stack-level validation of the application itself. This runs for the
        # container strategies too: a syntax error is a broken project whether
        # or not it is about to be containerised.
        # Every detected runtime is validated, so a Java + Node project has its
        # package.json and its JavaScript checked as well as its Java module.
        runtime_set = normalize_runtimes(detection)
        validated_any = False
        for runtime in runtime_set.runtimes:
            validator = _STACK_VALIDATORS.get(runtime.id)
            if validator is None:
                continue
            validated_any = True
            checks.extend(validator(session, release, detection, timeout))
        if not validated_any:
            checks.append(_check(
                "stack", "Stack validation", True, skipped=True, blocking=False,
                detail=f"No source validator is registered for runtime "
                       f"'{runtime_set.describe() if runtime_set.runtimes or runtime_set.unsupported else 'unknown'}'; "
                       "the deployment definition was still validated.",
            ))

        checks.extend(_validate_migrations(session, release, detection))
        checks.extend(_validate_env_requirements(
            session, release, detection, str(resources.get("env_file_path") or ""),
        ))
        if strategy == "NATIVE":
            checks.extend(_validate_start_command(session, release, detection))
    except CommandTimeout as exc:
        report.outcome = CheckOutcome.FAIL
        report.checks = checks
        report.error = f"Project validation timed out: {exc}"
        report.failures = [report.error]
        return report

    report.checks = checks
    failed = [c for c in checks if c.outcome is CheckOutcome.FAIL]
    report.failures = [f"{c.label}: {c.detail or 'failed'}" + (f" ({c.location})" if c.location else "") for c in failed]
    report.outcome = CheckOutcome.FAIL if failed else (
        CheckOutcome.WARN if any(c.outcome is CheckOutcome.WARN for c in checks) else CheckOutcome.PASS
    )
    return report
