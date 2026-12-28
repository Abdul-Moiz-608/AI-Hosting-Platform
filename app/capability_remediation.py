"""AI Doctor auto-remediation for capability-scan blockers.

The Doctor's policy is deterministic-first: a *known* infrastructure failure
with a *known-safe* fix is repaired by validated code, with no LLM call and
no user click.  The capability scan used to block a deployment because pip
was not installed on a fresh Ubuntu image - a textbook known-safe fix.  This
module is that fix, generalised:

    scan -> missing installable tools -> install (bounded) -> re-scan
         -> requirements met: the deployment continues in the same run
         -> still unmet / not installable: block with a clear explanation

Only fixed package sets from the table below are ever installed, over the
existing SSH session (root, or the passwordless-sudo account bootstrap set
up - the transport already refuses anything weaker).  Nothing here touches
user code: an application error still stops the deployment with an
explanation, and hardware limits (RAM, disk, architecture, GPU) still block.
Attempts are bounded (``execution_remediation_max_rounds``); there is no
retry loop to get stuck in.
"""
from __future__ import annotations

import logging
from typing import Any, Callable

try:
    from .capability_scanner import scan
    from .config import get_settings
    from .execution_models import CapabilityCheck, CapabilityRemediation, CapabilityReport, CheckOutcome
    from .execution_transport import CommandTimeout, Session, quote
    from .runtime_matrix import normalize_runtimes
    from .runtime_provisioning import SHELL_HELPERS, provision_command
except ImportError:  # Supports the existing direct `python main.py` entrypoint.
    from capability_scanner import scan
    from config import get_settings
    from execution_models import CapabilityCheck, CapabilityRemediation, CapabilityReport, CheckOutcome
    from execution_transport import CommandTimeout, Session, quote
    from runtime_matrix import normalize_runtimes
    from runtime_provisioning import SHELL_HELPERS, provision_command

logger = logging.getLogger(__name__)

# on_event(kind, message, level, data) - the pipeline maps this to emit().
EventFn = Callable[[str, str, str, dict], None]

# Fixed package sets per check key, per package manager.  These are the only
# packages this module can install; a check key absent here is not fixable.
# pip's set deliberately includes venv + build tools: a fresh image that
# lacks pip almost always lacks python3-venv too, and compiled wheels need a
# compiler and Python headers - installing them together prevents the next
# two blockers in the same deployment.
_PACKAGES: dict[str, dict[str, str]] = {
    "pkgmgr_pip3": {
        "apt": "python3-pip python3-venv python3-dev build-essential ca-certificates",
        "dnf": "python3-pip python3-devel gcc ca-certificates",
        "yum": "python3-pip python3-devel gcc ca-certificates",
        "apk": "py3-pip py3-virtualenv python3-dev build-base ca-certificates",
    },
    "python_venv": {
        "apt": "python3-venv python3-pip",
        "dnf": "python3-pip",
        "yum": "python3-pip",
        "apk": "py3-virtualenv py3-pip",
    },
    "pkgmgr_python3": {  # poetry: the runtime step installs poetry itself
        "apt": "python3 python3-pip python3-venv",
        "dnf": "python3 python3-pip",
        "yum": "python3 python3-pip",
        "apk": "python3 py3-pip",
    },
    "pkgmgr_npm": {
        "apt": "npm", "dnf": "npm", "yum": "npm", "apk": "npm",
    },
    "tar": {"apt": "tar", "dnf": "tar", "yum": "tar", "apk": "tar"},
    "curl": {"apt": "curl ca-certificates", "dnf": "curl ca-certificates",
             "yum": "curl ca-certificates", "apk": "curl ca-certificates"},
    "ca_certificates": {"apt": "ca-certificates", "dnf": "ca-certificates",
                        "yum": "ca-certificates", "apk": "ca-certificates"},
    "systemd": {"apt": "systemd", "dnf": "systemd", "yum": "systemd", "apk": "openrc"},
    # System tools a start command can require. caddy is handled by its own
    # template below (distribution package, then the official apt repo).
    "tool_nginx": {"apt": "nginx", "dnf": "nginx", "yum": "nginx", "apk": "nginx"},
    "tool_git": {"apt": "git", "dnf": "git", "yum": "git", "apk": "git"},
    "tool_curl": {"apt": "curl ca-certificates", "dnf": "curl ca-certificates",
                  "yum": "curl ca-certificates", "apk": "curl ca-certificates"},
    "tool_tar": {"apt": "tar", "dnf": "tar", "yum": "tar", "apk": "tar"},
    "tool_php": {"apt": "php-cli", "dnf": "php-cli", "yum": "php-cli", "apk": "php"},
    "tool_ruby": {"apt": "ruby-full", "dnf": "ruby", "yum": "ruby", "apk": "ruby"},
    "tool_dotnet": {"apt": "dotnet-sdk-8.0", "dnf": "dotnet-sdk-8.0",
                    "yum": "dotnet-sdk-8.0", "apk": "dotnet8-sdk"},
    "tool_cargo": {"apt": "cargo", "dnf": "cargo", "yum": "cargo", "apk": "cargo"},
    "tool_maven": {"apt": "maven", "dnf": "maven", "yum": "maven", "apk": "maven"},
    "tool_gradle": {"apt": "gradle", "dnf": "gradle", "yum": "gradle", "apk": "gradle"},
    "tool_composer": {"apt": "composer", "dnf": "composer", "yum": "composer", "apk": "composer"},
    # Native-module build toolchain (node-gyp / compiled wheels).
    "tool_build": {"apt": "build-essential python3 python3-dev make g++",
                   "dnf": "gcc gcc-c++ make python3 python3-devel",
                   "yum": "gcc gcc-c++ make python3 python3-devel",
                   "apk": "build-base python3 python3-dev make g++"},
}

# Fixed template: distribution caddy first; on apt systems without it, the
# official Caddy repository (cloudsmith) - the documented install path.
# No user/LLM text ever reaches this string.
_CADDY_INSTALL = r"""
if ! command -v caddy >/dev/null 2>&1; then
  echo '[launchforge] AI Doctor: installing caddy'
  launchforge_try_install caddy || true
fi
if ! command -v caddy >/dev/null 2>&1 && [ "$(launchforge_pkg)" = apt ]; then
  launchforge_try_install debian-keyring debian-archive-keyring apt-transport-https curl gnupg ca-certificates || true
  curl -1sLf --connect-timeout 15 -m 30 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg 2>/dev/null || true
  curl -1sLf --connect-timeout 15 -m 30 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' > /etc/apt/sources.list.d/caddy-stable.list 2>/dev/null || true
  launchforge_apt_refreshed=0
  launchforge_try_install caddy || true
fi
command -v caddy >/dev/null 2>&1 && echo '[launchforge] AI Doctor: caddy is installed' || { echo 'caddy could not be installed from distribution or official packages' >&2; exit 1; }
"""

# npm repair chain. The distribution `npm` package conflicts with a
# NodeSource Node ("held broken packages", reproduced live 2026-12-28
# deploying rejs-testing: static plan, so no Node runtime provisioning
# owned the repair and apt npm was attempted beside Node 24). Node
# distributions bundle npm, so: corepack first, then reinstall the
# nodejs package (restores bundled npm at the same major), and only
# then the distribution npm package as a last resort.
_NPM_INSTALL = r"""
if ! command -v npm >/dev/null 2>&1; then
  echo '[launchforge] AI Doctor: repairing npm'
  if command -v corepack >/dev/null 2>&1; then
    corepack enable npm >/dev/null 2>&1 || true
    corepack prepare npm@latest --activate >/dev/null 2>&1 || true
  fi
fi
if ! command -v npm >/dev/null 2>&1 && command -v node >/dev/null 2>&1; then
  case "$(launchforge_pkg)" in
    apt) DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --reinstall \
           -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 \
           -o Acquire::Retries=2 nodejs || \
         { launchforge_apt_update && DEBIAN_FRONTEND=noninteractive \
           apt-get install -y -qq --reinstall nodejs; } || true ;;
    dnf) dnf reinstall -y -q nodejs || dnf install -y -q nodejs || true ;;
    yum) yum reinstall -y -q nodejs || yum install -y -q nodejs || true ;;
    apk) apk add --no-cache --force-overwrite nodejs npm || true ;;
  esac
fi
if ! command -v npm >/dev/null 2>&1; then
  launchforge_try_install npm || true
fi
command -v npm >/dev/null 2>&1 && npm --version >/dev/null 2>&1 && \
  echo "[launchforge] AI Doctor: npm $(npm --version) is ready" || \
  { echo 'npm could not be repaired (corepack, nodejs reinstall and distribution package all failed)' >&2; exit 1; }
"""

# Capability runtime check key -> runtime id, for version/missing-runtime
# fixes delegated to the existing provisioning machinery.
_RUNTIME_KEYS = {
    "runtime_python3": "python",
    "runtime_node": "node.js",
    # npm is restored by Node provisioning (NodeSource bundles it), not by
    # the distribution `npm` package, whose deps conflict with a
    # NodeSource Node (real E2E: apt npm unresolvable beside Node 24).
    "pkgmgr_npm": "node.js",
    "runtime_java": "java",
    "runtime_go": "go",
    "runtime_bun": "bun",
    "runtime_deno": "deno",
}


def _install_command(checks: list[CapabilityCheck], plan: dict[str, Any]) -> str:
    """One bounded shell command fixing every fixable check in ``checks``.

    Package installs for all missing tools are merged into a single
    package-manager transaction (one ``apt-get update``), then runtime
    provisioning and the deployment-directory fix run if needed.  A pip
    fallback through ``ensurepip`` covers images whose pip package is
    unavailable; the re-scan afterwards is the judge either way.
    """
    parts: list[str] = [SHELL_HELPERS.strip()]
    keys = [c.key for c in checks]

    # When Node provisioning will run, it owns npm repair; the distro
    # `npm` package must not also be attempted (broken beside NodeSource).
    runtime_ids = [_RUNTIME_KEYS[key] for key in keys if key in _RUNTIME_KEYS]
    runtime_set = normalize_runtimes(plan.get("detection") or {})
    wanted = [r for r in runtime_set.runtimes if r.id in runtime_ids]
    # npm always uses its repair chain below, never the merged package
    # transaction: apt npm beside a NodeSource Node is unresolvable
    # even when no Node runtime provisioning is planned (static plans
    # still need npm for nested frontend builds).
    package_keys = [key for key in keys if key in _PACKAGES
                    and key != "pkgmgr_npm"]
    if package_keys:
        by_manager: dict[str, list[str]] = {}
        for manager in ("apt", "dnf", "yum", "apk"):
            packages: list[str] = []
            for key in package_keys:
                for package in _PACKAGES[key].get(manager, "").split():
                    if package not in packages:
                        packages.append(package)
            by_manager[manager] = packages
        branches = []
        for manager, packages in by_manager.items():
            if packages:
                branches.append(
                    f"{manager}) launchforge_try_install {' '.join(packages)} ;;"
                )
        parts.append(
            'echo "[launchforge] AI Doctor: installing missing system tools"; '
            'launchforge_manager=$(launchforge_pkg); '
            'case "$launchforge_manager" in '
            + " ".join(branches)
            + ' *) echo "no supported package manager (apt, dnf, yum, apk) was found" >&2; exit 1 ;; esac'
        )
        if "pkgmgr_pip3" in keys or "python_venv" in keys:
            # Belt and braces: if the distribution pip package could not be
            # installed, ensurepip ships with CPython itself.
            parts.append(
                "python3 -m pip --version >/dev/null 2>&1 || "
                "python3 -m ensurepip --upgrade >/dev/null 2>&1 || true"
            )

    # Package-manager strategy chains (corepack -> npm global; pip -> tool).
    # Failure here is non-fatal: generated install commands fall back to
    # npm/pip, so deployment never dies on the preferred manager.
    try:
        from .package_managers import ensure_manager_command
    except ImportError:
        from package_managers import ensure_manager_command
    for key in keys:
        if key.startswith("pkgmgr_") and key not in {"pkgmgr_npm", "pkgmgr_pip3", "pkgmgr_python3"}:
            manager = key.removeprefix("pkgmgr_")
            try:
                parts.append(ensure_manager_command(manager) + " || echo "
                             f"'[launchforge] AI Doctor: {manager} unavailable; "
                             "install will fall back automatically'")
            except ValueError:
                pass

    if "pkgmgr_npm" in keys:
        parts.append(_NPM_INSTALL.strip())

    if "tool_caddy" in keys:
        parts.append(_CADDY_INSTALL.strip())

    if runtime_ids:
        command = provision_command(type(runtime_set)(runtimes=wanted)) if wanted else ""
        if command:
            parts.append(command)

    if "release_permissions" in keys:
        resources = plan.get("resources") or {}
        target = str(resources.get("deployment_path") or "/opt/launchforge")
        parts.append(
            f"install -d -m 755 {quote(target)} && "
            f"chmod 755 {quote(target)} && "
            f"echo '[launchforge] AI Doctor: deployment directory {target} is ready'"
        )

    return "\n".join(parts)


def _fixable_failures(report: CapabilityReport) -> list[CapabilityCheck]:
    """Blocking or warning checks the Doctor may fix in this round.

    Warnings (curl, CA certificates) are fixed too when something else
    already requires an install round, and on their own: they are cheap,
    known-safe, and prevent later HTTPS/health failures.
    """
    return [
        check for check in report.checks
        if check.auto_fixable and check.outcome in {CheckOutcome.FAIL, CheckOutcome.WARN}
    ]


def _blocking(report: CapabilityReport) -> list[CapabilityCheck]:
    return [c for c in report.checks if c.outcome is CheckOutcome.FAIL]


def scan_and_remediate(
    session: Session,
    plan: dict[str, Any],
    server_id: str,
    on_event: EventFn | None = None,
    max_rounds: int | None = None,
    scan_fn: Callable[..., CapabilityReport] = scan,
) -> CapabilityReport:
    """Scan, auto-fix known-safe blockers, re-scan, and return the verdict.

    The returned report is the final scan, with every remediation attempted
    recorded on it.  It passes only when the final scan passes.
    """
    settings = get_settings()
    rounds = max_rounds if max_rounds is not None else settings.execution_remediation_max_rounds
    rounds = max(0, min(rounds, 3))  # hard bound: never loop on a broken host
    emit = on_event or (lambda *_args: None)

    report = scan_fn(session, plan, server_id)
    remediations: list[CapabilityRemediation] = []

    for attempt in range(1, rounds + 1):
        fixable = _fixable_failures(report)
        if not fixable:
            break
        labels = ", ".join(check.label for check in fixable)
        emit(
            "capability.remediation.start",
            f"AI Doctor: {labels} missing on this server - installing automatically "
            f"(attempt {attempt} of {rounds}). No action needed from you.",
            "INFO",
            {"attempt": attempt, "checks": [c.key for c in fixable]},
        )
        command = _install_command(fixable, plan)
        detail = ""
        try:
            result = session.run(
                command, timeout=settings.execution_remediation_timeout_seconds,
            )
            if not result.ok:
                detail = (result.stderr or result.stdout or "").strip()[-500:]
        except CommandTimeout as exc:
            detail = str(exc)
        except Exception as exc:  # transport drop etc.: report, then re-scan
            detail = f"the install command could not complete: {exc}"

        previous_keys = {c.key for c in fixable}
        report = scan_fn(session, plan, server_id)
        still = {c.key for c in _fixable_failures(report)}
        for check in fixable:
            fixed = check.key not in still and not any(
                c.key == check.key and c.outcome is CheckOutcome.FAIL for c in report.checks
            )
            remediations.append(CapabilityRemediation(
                key=check.key, label=check.label,
                action=check.remediation or f"fix {check.label}",
                outcome="FIXED" if fixed else ("FAILED" if detail else "STILL_FAILING"),
                detail="" if fixed else detail,
                attempt=attempt,
            ))
        fixed_labels = [c.label for c in fixable if c.key not in still]
        if fixed_labels:
            emit(
                "capability.remediation.end",
                f"AI Doctor fixed: {', '.join(fixed_labels)}. Re-scanning the server.",
                "INFO",
                {"attempt": attempt, "fixed": fixed_labels},
            )
        if detail and previous_keys <= still:
            emit(
                "capability.remediation.end",
                f"AI Doctor could not install {labels}: {detail}",
                "ERROR",
                {"attempt": attempt, "checks": [c.key for c in fixable]},
            )
        if report.passed:
            break

    report.remediations = remediations
    blocking = _blocking(report)
    if blocking:
        upgrades = [f"{c.label}: {c.remedy}" for c in blocking]
        for record in remediations:
            if record.outcome != "FIXED" and record.detail:
                upgrades.append(
                    f"AI Doctor tried to {record.action} automatically but it failed: {record.detail}"
                )
        report.required_upgrades = upgrades
    return report


# Validation check key -> capability keys whose fixed package sets repair the
# environment that check needs. Used when preflight fails for an
# infrastructure reason (e.g. venv creation failed) even though the earlier
# capability scan passed: the Doctor installs the tooling and the pipeline
# retries preflight, instead of blaming the transferred project.
_VALIDATION_REPAIRS: dict[str, tuple[str, ...]] = {
    "python_deps": ("python_venv", "pkgmgr_pip3"),
    "python_syntax": ("pkgmgr_python3", "python_venv"),
    "node_deps": ("pkgmgr_npm",),
    "node_syntax": ("pkgmgr_npm",),
    "typescript": ("pkgmgr_npm",),
    "go_vet": ("runtime_go",),
}

_REPAIR_LABELS = {
    "python_venv": "Python virtualenv support",
    "pkgmgr_pip3": "pip",
    "pkgmgr_python3": "Python 3",
    "pkgmgr_npm": "npm",
    "runtime_go": "Go runtime",
    "tool_caddy": "caddy", "tool_nginx": "nginx", "tool_git": "git",
}


def repair_validation_environment(
    session: Session,
    plan: dict[str, Any],
    check_keys: list[str],
    on_event: EventFn | None = None,
) -> bool:
    """Install the tooling an infrastructure-blocked preflight check needs.

    Returns True when a repair command ran (the caller then retries
    preflight); False when no known repair exists for these checks (e.g. a
    pure network outage, where the bounded retry itself is the remedy).
    Only the same fixed package sets as capability remediation are used.
    """
    emit = on_event or (lambda *_args: None)
    wanted: list[str] = []
    for check_key in check_keys:
        for capability_key in _VALIDATION_REPAIRS.get(check_key, ()):
            if capability_key not in wanted:
                wanted.append(capability_key)
    if not wanted:
        return False
    checks = [
        CapabilityCheck(
            key=key, label=_REPAIR_LABELS.get(key, key),
            required="installed", detected="preflight infrastructure failure",
            outcome=CheckOutcome.FAIL, remedy=f"install {_REPAIR_LABELS.get(key, key)}",
            auto_fixable=True, remediation=f"install {_REPAIR_LABELS.get(key, key)}",
        )
        for key in wanted
    ]
    labels = ", ".join(check.label for check in checks)
    emit(
        "validation.remediation.start",
        f"AI Doctor: preflight was blocked by the server environment, not your project. "
        f"Repairing {labels} automatically, then retrying preflight.",
        "INFO", {"checks": wanted},
    )
    settings = get_settings()
    detail = ""
    try:
        result = session.run(
            _install_command(checks, plan),
            timeout=settings.execution_remediation_timeout_seconds,
        )
        if not result.ok:
            detail = (result.stderr or result.stdout or "").strip()[-500:]
    except CommandTimeout as exc:
        detail = str(exc)
    except Exception as exc:  # transport drop etc.: retry preflight anyway
        detail = f"the repair command could not complete: {exc}"
    emit(
        "validation.remediation.end",
        (f"AI Doctor repair of {labels} finished; retrying preflight."
         if not detail else
         f"AI Doctor repair of {labels} reported a problem: {detail}. Retrying preflight."),
        "INFO" if not detail else "ERROR", {"checks": wanted},
    )
    return True


def install_capability_command(keys: list[str], plan: dict[str, Any]) -> str:
    """Fixed install command for capability keys (used by the command policy).

    Only keys with a registered fixed package set (or the caddy template, or
    a provisionable runtime) produce a command; anything else raises, so an
    unregistered tool can never become an ad-hoc install.
    """
    known = [k for k in keys if k in _PACKAGES or k == "tool_caddy" or k in _RUNTIME_KEYS
             or k in {"pkgmgr_pnpm", "pkgmgr_yarn", "pkgmgr_bun", "pkgmgr_corepack",
                      "pkgmgr_poetry", "pkgmgr_pipenv", "pkgmgr_uv"}]
    if len(known) != len(keys) or not keys:
        raise ValueError(f"no fixed package set registered for: {sorted(set(keys) - set(known))}")
    checks = [
        CapabilityCheck(
            key=key, label=key, required="installed", detected="missing",
            outcome=CheckOutcome.FAIL, remedy=f"install {key}",
            auto_fixable=True, remediation=f"install {key}",
        )
        for key in keys
    ]
    return _install_command(checks, plan)
