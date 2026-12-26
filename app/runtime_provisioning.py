"""Version-aware runtime provisioning for the execution phase.

:mod:`app.runtime_requirements` reads *which* runtime version a repository
declared.  This module turns that answer into the shell that puts the runtime on
the target server, and it is the single owner of every runtime installation
command the platform issues.  :func:`app.step_runner._install_packages` delegates
here, so there is exactly one installer.

Three guarantees the deployment depends on:

  * **Idempotent.** A server that already satisfies the declared version installs
    nothing.  Re-running a step is always safe.
  * **Never a silent downgrade.** When a compatible version cannot be provisioned
    the step fails with an actionable message.  It never proceeds against a
    runtime that is older than the project declared, because the build would
    either fail later or - worse - succeed and produce the wrong artifact.
  * **Verified and recorded.** Every provisioned runtime is re-probed afterwards
    and prints its exact version on a machine-readable marker line, which the step
    runner lifts into the deployment event stream.

Nothing here runs anything locally: every function returns a shell string that the
step runner sends through :class:`app.execution_transport.Session`.
"""
from __future__ import annotations

import logging
import shlex
from typing import Iterable

try:
    from .config import get_settings
    from .runtime_matrix import ResolvedRuntime, RuntimeSet, RuntimeSpec
except ImportError:  # Supports the existing direct `python main.py` entrypoint.
    from config import get_settings
    from runtime_matrix import ResolvedRuntime, RuntimeSet, RuntimeSpec

logger = logging.getLogger(__name__)

quote = shlex.quote

# The step runner greps this out of a step's output and records the exact version
# in the deployment event stream and the stage result contract.
VERSION_MARKER = "LAUNCHFORGE_RUNTIME_VERSION"


# ── Shared shell helpers ───────────────────────────────────────────────────
# Emitted once at the top of the provisioning command. Written for POSIX sh so
# they work under dash as well as bash.

SHELL_HELPERS = r"""
launchforge_ge() {
  # True when version $1 is greater than or equal to version $2.
  [ -n "$1" ] || return 1
  [ "$1" = "$2" ] && return 0
  # sed -n 1p rather than head: head can close the pipe before sort has finished
  # writing, and under `set -o pipefail` that turns a correct comparison into a
  # failure.
  [ "$(printf '%s\n%s\n' "$1" "$2" | sort -t. -k1,1n -k2,2n -k3,3n | sed -n 1p)" = "$2" ]
}

launchforge_pkg() {
  if command -v apt-get >/dev/null 2>&1; then echo apt
  elif command -v dnf >/dev/null 2>&1; then echo dnf
  elif command -v yum >/dev/null 2>&1; then echo yum
  elif command -v apk >/dev/null 2>&1; then echo apk
  else echo ''; fi
}

launchforge_apt_refreshed=0
launchforge_apt_update() {
  [ "$launchforge_apt_refreshed" = 1 ] && return 0
  # Bounded acquire: a dead/slow mirror must fail in seconds, not hang the
  # deployment until the outer remediation timeout (observed in E2E: an
  # unbounded `apt-get update` stalled a static-site deploy for minutes).
  # Acquire timeouts alone do not bound a proxy that accepts the
  # connection then stalls; cap the whole update when coreutils allows.
  if command -v timeout >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive timeout 240 apt-get update -qq \
      -o Acquire::http::Timeout=20 -o Acquire::https::Timeout=20 \
      -o Acquire::Retries=2 || return 1
  else
    DEBIAN_FRONTEND=noninteractive apt-get update -qq \
      -o Acquire::http::Timeout=20 -o Acquire::https::Timeout=20 \
      -o Acquire::Retries=2 || return 1
  fi
  launchforge_apt_refreshed=1
}

launchforge_apt_install() {
  # Fast path first: most VPS images ship usable package lists, so try the
  # install directly and only pay for `apt-get update` when that fails
  # (stale lists, missing candidate, superseded .deb). One bounded retry.
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
    -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 \
    -o Acquire::Retries=2 "$@" && return 0
  launchforge_apt_update || return 1
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
    -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 \
    -o Acquire::Retries=2 "$@"
}

launchforge_try_install() {
  # Install the package list for the detected manager. A package set that does
  # not exist on this distribution is a soft failure: the caller re-probes and
  # decides whether the runtime is usable, so a missing optional package never
  # aborts provisioning on its own.
  manager=$(launchforge_pkg)
  [ -n "$manager" ] || { echo 'no supported package manager (apt, dnf, yum, apk) was found' >&2; return 1; }
  case "$manager" in
    apt) launchforge_apt_install "$@" ;;
    dnf) dnf install -y -q "$@" ;;
    yum) yum install -y -q "$@" ;;
    apk) apk add --no-cache "$@" ;;
  esac
}

launchforge_arch() {
  case "$(uname -m)" in
    x86_64|amd64) echo amd64 ;;
    aarch64|arm64) echo arm64 ;;
    *) echo '' ;;
  esac
}

launchforge_report() {
  # $1 runtime id, $2 exact version. Machine-readable, one line, no values.
  printf '%s %s=%s\n' 'LAUNCHFORGE_RUNTIME_VERSION' "$1" "$2"
}
"""


# ── Version probes ─────────────────────────────────────────────────────────
# Each probe prints the exact installed version, or nothing when the runtime is
# absent. They are read-only and safe to run at any point.

_PROBES: dict[str, str] = {
    "python": (
        "python3 -c 'import sys;print(\"%d.%d.%d\" % sys.version_info[:3])' 2>/dev/null || true"
    ),
    "node.js": "node --version 2>/dev/null | tr -d 'v' || true",
    "bun": "bun --version 2>/dev/null || true",
    "deno": "deno --version 2>/dev/null | head -n1 || true",
    "go": "go version 2>/dev/null | sed -n 1p | sed -E 's/.*go([0-9][0-9.]*).*/\\1/' || true",
    "java": (
        # java writes its banner to stderr, and reports 8 as "1.8.0_392".
        "java -version 2>&1 | sed -n 1p | sed -E 's/.*\"([0-9][0-9._]*)\".*/\\1/' || true"
    ),
    # Kotlin and Scala run on the JVM; the java probe applies to both.
    "kotlin": (
        "java -version 2>&1 | sed -n 1p | sed -E 's/.*\"([0-9][0-9._]*)\".*/\\1/' || true"
    ),
    "scala": (
        "java -version 2>&1 | sed -n 1p | sed -E 's/.*\"([0-9][0-9._]*)\".*/\\1/' || true"
    ),
    "php": "php -r 'echo PHP_VERSION;' 2>/dev/null || true",
    "ruby": "ruby -e 'print RUBY_VERSION' 2>/dev/null || true",
    "rust": "cargo --version 2>/dev/null | sed -E 's/.*cargo ([0-9][0-9.]*).*/\\1/' || true",
    ".net": "dotnet --version 2>/dev/null | sed -n 1p || true",
}

# The comparable form of a probe result: the parts that decide compatibility.
_COMPARABLE: dict[str, str] = {
    # Java 8 is "1.8.0_392" and Java 21 is "21.0.1": only the feature release
    # matters, and it moved position between the two schemes.
    "java": (
        'case "$1" in 1.*) printf %s "$1" | cut -d. -f2 ;; '
        '*) printf %s "$1" | cut -d. -f1 | cut -d- -f1 ;; esac'
    ),
    # Kotlin and Scala run on the JVM; Java comparability applies.
    "kotlin": (
        'case "$1" in 1.*) printf %s "$1" | cut -d. -f2 ;; '
        '*) printf %s "$1" | cut -d. -f1 | cut -d- -f1 ;; esac'
    ),
    "scala": (
        'case "$1" in 1.*) printf %s "$1" | cut -d. -f2 ;; '
        '*) printf %s "$1" | cut -d. -f1 | cut -d- -f1 ;; esac'
    ),
    # Node compatibility is decided by the major version alone.
    "node.js": 'printf %s "$1" | cut -d. -f1',
    "bun": 'printf %s "$1" | cut -d. -f1',
    "deno": 'printf %s "$1" | cut -d. -f1',
    # Python and Go compare on major.minor; a patch level never selects a package.
    "python": 'printf %s "$1" | cut -d. -f1,2',
    "go": 'printf %s "$1" | cut -d. -f1,2',
}


def version_probe(runtime_id: str) -> str:
    """A read-only shell expression printing the exact installed version."""
    return _PROBES.get(runtime_id, "")


def _comparable_function(runtime_id: str) -> str:
    body = _COMPARABLE.get(runtime_id, 'printf %s "$1"')
    return f"launchforge_comparable() {{ {body}; }}\n"


# ── Per-runtime provisioning ───────────────────────────────────────────────

def _python_install(version: str) -> str:
    """Install a CPython that satisfies ``version`` (major.minor).

    Distribution packages are used, because they are the only Python this platform
    can install without compiling an interpreter on the user's server. When the
    distribution cannot supply the declared version the step fails with the exact
    reason rather than building against an older interpreter.
    """
    if not version:
        return (
            'launchforge_try_install python3 python3-pip python3-venv || '
            'launchforge_try_install python3 python3-pip || '
            'launchforge_try_install python3 py3-pip || true'
        )
    return (
        f'launchforge_try_install python{version} python{version}-venv python{version}-dev '
        f'python3-pip || true; '
        f'launchforge_try_install python{version} python{version}-pip || true; '
        # Debian/Ubuntu split venv out; RHEL ships it inside the versioned package.
        f'launchforge_try_install python3 python3-pip python3-venv || true'
    )


def _node_install(version: str) -> str:
    """Install Node.js, preferring the vendor's versioned distribution.

    A distribution's own ``nodejs`` package is frequently several major releases
    behind, so a project declaring Node 20 cannot rely on it. NodeSource publishes
    a setup script per major release for apt and rpm hosts, which is the vendor's
    documented installation path. The pipe is safe: every command in this module
    runs under ``set -o pipefail``, so a failed download cannot be masked by the
    shell that consumes it.
    """
    settings = get_settings()
    distro = 'launchforge_try_install nodejs npm || true'
    if not version or not settings.runtime_provision_vendor_sources:
        return distro
    # The declared version is a floor. When the server already runs a
    # newer major but npm is missing (stripped image), provisioning must
    # restore npm at the *current* major - running setup_<floor>.x would
    # downgrade Node 24 to 18 just to repair npm (real E2E finding).
    return (
        'launchforge_node_have=$(node --version 2>/dev/null | tr -d v | cut -d. -f1); '
        'case "$launchforge_node_have" in \'\'|*[!0-9]*) launchforge_node_have=0 ;; esac; '
        f'launchforge_node_want={version}; '
        'if [ "$launchforge_node_have" -gt "$launchforge_node_want" ]; then '
        'launchforge_node_want=$launchforge_node_have; '
        'echo "Node.js $launchforge_node_have already satisfies the declared floor; '
        'repairing npm at the current major instead of downgrading"; fi; '
        'launchforge_node_manager=$(launchforge_pkg); '
        'case "$launchforge_node_manager" in '
        # Existing repos first: a NodeSource-configured host restores the
        # bundled npm by (re)installing nodejs, with no setup script and
        # no apt-get update. Only if npm is still missing, run NodeSource.
        f'  apt) launchforge_try_install ca-certificates curl gnupg || true; '
        f'       if ! command -v npm >/dev/null 2>&1; then launchforge_try_install nodejs || true; fi; '
        f'       if ! command -v npm >/dev/null 2>&1; then '
        f'       curl -fsSL --connect-timeout 15 -m 120 "https://deb.nodesource.com/setup_${{launchforge_node_want}}.x" | bash - && '
        f'       launchforge_apt_refreshed=0 && launchforge_try_install nodejs || {distro}; fi ;; '
        f'  dnf|yum) launchforge_try_install ca-certificates curl || true; '
        f'       curl -fsSL --connect-timeout 15 -m 120 "https://rpm.nodesource.com/setup_${{launchforge_node_want}}.x" | bash - && '
        f'       launchforge_try_install nodejs || {distro} ;; '
        f'  *) {distro} ;; '
        'esac'
    )


def _java_install(version: str) -> str:
    """Install a JDK for the declared feature release."""
    if not version:
        return (
            'launchforge_try_install default-jdk || launchforge_try_install java-latest-openjdk-devel || '
            'launchforge_try_install java-11-openjdk-devel || launchforge_try_install openjdk17 || true'
        )
    return (
        f'launchforge_try_install openjdk-{version}-jdk || '
        f'launchforge_try_install java-{version}-openjdk-devel || '
        f'launchforge_try_install openjdk{version} || '
        f'launchforge_try_install openjdk{version}-jdk || '
        # Last resort: the distribution's default JDK. The verification pass below
        # still refuses it when it is older than the project declared.
        'launchforge_try_install default-jdk || launchforge_try_install java-latest-openjdk-devel || true'
    )


def _go_install(version: str) -> str:
    """Install Go, falling back to the official tarball when packages are too old.

    From Go 1.21 the toolchain resolves and fetches the exact version named in
    ``go.mod`` itself, so installing the declared feature release is enough.
    """
    settings = get_settings()
    distro = 'launchforge_try_install golang-go || launchforge_try_install golang || launchforge_try_install go || true'
    if not version or not settings.runtime_provision_vendor_sources:
        return distro
    return (
        f'{distro}; '
        'launchforge_go_have=$(launchforge_comparable "$(' + _PROBES["go"] + ')"); '
        f'if ! launchforge_ge "$launchforge_go_have" {quote(version)}; then '
        '  launchforge_go_arch=$(launchforge_arch); '
        '  if [ -z "$launchforge_go_arch" ]; then '
        '    echo "Go must be installed from go.dev on this architecture, which is not supported." >&2; '
        '  else '
        '    launchforge_try_install curl ca-certificates tar || true; '
        f'    launchforge_go_url="https://go.dev/dl/go{version}.0.linux-${{launchforge_go_arch}}.tar.gz"; '
        '    echo "installing Go from $launchforge_go_url"; '
        '    if curl -fsSL --connect-timeout 15 -m 600 --retry 3 -o /tmp/launchforge-go.tar.gz "$launchforge_go_url"; then '
        # Replacing /usr/local/go wholesale is what the vendor documents, and it
        # is what makes a re-run idempotent instead of merging two toolchains.
        '      rm -rf /usr/local/go && tar -C /usr/local -xzf /tmp/launchforge-go.tar.gz && '
        '      rm -f /tmp/launchforge-go.tar.gz && '
        '      ln -sf /usr/local/go/bin/go /usr/local/bin/go && '
        '      ln -sf /usr/local/go/bin/gofmt /usr/local/bin/gofmt; '
        '    else echo "the Go toolchain could not be downloaded from go.dev" >&2; fi; '
        '  fi; '
        'fi'
    )


def _bun_install(version: str) -> str:
    """Install Bun using the official install script."""
    return (
        'if ! command -v bun >/dev/null 2>&1; then '
        '  curl -fsSL --connect-timeout 15 -m 120 https://bun.sh/install | bash && '
        '  echo "export PATH=$HOME/.bun/bin:$PATH" >> ~/.bashrc && '
        '  export PATH=$HOME/.bun/bin:$PATH; '
        'fi'
    )


def _deno_install(version: str) -> str:
    """Install Deno using the official install script."""
    return (
        'if ! command -v deno >/dev/null 2>&1; then '
        '  curl -fsSL --connect-timeout 15 -m 120 https://deno.land/install.sh | sh && '
        '  echo "export PATH=$HOME/.deno/bin:$PATH" >> ~/.bashrc && '
        '  export PATH=$HOME/.deno/bin:$PATH; '
        'fi'
    )


_INSTALLERS: dict[str, "object"] = {
    "python": _python_install,
    "node.js": _node_install,
    "java": _java_install,
    "kotlin": _java_install,
    "scala": _java_install,
    "go": _go_install,
    "bun": _bun_install,
    "deno": _deno_install,
}


def _package_set_install(spec: RuntimeSpec) -> str:
    """The registry's own package set, for a runtime with no versioned installer."""
    packages = spec.packages or {}
    ordered = [packages.get(key, "") for key in ("apt", "dnf", "yum", "apk")]
    unique = [value for value in dict.fromkeys(ordered) if value]
    return " || ".join(f"launchforge_try_install {value}" for value in unique) + " || true" if unique else "true"


def package_manager_install(packages: dict[str, str]) -> str:
    """Install one package set with whichever manager the host provides.

    This is the single package-installation primitive; :mod:`app.step_runner`
    delegates to it rather than composing its own manager dispatch.
    """
    apt = packages.get("apt", "")
    dnf = packages.get("dnf", "")
    yum = packages.get("yum", "")
    apk = packages.get("apk", "")
    # apt: install from existing lists first; update (bounded) only on
    # failure, then one retry. See launchforge_apt_install.
    apt_opts = ("-o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 "
                "-o Acquire::Retries=2")
    return (
        f"if command -v apt-get >/dev/null 2>&1; then "
        f"DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends {apt_opts} {apt} || "
        f"{{ DEBIAN_FRONTEND=noninteractive apt-get update -qq {apt_opts} && "
        f"DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends {apt_opts} {apt}; }}; "
        f"elif command -v dnf >/dev/null 2>&1; then dnf install -y -q {dnf}; "
        f"elif command -v yum >/dev/null 2>&1; then yum install -y -q {yum}; "
        f"elif command -v apk >/dev/null 2>&1; then apk add --no-cache {apk}; "
        f"else echo 'no supported package manager found' >&2; exit 1; fi"
    )


# ── The provisioning command ───────────────────────────────────────────────

def provision_runtime(runtime: ResolvedRuntime) -> str:
    """Provision, select and verify one runtime, then report its exact version.

    The emitted shell follows the same three phases for every runtime:

        probe -> already compatible?  yes: report and stop, install nothing
                                      no: install, then re-probe
        verify -> compatible now?     yes: report the exact version
                                      no: fail with what to do about it
    """
    spec = runtime.spec
    runtime_id = spec.id
    wanted = runtime.version
    probe = _PROBES.get(runtime_id) or ""
    label = spec.label
    installer = _INSTALLERS.get(runtime_id)

    if not probe:
        # No probe is registered, so the registry's own verify command is the only
        # signal available. Behaviour for these runtimes is unchanged.
        install = _package_set_install(spec) if spec.packages else "true"
        return (
            f'if {spec.verify}; then echo "runtime present: {label}"; '
            f'else echo "installing runtime: {label}"; {install}; fi; '
            f'if {spec.verify}; then echo "verified runtime: {label}"; '
            f'else echo "{label} is still not available after provisioning, so the build would fail. '
            f'{spec.install_hint.capitalize()} on the server and retry." >&2; exit 1; fi'
        )

    install = installer(wanted) if installer else (
        _package_set_install(spec) if spec.packages else "true"
    )
    need = quote(wanted) if wanted else '""'
    # A declared version is a floor; without one, any working installation is fine.
    version_satisfied = (
        f'[ -n "$launchforge_have" ] && launchforge_ge "$launchforge_cmp" {need}' if wanted
        else '[ -n "$launchforge_have" ]'
    )
    # A runtime is not usable merely because its executable exists: Node needs
    # npm, for example. Keep this check in both the idempotent and post-install
    # branches so a rerun repairs a missing package manager before dependencies.
    satisfied = f'{{ {version_satisfied}; }} && {{ {spec.verify}; }}'
    requirement = f"{label} {wanted}" if wanted else label
    if wanted:
        failure = (
            f'"This project declares {requirement}, but the server reports \'$launchforge_have\' after '
            f'provisioning. LaunchForge will not build against an incompatible runtime. Install '
            f'{requirement} on the server, or deploy this project with the Docker strategy."'
        )
    else:
        failure = (
            f'"{label} is still not available after provisioning, so the build would fail. '
            f'{spec.install_hint.capitalize()} on the server and retry."'
        )

    return (
        f"{_comparable_function(runtime_id)}"
        f'launchforge_have=$({probe}); '
        f'launchforge_cmp=$(launchforge_comparable "$launchforge_have"); '
        f'if {satisfied}; then '
        f'  echo "runtime present: {label} $launchforge_have (needed {requirement})"; '
        f'else '
        f'  echo "provisioning runtime: {requirement} (server has \'${{launchforge_have:-none}}\')"; '
        f'  {{ {install} ; }}; '
        f'  launchforge_have=$({probe}); '
        f'  launchforge_cmp=$(launchforge_comparable "$launchforge_have"); '
        f'fi; '
        f'if {satisfied}; then '
        f'  echo "verified runtime: {label} $launchforge_have"; '
        f'  launchforge_report {quote(runtime_id)} "$launchforge_have"; '
        f'else '
        f'  echo {failure} >&2; exit 1; '
        f'fi'
    )


def provision_command(runtime_set: RuntimeSet) -> str:
    """The full INSTALL_RUNTIME body for every runtime this project needs."""
    provisionable = [r for r in runtime_set.runtimes if r.spec.needs_provisioning]
    if not provisionable:
        return ""
    parts = [SHELL_HELPERS.strip()]
    parts.extend(f"{{ {provision_runtime(runtime)} ; }}" for runtime in provisionable)
    return "\n".join(parts)


def parse_reported_versions(output: str) -> dict[str, str]:
    """Lift ``LAUNCHFORGE_RUNTIME_VERSION <id>=<version>`` markers out of step output."""
    versions: dict[str, str] = {}
    for line in (output or "").splitlines():
        stripped = line.strip()
        if not stripped.startswith(VERSION_MARKER):
            continue
        payload = stripped[len(VERSION_MARKER):].strip()
        runtime_id, _, version = payload.partition("=")
        runtime_id, version = runtime_id.strip(), version.strip()
        if runtime_id and version:
            versions[runtime_id] = version
    return versions


def describe_versions(versions: dict[str, str]) -> str:
    """A one-line summary of the versions a run actually provisioned."""
    return ", ".join(f"{name} {value}" for name, value in sorted(versions.items())) or ""


# ── Runtime selection for later steps ──────────────────────────────────────

def runtime_env_prelude(runtime_set: RuntimeSet) -> str:
    """Shell that puts the provisioned runtimes on ``PATH`` for later steps.

    A versioned JDK installs alongside the distribution's default one and a Go
    tarball installs outside ``PATH`` entirely, so the dependency install and the
    build have to select them explicitly. Without this, provisioning JDK 21 would
    succeed and the build would still run under the older default ``javac``.
    """
    parts: list[str] = []
    java = runtime_set.get("java") or runtime_set.get("kotlin") or runtime_set.get("scala")
    if java is not None and java.version:
        version = java.version
        parts.append(
            'if ! java -version 2>&1 | sed -n 1p | grep -qE '
            f'\'"(1\\.)?{version}[.\\"_]\'; then '
            f'for launchforge_jvm in /usr/lib/jvm/*{version}* /usr/lib/jvm/java-{version}* '
            f'/usr/lib/jvm/java-1.{version}* /usr/lib/jvm/jdk-{version}*; do '
            'if [ -x "$launchforge_jvm/bin/javac" ]; then JAVA_HOME="$launchforge_jvm"; '
            'export JAVA_HOME; PATH="$JAVA_HOME/bin:$PATH"; export PATH; break; fi; '
            'done; fi'
        )
    if runtime_set.has("go"):
        parts.append(
            'if [ -x /usr/local/go/bin/go ]; then PATH="/usr/local/go/bin:$PATH"; export PATH; fi'
        )
    if runtime_set.has("go"):
        # Go 1.21+ fetches the exact toolchain go.mod names; leave that enabled.
        parts.append('GOTOOLCHAIN="${GOTOOLCHAIN:-auto}"; export GOTOOLCHAIN')
    return "; ".join(parts)


def python_interpreter(runtime_set: RuntimeSet) -> str:
    """The interpreter the dependency step should build its virtualenv with.

    A project declaring Python 3.11 must not get a 3.9 virtualenv because
    ``python3`` still points at the distribution default. The versioned binary is
    preferred when it exists, and ``python3`` is the fallback.
    """
    python = runtime_set.get("python")
    version = python.version if python is not None else ""
    if not version:
        return "python3"
    # Resolved on the server: the versioned interpreter may legitimately be
    # absent when the system python3 already satisfied the declared version.
    return f'"$(command -v python{version} >/dev/null 2>&1 && echo python{version} || echo python3)"'


def declared_versions(runtime_set: RuntimeSet) -> dict[str, str]:
    """What the repository declared, per runtime, for the stage result contract."""
    return {r.id: r.version for r in runtime_set.runtimes if r.version}


def required_upgrade_hint(runtime: ResolvedRuntime, detected: str) -> str:
    """The remedy shown when a server cannot be brought to the declared version."""
    return (
        f"This project declares {runtime.label}, but the server reports "
        f"{detected or 'no installation'}. LaunchForge provisions {runtime.spec.label} from the "
        "distribution's packages"
        + (" and from the vendor's own distribution" if get_settings().runtime_provision_vendor_sources else "")
        + ". Install a compatible version on the server, or deploy this project with the "
        "Docker strategy instead."
    )


def provisionable_ids() -> Iterable[str]:
    """Runtimes this module can install a specific version of."""
    return tuple(_INSTALLERS)
