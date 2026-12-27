"""Pre-execution plan consistency validation.

Catches the error class where a step assumes a filesystem path that no
earlier step creates. Real failure (user's Linode, 2026-12-26): the systemd
unit declared ``WorkingDirectory=/opt/launchforge/<app>/current``, but the
``current`` symlink is only created by ACTIVATE_RELEASE, which runs *after*
INSTALL_SERVICE_UNIT, START_SERVICE and VERIFY_HEALTH. On a first deployment
the unit install failed with LAUNCHFORGE_WORKDIR_MISSING; on a redeploy it
would have silently run the previous release.

This validator walks a generated plan before anything touches the server and
asserts ordering/path invariants:

* every step dependency appears earlier in the plan;
* native ordering: dependencies/build -> install unit -> generate env ->
  start -> health -> activate -> mark success;
* the systemd unit's WorkingDirectory and ExecStart reference the concrete
  release directory (created by transfer), never the ``current`` pointer
  that only exists after activation;
* EnvironmentFile points at the assigned env file (written before start)
  or is marked optional;
* unit User/Group fit the Linux 32-char username limit;
* resource paths are coherent (release under deployment_path/releases,
  current == deployment_path/current, env file outside the release).
"""
from __future__ import annotations

import posixpath
import re
from typing import Any

# Steps that must appear in this relative order when present (native flow;
# container strategies share the closing steps).
_ORDER = [
    "CHECK_SERVER", "CREATE_RELEASE", "SYNC_SOURCE", "GENERATE_ARTIFACTS",
    "VALIDATE_ARTIFACTS", "PROVISION_RESOURCES", "INSTALL_RUNTIME",
    "INSTALL_DEPENDENCIES", "BUILD_APPLICATION", "VERIFY_BUILD_ARTIFACT",
    "BUILD_IMAGE", "INSTALL_SERVICE_UNIT", "GENERATE_RUNTIME_ENV",
    "START_SERVICE", "VERIFY_HEALTH", "ATTACH_PROXY", "ACTIVATE_RELEASE",
    "MARK_SUCCESS",
]


def _unit_content(plan: dict[str, Any]) -> str:
    for artifact in plan.get("artifacts") or []:
        if isinstance(artifact, dict) and artifact.get("kind") == "SYSTEMD_SERVICE":
            return str(artifact.get("content") or "")
    return ""


def _directive(content: str, name: str) -> str:
    match = re.search(rf"^{re.escape(name)}=(.*)$", content, re.MULTILINE)
    return match.group(1).strip() if match else ""


def validate_plan_consistency(plan: dict[str, Any]) -> list[str]:
    """Return consistency errors for a plan dict; empty means consistent."""
    errors: list[str] = []
    steps = [s for s in (plan.get("steps") or []) if isinstance(s, dict)]
    step_ids = [str(s.get("id") or "") for s in steps]
    position = {step_id: index for index, step_id in enumerate(step_ids)}
    resources = plan.get("resources") or {}
    strategy = str(((plan.get("strategy") or {}).get("strategy")) or "").upper()

    for step in steps:
        for dependency in step.get("dependencies") or []:
            if dependency not in position:
                errors.append(
                    f"Step {step.get('id')} depends on {dependency}, which is not in the plan."
                )
            elif position[dependency] >= position[str(step.get("id"))]:
                errors.append(
                    f"Step {step.get('id')} depends on {dependency}, which does not run before it."
                )

    present = [step_id for step_id in _ORDER if step_id in position]
    for earlier, later in zip(present, present[1:]):
        if position[earlier] > position[later]:
            errors.append(f"Step {later} must run after {earlier}.")

    deployment_path = str(resources.get("deployment_path") or "").rstrip("/")
    release = str(resources.get("release_directory") or "").rstrip("/")
    current = str(resources.get("current_symlink") or "").rstrip("/")
    env_file = str(resources.get("env_file_path") or "")
    if deployment_path and release and not release.startswith(deployment_path + "/releases/"):
        errors.append(f"Release directory {release} is not under {deployment_path}/releases/.")
    if deployment_path and current and current != deployment_path + "/current":
        errors.append(f"Current symlink {current} is not {deployment_path}/current.")
    if release and env_file and env_file.startswith(release + "/"):
        errors.append("Environment file must live outside the release directory.")

    if strategy == "NATIVE":
        content = _unit_content(plan)
        if content:
            workdir = _directive(content, "WorkingDirectory")
            if workdir and current and (workdir == current or workdir.startswith(current + "/")):
                errors.append(
                    "Systemd WorkingDirectory references the 'current' pointer, which is only "
                    "created by ACTIVATE_RELEASE after the health check; it must reference the "
                    "concrete release directory so first deployments work and redeploys run the "
                    "new release."
                )
            elif workdir and release and workdir != release:
                errors.append(
                    f"Systemd WorkingDirectory {workdir} is not the release directory {release} "
                    "created by the transfer step."
                )
            exec_start = _directive(content, "ExecStart")
            if exec_start and current and (current + "/") in exec_start:
                errors.append(
                    "Systemd ExecStart references the 'current' pointer, which does not exist "
                    "until ACTIVATE_RELEASE; it must reference the concrete release directory."
                )
            # systemd substitutes $PORT/$HOST only as a whole word; embedded
            # forms (":$PORT", "0.0.0.0:$PORT", "--port=$PORT") reach the
            # app literally and it rejects its listen address. Catch at
            # planning; the step runner/Doctor also normalize on the server
            # so plans generated before this check self-heal on retry.
            embedded = re.search(
                r"(?:[^\s=]\$(PORT|HOST)\b|=\$(PORT|HOST)\b|\$(PORT|HOST)[^\sA-Za-z0-9_])",
                exec_start)
            if embedded:
                name = next(g for g in embedded.groups() if g)
                errors.append(
                    f"Systemd ExecStart contains an embedded unexpanded ${name} "
                    f"placeholder; systemd only substitutes ${name} as a whole word, "
                    f"so it must be written ${{{name}}}."
                )
            # A missing Environment=PORT is not a planning error: install/
            # start normalization pins it on the server. A *mismatched* one
            # is, because the app would bind a port health never probes.
            host_port = resources.get("host_port")
            env_port = re.search(r"(?m)^Environment=PORT=(\d+)\s*$", content)
            if isinstance(host_port, int) and host_port and env_port:
                if int(env_port.group(1)) != host_port:
                    errors.append(
                        f"Systemd Environment=PORT={env_port.group(1)} does not match "
                        f"the assigned host port {host_port} the health check probes."
                    )
            env_line = _directive(content, "EnvironmentFile")
            if env_line:
                optional = env_line.startswith("-")
                env_path = env_line.lstrip("-")
                if not optional and env_file and env_path != env_file:
                    errors.append(
                        f"Systemd EnvironmentFile {env_path} is not the assigned env file "
                        f"{env_file} written before startup."
                    )
                if "GENERATE_RUNTIME_ENV" in position and "START_SERVICE" in position \
                        and position["GENERATE_RUNTIME_ENV"] > position["START_SERVICE"]:
                    errors.append("Runtime environment must be generated before the service starts.")
            for name in ("User", "Group"):
                value = _directive(content, name)
                if value and len(value) > 32:
                    errors.append(
                        f"Systemd {name}={value} exceeds the Linux 32-character username limit."
                    )
    return errors
