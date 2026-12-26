"""Mixed-runtime deployment verification.

Covers the failure where a polyglot detection arrived as one runtime string
("java 21, node.js"), matched no installer, silently skipped both the runtime and
the dependency step, and then let the build fail with exit 127 on a toolchain
that was never installed.

Runs entirely against a fake SSH session; no server is contacted.
Run with: python tests/test_mixed_runtime.py
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.capability_scanner import build_checks
from app.deployment_artifacts import TemplateContext, _template_dockerfile
from app.deployment_models import DeploymentStrategy
from app.deployment_planner import build_deployment_plan
from app.deployment_resources import assign_resources
from app.execution_models import CheckOutcome, StepOutcome
from app.project_validation import validate_project
from app.runtime_matrix import (
    is_unsafe_start_command, launcher_script, normalize_runtimes,
)
from app.step_runner import Skip, StepContext, _COMMANDS, run_plan

PASSED, FAILED = [], []


def check(name: str, condition: bool, detail: str = "") -> None:
    (PASSED if condition else FAILED).append(f"{name}{f' — {detail}' if detail else ''}")


class FakeSession:
    """Records commands and answers from a scripted table."""

    def __init__(self, responses=None, default=(0, "")):
        self.user = "root"
        self.host_key_fingerprint = "ssh-ed25519 SHA256:fake"
        self.needs_sudo = False
        self.commands: list[str] = []
        self._responses = responses or {}
        self._default = default

    def run(self, command, timeout=60, privileged=True):
        from app.execution_transport import CommandResult

        self.commands.append(command)
        for marker, (code, out) in self._responses.items():
            if marker in command:
                return CommandResult(exit_code=code, stdout=out)
        return CommandResult(exit_code=self._default[0], stdout=self._default[1])

    def run_detached(self, command, timeout, work_dir, tag, poll_seconds=3.0, privileged=True, **_kwargs):
        return self.run(command, timeout, privileged)

    def makedirs(self, path):
        pass

    def upload(self, data, remote_path, mode=0o644):
        return len(data)

    def close(self):
        pass


# ── Fixtures ───────────────────────────────────────────────────────────────

# The reported repository: a Spring Boot module in backend/, a Vite app in frontend/.
TASKFLOW_DETECTION = {
    "runtime": "java 21, node.js", "framework": "Spring Boot", "language": "Java",
    "package_manager": "maven",
    "build_cmd": "mvn -B package && npm --prefix frontend ci && npm --prefix frontend run build",
    "start_cmd": "java -jar backend/target/taskflow-0.0.1-SNAPSHOT.jar & npm run preview --prefix frontend",
    "port": 8080, "services": [], "env_vars_required": [], "confidence": 0.6,
}
TASKFLOW_INVENTORY = [
    "backend/pom.xml", "backend/mvnw", "backend/src/main/java/App.java",
    "frontend/package.json", "frontend/package-lock.json", "frontend/vite.config.ts", "README.md",
]

JAVA_DETECTION = {
    "runtime": "java 21", "framework": "Spring Boot", "language": "Java",
    "package_manager": "maven", "build_cmd": None, "start_cmd": None, "port": 8080,
}
NODE_DETECTION = {
    "runtime": "Node.js", "framework": "Next.js", "language": "TypeScript",
    "package_manager": "npm", "build_cmd": "npm run build", "start_cmd": "npm run start", "port": 3000,
}
PYTHON_DETECTION = {
    "runtime": "Python", "framework": "FastAPI", "language": "Python",
    "package_manager": "pip", "build_cmd": None, "start_cmd": "uvicorn app.main:app --host 0.0.0.0",
    "port": 8000,
}
PHP_DETECTION = {
    "runtime": "PHP", "framework": "Laravel", "language": "PHP",
    "package_manager": "composer", "build_cmd": None, "start_cmd": None, "port": 8000,
}
STATIC_DETECTION = {
    "runtime": "static", "framework": "Static HTML", "language": "HTML",
    "package_manager": "unknown", "build_cmd": None, "start_cmd": None, "port": 8080,
}

GOOD_FACTS = {
    "arch": "x86_64", "ram_mb": "2048", "disk_free_mb": "40000", "cpu_cores": "2",
    "disk_target": "/opt", "release_writable": "yes",
    "python3": "3.11.2", "pip3": "pip 23.0", "venv": "present", "ca_certs": "present", "node": "20.11.0", "npm": "10.2.4",
    "java": "21.0.2", "mvn": "3.9.6", "go": "1.22", "php": "8.3.2", "composer": "2.7",
    "git": "2.39", "systemd": "present", "curl": "present", "tar": "present",
    "pkg": "apt", "listening": "22,80", "gpu": "",
}


def _plan(detection: dict, inventory=(), strategy: str = "native") -> dict:
    plan = build_deployment_plan(
        repository_url="https://github.com/acme/taskflow", detection=detection,
        commit_sha="a" * 40, inventory=list(inventory), requested_strategy=strategy,
    )
    return plan.model_dump(mode="json")


def _ctx(detection: dict, inventory=()) -> StepContext:
    return StepContext(_plan(detection, inventory), {"total_files": 10, "artifact_files": 3, "commit_sha": "a" * 40})


def _command(detection: dict, step_id: str, inventory=()) -> str:
    """The command a step resolves to, or "" when the step skips.

    A skip returns "" rather than None so that a regression to the old
    silent-skip behaviour fails every assertion in a section cleanly, instead of
    aborting the section on the first TypeError.
    """
    try:
        return _COMMANDS[step_id](_ctx(detection, inventory))
    except Skip:
        return ""


def _unit(plan: dict) -> str:
    for artifact in plan.get("artifacts") or []:
        if artifact.get("kind") == "SYSTEMD_SERVICE":
            return artifact.get("content") or ""
    return ""


def _exec_start(plan: dict) -> str:
    for line in _unit(plan).splitlines():
        if line.startswith("ExecStart="):
            return line
    return ""


# ── 1. Java 21 ─────────────────────────────────────────────────────────────
def test_java21():
    runtimes = normalize_runtimes(JAVA_DETECTION)
    check("java 21 resolves to one runtime", runtimes.ids == ["java"], str(runtimes.ids))
    check("java 21 keeps its version", runtimes.primary.version == "21", runtimes.primary.version)
    check("java is the primary runtime", runtimes.primary.id == "java")
    check("java has no build-only runtimes", runtimes.build_only == [])

    keys = {c.key for c in build_checks(_plan(JAVA_DETECTION), GOOD_FACTS)}
    check("java plan checks the java runtime", "runtime_java" in keys, str(sorted(keys)))

    install = _command(JAVA_DETECTION, "INSTALL_RUNTIME")
    check("java runtime is installed", "default-jdk" in install, install[:120])
    check("java runtime is verified", install.count("java -version") >= 2, install[:200])
    check("java install is idempotent", "runtime present: Java" in install and "launchforge_have=$" in install)

    deps = _command(JAVA_DETECTION, "INSTALL_DEPENDENCIES")
    check("java deps prefer the committed wrapper", "./mvnw" in deps, deps[:160])
    check("java deps fall back to mvn", "command -v mvn" in deps)
    check("java deps handle gradle too", "./gradlew" in deps and "build.gradle" in deps)
    check("java deps are not skipped", bool(deps))

    verify = _command(JAVA_DETECTION, "VERIFY_BUILD_ARTIFACT")
    check("java verifies a build artifact via find", "find" in verify, verify[:140])
    check("java artifact search covers target dirs", "target" in verify)
    check("java artifact search skips sources jars", "-sources" in verify)

    plan = _plan(JAVA_DETECTION)
    check("java unit starts via the generated launcher", "deploy/start.sh" in _exec_start(plan), _exec_start(plan))
    check("java unit hardcodes no jar name", ".jar" not in _exec_start(plan), _exec_start(plan))

    # The unit is installed from the path the plan actually wrote it to. The plan
    # names it per application (deploy/<slug>.service), so a step that looked for
    # a fixed deploy/app.service could never find it on a real server.
    unit_artifact = next(a["path"] for a in plan["artifacts"] if a["kind"] == "SYSTEMD_SERVICE")
    unit_step = _command(JAVA_DETECTION, "INSTALL_SERVICE_UNIT")
    check("the unit is named per application", unit_artifact != "deploy/app.service", unit_artifact)
    check("the unit install looks for the path the plan wrote",
          unit_artifact in unit_step, f"{unit_artifact} not in the command")
    check("the unit install keeps the legacy name as a fallback",
          "deploy/app.service" in unit_step, unit_step[:200])
    check("the launcher is written before the unit is installed",
          unit_step.index("start.sh") < unit_step.index("/etc/systemd/system"), unit_step[:200])

    session = FakeSession(default=(0, "ok"))
    report = run_plan(session, plan, {"total_files": 9, "artifact_files": 3, "commit_sha": "a" * 40})
    check("java plan runs to completion", report.outcome is CheckOutcome.PASS, report.error)
    skipped = [s.step_id for s in report.steps if s.outcome is StepOutcome.SKIPPED
               and "no installer" in (s.note or "").lower()]
    check("no java step skips for a missing installer", not skipped, str(skipped))


# ── 2. Node.js ─────────────────────────────────────────────────────────────
def test_nodejs():
    runtimes = normalize_runtimes(NODE_DETECTION)
    check("node resolves to one runtime", runtimes.ids == ["node.js"], str(runtimes.ids))
    check("node is its own primary", runtimes.primary.id == "node.js")

    install = _command(NODE_DETECTION, "INSTALL_RUNTIME")
    check("node runtime is installed", "nodejs npm" in install, install[:120])
    check("node verifies node", install.count("node --version") >= 2)
    check("node verifies npm", install.count("npm --version") >= 2)

    deps = _command(NODE_DETECTION, "INSTALL_DEPENDENCIES")
    # Existing single-runtime behaviour: a production install at the release root.
    check("node keeps its production install", "npm ci --omit=dev" in deps, deps[:160])
    check("node honours yarn.lock", "yarn.lock" in deps)
    check("node honours pnpm-lock.yaml", "pnpm-lock.yaml" in deps)
    check("single-runtime node stays at the release root", "for d in . */" not in deps, deps[:160])

    check("node has no compiled artifact to verify",
          not _command(NODE_DETECTION, "VERIFY_BUILD_ARTIFACT"))

    plan = _plan(NODE_DETECTION)
    check("node unit keeps its direct ExecStart", "/usr/bin/env" in _exec_start(plan), _exec_start(plan))
    check("node unit uses no launcher", "start.sh" not in _exec_start(plan), _exec_start(plan))
    check("node plan has no artifact-verify step",
          "VERIFY_BUILD_ARTIFACT" not in [s["id"] for s in plan["steps"]])

    report = run_plan(FakeSession(default=(0, "ok")), plan, {"total_files": 9, "commit_sha": "a" * 40})
    check("node plan runs to completion", report.outcome is CheckOutcome.PASS, report.error)


# ── 3. Java 21 + Node.js ───────────────────────────────────────────────────
def test_java_plus_node():
    runtimes = normalize_runtimes(TASKFLOW_DETECTION)
    check("composite is never one identifier", runtimes.ids == ["java", "node.js"], str(runtimes.ids))
    check("composite keeps the java version", runtimes.get("java").version == "21")
    check("the backend serves the application", runtimes.primary.id == "java", runtimes.primary.id)
    check("the frontend is build-only", [r.id for r in runtimes.build_only] == ["node.js"])

    checks = build_checks(_plan(TASKFLOW_DETECTION, TASKFLOW_INVENTORY), GOOD_FACTS)
    keys = {c.key for c in checks}
    check("both runtimes are checked", {"runtime_java", "runtime_node"} <= keys, str(sorted(keys)))
    check("no composite identifier is checked",
          not any("java 21, node.js" in c.required for c in checks))

    install = _command(TASKFLOW_DETECTION, "INSTALL_RUNTIME", TASKFLOW_INVENTORY)
    check("both runtimes are provisioned", "default-jdk" in install and "nodejs npm" in install)
    check("both runtimes are verified", "java -version" in install and "node --version" in install)
    check("runtime install is never skipped", bool(install))

    deps = _command(TASKFLOW_DETECTION, "INSTALL_DEPENDENCIES", TASKFLOW_INVENTORY)
    check("java deps run independently", "./mvnw" in deps, deps[:120])
    check("node deps run independently", "npm ci" in deps, deps[:200])
    check("the frontend module is discovered", "package.json" in deps and "for d in . */" in deps)
    # A build-only frontend needs devDependencies: vite and tsc live there.
    check("build-only node installs dev dependencies", "npm ci --no-audit" in deps, deps[-200:])
    check("build-only node is not a production-only install",
          "npm ci --omit=dev" not in deps, deps[-200:])

    build = _command(TASKFLOW_DETECTION, "BUILD_APPLICATION", TASKFLOW_INVENTORY)
    check("the detected build command still runs", "mvn -B package" in build, build[:120])

    verify = _command(TASKFLOW_DETECTION, "VERIFY_BUILD_ARTIFACT", TASKFLOW_INVENTORY)
    check("the backend artifact is verified via find", "find" in verify, verify[:140])

    plan = _plan(TASKFLOW_DETECTION, TASKFLOW_INVENTORY)
    ids = [s["id"] for s in plan["steps"]]
    check("composite plan builds", "BUILD_APPLICATION" in ids)
    check("composite plan verifies the artifact", "VERIFY_BUILD_ARTIFACT" in ids)

    session = FakeSession(default=(0, "ok"))
    report = run_plan(session, plan, {"total_files": 12, "artifact_files": 3, "commit_sha": "a" * 40})
    check("composite plan runs to completion", report.outcome is CheckOutcome.PASS, report.error)
    by_id = {s.step_id: s for s in report.steps}
    for step_id in ("INSTALL_RUNTIME", "INSTALL_DEPENDENCIES", "BUILD_APPLICATION", "VERIFY_BUILD_ARTIFACT"):
        check(f"{step_id} actually ran", by_id[step_id].outcome is StepOutcome.SUCCEEDED,
              f"{by_id[step_id].outcome.value}: {by_id[step_id].note}")

    # The whole point: the build must never run on an unprovisioned toolchain.
    order = [s.step_id for s in report.steps]
    check("runtime is provisioned before dependencies",
          order.index("INSTALL_RUNTIME") < order.index("INSTALL_DEPENDENCIES"))
    check("dependencies are installed before the build",
          order.index("INSTALL_DEPENDENCIES") < order.index("BUILD_APPLICATION"))
    check("the artifact is validated before the unit is installed",
          order.index("VERIFY_BUILD_ARTIFACT") < order.index("INSTALL_SERVICE_UNIT"))

    # Both stacks are validated, not just the first one.
    validation = validate_project(FakeSession(default=(0, "")), plan)
    vkeys = {c.key for c in validation.checks}
    check("the node side is validated too", "node_manifest" in vkeys, str(sorted(vkeys)))


# ── 4. Missing runtime ─────────────────────────────────────────────────────
def test_missing_runtime():
    # The reported server state: node present, java absent. Java is installable,
    # so this must NOT block - the runtime step provisions it.
    facts = {**GOOD_FACTS, "java": "", "mvn": ""}
    checks = build_checks(_plan(TASKFLOW_DETECTION, TASKFLOW_INVENTORY), facts)
    java = next(c for c in checks if c.key == "runtime_java")
    check("a missing but installable runtime does not block", java.outcome is CheckOutcome.PASS, java.detected)
    check("the missing runtime is reported as provisioned", "provisioned" in java.detected, java.detected)
    check("nothing else blocks", not [c.key for c in checks if c.outcome is CheckOutcome.FAIL],
          str([c.key for c in checks if c.outcome is CheckOutcome.FAIL]))

    # And the runtime step must genuinely install it rather than skip.
    install = _command(TASKFLOW_DETECTION, "INSTALL_RUNTIME", TASKFLOW_INVENTORY)
    check("the missing runtime is installed, not skipped", "default-jdk" in install)
    check("the missing runtime is verified after install",
          "is still not available after provisioning" in install)

    # A runtime that is absent AND has no installer must block before any write.
    php = build_checks(_plan(PHP_DETECTION), {**GOOD_FACTS, "php": "", "composer": ""})
    blocked = [c for c in php if c.outcome is CheckOutcome.FAIL]
    check("an absent uninstallable runtime blocks", any(c.key == "runtime_php" for c in blocked),
          str([c.key for c in blocked]))
    check("the block carries a remedy", all(c.remedy for c in blocked))
    check("the remedy offers docker as the alternative",
          any("Docker strategy" in c.remedy for c in blocked))

    # An outdated runtime blocks: code compiled for 21 cannot run on 17.
    old = build_checks(_plan(JAVA_DETECTION), {**GOOD_FACTS, "java": "17.0.9"})
    stale = [c for c in old if c.outcome is CheckOutcome.FAIL]
    check("too old a runtime blocks", any(c.key == "runtime_java" for c in stale), str([c.key for c in stale]))
    check("the version block names the requirement",
          any("21" in c.required for c in stale), str([c.required for c in stale]))


# ── 5. Unsupported runtime ─────────────────────────────────────────────────
def test_unsupported_runtime():
    detection = {**JAVA_DETECTION, "runtime": "cobol", "language": "COBOL", "framework": "unknown"}
    runtimes = normalize_runtimes(detection)
    check("an unknown runtime resolves to nothing", runtimes.ids == [], str(runtimes.ids))
    check("an unknown runtime is reported", runtimes.unsupported == ["cobol"], str(runtimes.unsupported))

    blocked = [c for c in build_checks(_plan(detection), GOOD_FACTS) if c.outcome is CheckOutcome.FAIL]
    check("an unsupported runtime blocks the run", bool(blocked), str([c.key for c in blocked]))
    check("the unsupported runtime is named", any("cobol" in c.detected for c in blocked))
    check("the block explains the alternative", any("Docker strategy" in c.remedy for c in blocked))

    # Defence in depth: even reached directly, the runtime step refuses.
    install = _command(detection, "INSTALL_RUNTIME")
    check("the runtime step refuses rather than skipping", bool(install), "it skipped")
    check("the refusal is a failure", "exit 1" in install, install[:160])
    check("the refusal names the runtime", "cobol" in install, install[:160])
    check("the refusal says the build was not attempted",
          "stopped before the build" in install, install[:200])

    # A real session returning non-zero must stop the run before the build.
    plan = _plan(detection)
    session = FakeSession(default=(0, "ok"), responses={
        "No runtime installer or verification exists": (1, "no installer"),
    })
    report = run_plan(session, plan, {"total_files": 5, "commit_sha": "a" * 40})
    check("the run fails at the runtime step", report.outcome is CheckOutcome.FAIL, report.outcome.value)
    check("the failing step is the runtime step", report.failed_step_id == "INSTALL_RUNTIME",
          report.failed_step_id)
    reached = {s.step_id for s in report.steps}
    check("the build is never attempted", "BUILD_APPLICATION" not in reached, str(reached))
    check("the service is never started", "START_SERVICE" not in reached, str(reached))


# ── 6. Missing build artifact ──────────────────────────────────────────────
def test_missing_build_artifact():
    plan = _plan(TASKFLOW_DETECTION, TASKFLOW_INVENTORY)
    session = FakeSession(default=(0, "ok"), responses={
        "build artifact verified": (1, "The build completed but produced no runnable Java 21 artifact"),
    })
    report = run_plan(session, plan, {"total_files": 12, "commit_sha": "a" * 40})
    check("a missing artifact fails the run", report.outcome is CheckOutcome.FAIL, report.outcome.value)
    check("the artifact check is the failing step", report.failed_step_id == "VERIFY_BUILD_ARTIFACT",
          report.failed_step_id)

    reached = {s.step_id for s in report.steps}
    check("no unit is installed without an artifact", "INSTALL_SERVICE_UNIT" not in reached, str(reached))
    check("no service is started without an artifact", "START_SERVICE" not in reached, str(reached))
    check("the release is not activated", "ACTIVATE_RELEASE" not in reached, str(reached))

    by_id = {s.step_id for s in report.steps}
    check("the build itself still ran", "BUILD_APPLICATION" in by_id, str(by_id))
    check("the failure is actionable", "artifact" in report.error.lower(), report.error)

    # An empty artifact is refused as well as an absent one.
    verify = _command(TASKFLOW_DETECTION, "VERIFY_BUILD_ARTIFACT", TASKFLOW_INVENTORY)
    check("an empty artifact is refused", '! -s "$artifact"' in verify, verify[-200:])


# ── 7. Invalid start command ───────────────────────────────────────────────
def test_invalid_start_command():
    bad = TASKFLOW_DETECTION["start_cmd"]
    reason = is_unsafe_start_command(bad)
    check("the reported start command is refused", bool(reason), "it was accepted")
    check("the refusal explains the backgrounding", "&" in reason and "supervise" in reason, reason)

    check("a hardcoded versioned jar is refused",
          bool(is_unsafe_start_command("java -jar target/app-0.0.1-SNAPSHOT.jar")))
    check("a dev server is refused", bool(is_unsafe_start_command("npm run preview --prefix frontend")))
    # Ordinary commands must still pass untouched.
    for good in ("node server.js", "npm run start", "uvicorn app.main:app --host 0.0.0.0",
                 "java -jar app.jar", "./app", "npm run build && node dist/main.js"):
        check(f"'{good}' is still accepted", not is_unsafe_start_command(good), is_unsafe_start_command(good))

    plan = _plan(TASKFLOW_DETECTION, TASKFLOW_INVENTORY)
    unit = _unit(plan)
    check("the unit never carries the refused command", "npm run preview" not in unit)
    check("the unit never hardcodes the jar name", "taskflow-0.0.1-SNAPSHOT.jar" not in unit)
    check("the unit never backgrounds a process", " & " not in unit, _exec_start(plan))
    check("the unit starts through the launcher", "deploy/start.sh" in _exec_start(plan), _exec_start(plan))

    procfile = next((a.get("content") or "" for a in plan["artifacts"] if a.get("kind") == "PROCFILE"), "")
    check("the Procfile never carries the refused command", "npm run preview" not in procfile, procfile)
    check("the Procfile never hardcodes the jar", "0.0.1-SNAPSHOT" not in procfile, procfile)

    # An interpreted primary runtime has no launcher, so sanitisation is the only
    # defence for its unit. It must still refuse a backgrounded command.
    node_bad = {**NODE_DETECTION, "start_cmd": "node server.js & npm run preview"}
    node_plan = _plan(node_bad)
    check("an unsafe node start command is refused too",
          "npm run preview" not in _unit(node_plan), _exec_start(node_plan))
    check("the node runtime default replaces it",
          "node server.js" in _exec_start(node_plan), _exec_start(node_plan))
    check("the replacement backgrounds nothing", " & " not in _exec_start(node_plan), _exec_start(node_plan))

    check("the plan warns that the command was replaced",
          any("was not used" in w for w in plan["warnings"]), str(plan["warnings"]))

    # The launcher resolves the artifact at start time, so java only runs once a
    # real jar exists.
    script = launcher_script(normalize_runtimes(TASKFLOW_DETECTION))
    check("a launcher is generated", bool(script))
    check("the launcher discovers the jar via find", "find" in script, script)
    check("the launcher refuses to start without one", "exit 1" in script)
    check("the launcher execs java only after resolving", script.index("artifact=") < script.index("exec java"))
    check("the launcher hardcodes no filename", "SNAPSHOT" not in script)

    # Validation reports the refusal instead of resolving a binary that is unused.
    report = validate_project(FakeSession(default=(0, "")), plan)
    start_check = next((c for c in report.checks if c.key == "start_cmd"), None)
    check("validation reports the refused command", start_check is not None
          and "refused" in start_check.detail, getattr(start_check, "detail", "missing"))
    check("a refused command does not block validation",
          start_check is not None and start_check.outcome is not CheckOutcome.FAIL)


# ── 8. Single-runtime regressions ──────────────────────────────────────────
def test_single_runtime_paths_unchanged():
    expected = {
        "python": (PYTHON_DETECTION, "python:3.12-slim", 8000),
        "node.js": (NODE_DETECTION, "node:20-alpine", 3000),
        "java": (JAVA_DETECTION, "eclipse-temurin", 8080),
        "php": (PHP_DETECTION, "php:8.3-cli", 8000),
        "static": (STATIC_DETECTION, "nginx:1.27-alpine", 8080),
    }
    for runtime_id, (detection, image, port) in expected.items():
        runtimes = normalize_runtimes(detection)
        check(f"{runtime_id} still resolves to itself", runtimes.ids == [runtime_id], str(runtimes.ids))

        resources = assign_resources(
            repository_url="https://github.com/acme/demo", detection=detection,
            strategy=DeploymentStrategy.DOCKER, commit_sha="b" * 40,
        )
        check(f"{runtime_id} keeps its default port", resources.app_port == port, str(resources.app_port))

        ctx = TemplateContext(detection, resources, DeploymentStrategy.DOCKER)
        dockerfile = _template_dockerfile(ctx) or ""
        check(f"{runtime_id} keeps its Dockerfile template", image in dockerfile, dockerfile[:90])

        plan = _plan(detection)
        check(f"{runtime_id} still deploys natively",
              plan["strategy"]["strategy"] == "NATIVE", plan["strategy"]["strategy"])
        report = run_plan(FakeSession(default=(0, "ok")), plan, {"total_files": 5, "commit_sha": "b" * 40})
        check(f"{runtime_id} plan runs to completion", report.outcome is CheckOutcome.PASS, report.error)

    # Only a compiled runtime switched to the launcher; everything else is byte-identical.
    for runtime_id, (detection, _, _) in expected.items():
        exec_start = _exec_start(_plan(detection))
        if runtime_id == "java":
            check("java uses the launcher", "start.sh" in exec_start, exec_start)
        else:
            check(f"{runtime_id} keeps /usr/bin/env ExecStart", "/usr/bin/env" in exec_start, exec_start)

    # PHP and static need no runtime provisioning changes.
    check("static needs no runtime install", not _command(STATIC_DETECTION, "INSTALL_RUNTIME"))
    php_install = _command(PHP_DETECTION, "INSTALL_RUNTIME")
    check("php is verified rather than installed", "php --version" in php_install, php_install[:120])
    check("php is not force-installed", "launchforge_try_install php" not in php_install)


def main() -> int:
    test_java21()
    test_nodejs()
    test_java_plus_node()
    test_missing_runtime()
    test_unsupported_runtime()
    test_missing_build_artifact()
    test_invalid_start_command()
    test_single_runtime_paths_unchanged()

    print(f"\n{len(PASSED)} passed, {len(FAILED)} failed\n")
    if FAILED:
        print("FAILURES")
        for line in FAILED:
            print(f"  FAIL: {line}")
        return 1
    print("All mixed-runtime checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
