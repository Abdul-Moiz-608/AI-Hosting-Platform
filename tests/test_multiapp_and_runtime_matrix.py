"""Multi-app deployment isolation + runtime matrix verification.

Covers the 12 required test scenarios:
 1. Two different projects create different systemd services
 2. Deploying project B does not modify project A
 3. Port collision is detected
 4. Docker projects remain isolated
 5. Requested runtime version mismatch blocks deployment
 6. Java/Kotlin/Scala detection
 7. Node/Bun/Deno remain separate
 8. npm is represented as a package manager
 9. React/Django not falsely classified as static
10. Ambiguous vs unsupported detection
11. Runtime-version parsing examples
12. Deterministic artifact discovery

Run with: python tests/test_multiapp_and_runtime_matrix.py
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.capability_scanner import build_checks
from app.deployment_artifacts import TemplateContext, _template_dockerfile
from app.deployment_models import DeploymentStrategy
from app.deployment_planner import build_deployment_plan
from app.deployment_resources import assign_resources, repository_slug
from app.execution_models import CheckOutcome
from app.runtime_matrix import (
    ResolvedRuntime, RuntimeSet, _canonical, artifact_discovery_snippet,
    detection_confidence, is_false_static, launcher_script, normalize_runtimes,
    RUNTIME_SPECS,
)
from app.runtime_provisioning import (
    parse_reported_versions, provision_command, provision_runtime, VERSION_MARKER,
)
from app.step_runner import Skip, StepContext, _COMMANDS, _builder_for, run_plan

PASSED: list[str] = []
FAILED: list[str] = []


def check(name: str, condition: bool, detail: str = "") -> None:
    (PASSED if condition else FAILED).append(f"{name}{f' -- {detail}' if detail else ''}")


class FakeSession:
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


def _plan(detection, inventory=(), strategy="native", url=None):
    plan = build_deployment_plan(
        repository_url=url or "https://github.com/acme/project-a",
        detection=detection, commit_sha="a" * 40, inventory=list(inventory),
        requested_strategy=strategy,
    )
    return plan.model_dump(mode="json")


def _ctx(detection, inventory=(), url=None, strategy="native"):
    return StepContext(
        _plan(detection, inventory, url=url, strategy=strategy),
        {"total_files": 10, "artifact_files": 3, "commit_sha": "a" * 40},
    )


def _command(detection, step_id, inventory=(), url=None, strategy="native"):
    try:
        builder = _builder_for(step_id, strategy.upper())
        if builder is None:
            return ""
        return builder(_ctx(detection, inventory, url=url, strategy=strategy))
    except Skip:
        return ""


# ── Detection fixtures ───────────────────────────────────────────────────

JAVA_DETECTION = {
    "runtime": "java 21", "framework": "Spring Boot", "language": "Java",
    "package_manager": "maven", "build_cmd": None, "start_cmd": None, "port": 8080,
}

PYTHON_DETECTION = {
    "runtime": "Python", "framework": "FastAPI", "language": "Python",
    "package_manager": "pip", "build_cmd": None, "start_cmd": None, "port": 8000,
}

KOTLIN_DETECTION = {
    "runtime": "kotlin", "framework": "Spring Boot", "language": "Kotlin",
    "package_manager": "gradle", "build_cmd": None, "start_cmd": None, "port": 8080,
}

SCALA_DETECTION = {
    "runtime": "scala", "framework": "Play", "language": "Scala",
    "package_manager": "sbt", "build_cmd": None, "start_cmd": None, "port": 9000,
}

NODE_DETECTION = {
    "runtime": "Node.js", "framework": "Next.js", "language": "TypeScript",
    "package_manager": "npm", "build_cmd": "npm run build", "start_cmd": None, "port": 3000,
}

BUN_DETECTION = {
    "runtime": "bun", "framework": "Hono", "language": "TypeScript",
    "package_manager": "bun", "build_cmd": None, "start_cmd": "bun run start", "port": 3000,
}

DENO_DETECTION = {
    "runtime": "deno", "framework": "Fresh", "language": "TypeScript",
    "package_manager": "deno", "build_cmd": None, "start_cmd": "deno run main.ts", "port": 8000,
}

REACT_HTML_DETECTION = {
    "runtime": "static", "framework": "React", "language": "JavaScript",
    "package_manager": "npm", "build_cmd": "npm run build", "start_cmd": None, "port": 3000,
}

DJANGO_HTML_DETECTION = {
    "runtime": "static", "framework": "Django", "language": "Python",
    "package_manager": "pip", "build_cmd": None, "start_cmd": None, "port": 8000,
}

GOOD_FACTS = {
    "arch": "x86_64", "ram_mb": "2048", "disk_free_mb": "40000", "cpu_cores": "2",
    "disk_target": "/opt", "release_writable": "yes",
    "python3": "3.11.2", "pip3": "pip 23.0", "venv": "present", "ca_certs": "present", "node": "20.11.0", "npm": "10.2.4",
    "java": "21.0.2", "mvn": "3.9.6", "go": "1.22", "php": "8.3.2", "composer": "2.7",
    "git": "2.39", "systemd": "present", "curl": "present", "tar": "present",
    "pkg": "apt", "listening": "22,80", "gpu": "",
    "docker": "Docker version 27.0", "docker_running": "27.0", "compose": "2.29",
}


# ══════════════════════════════════════════════════════════════════════════
# 1. Two different projects create different systemd services
# ══════════════════════════════════════════════════════════════════════════

def test_different_projects_different_services():
    plan_a = _plan(JAVA_DETECTION, url="https://github.com/acme/project-alpha")
    plan_b = _plan(PYTHON_DETECTION, url="https://github.com/acme/project-beta")

    svc_a = plan_a["resources"]["service_name"]
    svc_b = plan_b["resources"]["service_name"]
    check("project A has a service name", bool(svc_a))
    check("project B has a service name", bool(svc_b))
    check("service names are different", svc_a != svc_b, f"{svc_a} vs {svc_b}")
    check("service names follow launchforge- prefix", svc_a.startswith("launchforge-") and svc_b.startswith("launchforge-"),
          f"{svc_a}, {svc_b}")

    unit_a = f"/etc/systemd/system/{svc_a}.service"
    unit_b = f"/etc/systemd/system/{svc_b}.service"
    check("unit paths are different", unit_a != unit_b)

    # Each project has its own release directory.
    check("release directories are different",
          plan_a["resources"]["release_directory"] != plan_b["resources"]["release_directory"])

    # Each project has its own deployment path.
    check("deployment paths are different",
          plan_a["resources"]["deployment_path"] != plan_b["resources"]["deployment_path"])

    # Container names are different.
    check("container names are different",
          plan_a["resources"]["container_name"] != plan_b["resources"]["container_name"])


# ══════════════════════════════════════════════════════════════════════════
# 2. Deploying project B does not modify project A
# ══════════════════════════════════════════════════════════════════════════

def test_deploy_b_does_not_modify_a():
    plan_a = _plan(JAVA_DETECTION, url="https://github.com/acme/project-alpha")
    plan_b = _plan(PYTHON_DETECTION, url="https://github.com/acme/project-beta")

    svc_a = plan_a["resources"]["service_name"]
    svc_b = plan_b["resources"]["service_name"]

    # The commands for project B must never reference project A's service.
    session = FakeSession(default=(0, "ok"))
    report_b = run_plan(session, plan_b, {"total_files": 5, "commit_sha": "b" * 40})

    for step in report_b.steps:
        if step.command:
            check(f"B's {step.step_id} does not reference A's service",
                  svc_a not in step.command,
                  f"{svc_a} found in B's {step.step_id}")

    # The systemd operations for project B target only project B's service.
    start_cmd = _command(PYTHON_DETECTION, "START_SERVICE", url="https://github.com/acme/project-beta")
    check("B's start targets only B's service", svc_b in start_cmd, start_cmd[:120])
    check("B's start does not touch A's service", svc_a not in start_cmd, start_cmd[:120])

    unit_cmd = _command(PYTHON_DETECTION, "INSTALL_SERVICE_UNIT", url="https://github.com/acme/project-beta")
    check("B's unit install targets only B", svc_a not in unit_cmd, unit_cmd[:120])


# ══════════════════════════════════════════════════════════════════════════
# 3. Port collision is detected
# ══════════════════════════════════════════════════════════════════════════

def test_port_collision_detected():
    plan = _plan(JAVA_DETECTION, url="https://github.com/acme/project-alpha")
    host_port = plan["resources"]["host_port"]
    check("plan assigns a host port", isinstance(host_port, int) and host_port > 0)

    # The capability scanner detects an occupied port.
    occupied_facts = {**GOOD_FACTS, "listening": f"22,80,{host_port}"}
    checks = build_checks(plan, occupied_facts)
    port_check = next((c for c in checks if c.key == "port_app"), None)
    check("port collision is detected", port_check is not None and port_check.outcome is CheckOutcome.FAIL,
          getattr(port_check, "detected", "missing"))

    # The step runner checks port availability at runtime too.
    provision_cmd = _command(JAVA_DETECTION, "PROVISION_RESOURCES")
    check("provision step checks port binding",
          "grep -qE" in provision_cmd or "port" in provision_cmd.lower(),
          provision_cmd[:200])

    # When the port is free, the check passes.
    free_facts = {**GOOD_FACTS, "listening": "22,80"}
    free_checks = build_checks(plan, free_facts)
    free_port = next((c for c in free_checks if c.key == "port_app"), None)
    check("free port passes the check", free_port is not None and free_port.outcome is CheckOutcome.PASS)


# ══════════════════════════════════════════════════════════════════════════
# 4. Docker projects remain isolated
# ══════════════════════════════════════════════════════════════════════════

def test_docker_projects_isolated():
    plan_a = _plan(JAVA_DETECTION, strategy="docker", url="https://github.com/acme/docker-alpha")
    plan_b = _plan(PYTHON_DETECTION, strategy="docker", url="https://github.com/acme/docker-beta")

    # Container names are different.
    check("docker containers have different names",
          plan_a["resources"]["container_name"] != plan_b["resources"]["container_name"])

    # Image names are different.
    check("docker images have different names",
          plan_a["resources"]["image_name"] != plan_b["resources"]["image_name"])

    # Networks include project-specific network.
    nets_a = plan_a["resources"]["networks"]
    nets_b = plan_b["resources"]["networks"]
    check("docker networks are project-specific",
          any("docker-alpha" in n for n in nets_a) or any("docker-alpha" in str(nets_a)),
          str(nets_a))

    # The compose project name (slug) isolates compose projects.
    check("compose projects use different slugs",
          plan_a["resources"]["app_slug"] != plan_b["resources"]["app_slug"])

    # Docker start commands reference only their own container.
    start_a = _command(JAVA_DETECTION, "START_SERVICE", url="https://github.com/acme/docker-alpha", strategy="docker")
    start_b = _command(PYTHON_DETECTION, "START_SERVICE", url="https://github.com/acme/docker-beta", strategy="docker")
    container_a = plan_a["resources"]["container_name"]
    container_b = plan_b["resources"]["container_name"]
    check("Docker A start uses A's container", container_a in start_a, start_a[:120])
    check("Docker B start uses B's container", container_b in start_b, start_b[:120])
    check("Docker A start does not use B's container", container_b not in start_a)
    check("Docker B start does not use A's container", container_a not in start_b)


# ══════════════════════════════════════════════════════════════════════════
# 5. Requested runtime version mismatch blocks deployment
# ══════════════════════════════════════════════════════════════════════════

def test_version_mismatch_blocks():
    # Java 21 requested, Java 17 installed -> should block.
    old_java_facts = {**GOOD_FACTS, "java": "17.0.9"}
    checks = build_checks(_plan(JAVA_DETECTION), old_java_facts)
    java_check = next((c for c in checks if c.key == "runtime_java"), None)
    check("old java blocks the run", java_check is not None and java_check.outcome is CheckOutcome.FAIL,
          getattr(java_check, "detected", "missing"))
    check("block names the requirement", "21" in (java_check.required if java_check else ""),
          getattr(java_check, "required", "missing"))

    # The provisioning step also blocks at runtime.
    install_cmd = provision_runtime(ResolvedRuntime(
        spec=next(s for s in RUNTIME_SPECS if s.id == "java"), version="21"))
    check("provisioning blocks on version mismatch",
          "is still not available after provisioning" in install_cmd or
          "will not build against" in install_cmd,
          install_cmd[:200])

    # Python 3.11 requested, Python 3.9 installed -> should block.
    py39 = {
        "runtime": "Python 3.11", "framework": "FastAPI", "language": "Python",
        "package_manager": "pip", "build_cmd": None, "start_cmd": None, "port": 8000,
    }
    old_py_facts = {**GOOD_FACTS, "python3": "3.9.2"}
    py_checks = build_checks(_plan(py39), old_py_facts)
    py_check = next((c for c in py_checks if c.key == "runtime_python3"), None)
    check("old python blocks", py_check is not None and py_check.outcome is CheckOutcome.FAIL,
          getattr(py_check, "detected", "missing"))


# ══════════════════════════════════════════════════════════════════════════
# 6. Java/Kotlin/Scala detection
# ══════════════════════════════════════════════════════════════════════════

def test_java_kotlin_scala_detection():
    # Java resolves to java runtime.
    java_rts = normalize_runtimes(JAVA_DETECTION)
    check("java 21 resolves to java", java_rts.ids == ["java"], str(java_rts.ids))
    check("java keeps version 21", java_rts.primary.version == "21")

    # Kotlin resolves to kotlin runtime (NOT java).
    kotlin_rts = normalize_runtimes(KOTLIN_DETECTION)
    check("kotlin resolves to kotlin", "kotlin" in kotlin_rts.ids, str(kotlin_rts.ids))
    check("kotlin is NOT aliased to java", "java" not in kotlin_rts.ids, str(kotlin_rts.ids))
    check("kotlin's primary is kotlin", kotlin_rts.primary.id == "kotlin")

    # Scala resolves to scala runtime (NOT java).
    scala_rts = normalize_runtimes(SCALA_DETECTION)
    check("scala resolves to scala", "scala" in scala_rts.ids, str(scala_rts.ids))
    check("scala is NOT aliased to java", "java" not in scala_rts.ids, str(scala_rts.ids))
    check("scala's primary is scala", scala_rts.primary.id == "scala")

    # Kotlin + Java composite shows JVM ecosystem.
    kotlin_java = {"runtime": "kotlin, java 21", "framework": "Spring Boot", "language": "Kotlin"}
    kj_rts = normalize_runtimes(kotlin_java)
    check("kotlin+java composite has both", "kotlin" in kj_rts.ids and "java" in kj_rts.ids,
          str(kj_rts.ids))
    check("kotlin+java describes JVM ecosystem",
          "Kotlin" in kj_rts.describe() and "Java" in kj_rts.describe(),
          kj_rts.describe())

    # Scala + Java composite shows JVM ecosystem.
    scala_java = {"runtime": "scala, java 21", "framework": "Play", "language": "Scala"}
    sj_rts = normalize_runtimes(scala_java)
    check("scala+java composite has both", "scala" in sj_rts.ids and "java" in sj_rts.ids,
          str(sj_rts.ids))

    # Kotlin uses Java's installer and probe.
    check("kotlin has java probe keys",
          next(s for s in RUNTIME_SPECS if s.id == "kotlin").probe_keys == ("java",))
    check("scala has java probe keys",
          next(s for s in RUNTIME_SPECS if s.id == "scala").probe_keys == ("java",))

    # Kotlin install uses Java's installer.
    install_kotlin = _command(KOTLIN_DETECTION, "INSTALL_RUNTIME")
    check("kotlin install provisions java", "openjdk" in install_kotlin or "default-jdk" in install_kotlin,
          install_kotlin[:150])


# ══════════════════════════════════════════════════════════════════════════
# 7. Node/Bun/Deno remain separate
# ══════════════════════════════════════════════════════════════════════════

def test_node_bun_deno_separate():
    node_rts = normalize_runtimes(NODE_DETECTION)
    check("node resolves to node.js", node_rts.ids == ["node.js"], str(node_rts.ids))
    check("node is NOT bun or deno",
          "bun" not in node_rts.ids and "deno" not in node_rts.ids)

    bun_rts = normalize_runtimes(BUN_DETECTION)
    check("bun resolves to bun", bun_rts.ids == ["bun"], str(bun_rts.ids))
    check("bun is NOT node.js", "node.js" not in bun_rts.ids, str(bun_rts.ids))
    check("bun is NOT deno", "deno" not in bun_rts.ids)

    deno_rts = normalize_runtimes(DENO_DETECTION)
    check("deno resolves to deno", deno_rts.ids == ["deno"], str(deno_rts.ids))
    check("deno is NOT node.js", "node.js" not in deno_rts.ids, str(deno_rts.ids))
    check("deno is NOT bun", "bun" not in deno_rts.ids)

    # Bun and Deno do NOT silently replace each other.
    bun_deno = {"runtime": "bun, deno", "framework": "Hono", "language": "TypeScript"}
    bd_rts = normalize_runtimes(bun_deno)
    check("bun+deno composite has both", "bun" in bd_rts.ids and "deno" in bd_rts.ids,
          str(bd_rts.ids))

    # Bun has its own install/probe.
    check("bun has its own probe",
          next(s for s in RUNTIME_SPECS if s.id == "bun").probe_keys == ("bun",))
    check("deno has its own probe",
          next(s for s in RUNTIME_SPECS if s.id == "deno").probe_keys == ("deno",))


# ══════════════════════════════════════════════════════════════════════════
# 8. npm is represented as a package manager
# ══════════════════════════════════════════════════════════════════════════

def test_npm_is_package_manager():
    # npm is NOT a runtime; it's a package manager for node.js.
    npm_rts = normalize_runtimes({"runtime": "npm", "framework": "Express", "language": "JavaScript"})
    check("npm resolves to node.js", npm_rts.ids == ["node.js"], str(npm_rts.ids))
    check("npm is not a separate runtime", len(npm_rts.ids) == 1)

    # Detection with package_manager=npm keeps node.js as runtime.
    detection = {**NODE_DETECTION, "package_manager": "npm"}
    rts = normalize_runtimes(detection)
    check("npm package manager keeps node.js runtime", rts.ids == ["node.js"])

    # The capability scanner checks npm availability.
    checks = build_checks(_plan(detection), GOOD_FACTS)
    pkg_keys = {c.key for c in checks if "pkgmgr" in c.key}
    check("npm package manager is checked", any("npm" in k for k in pkg_keys), str(pkg_keys))


# ══════════════════════════════════════════════════════════════════════════
# 9. React/Django not falsely classified as static
# ══════════════════════════════════════════════════════════════════════════

def test_no_false_static():
    check("React+HTML with build is false static", is_false_static(REACT_HTML_DETECTION))
    check("Django+HTML is false static", is_false_static(DJANGO_HTML_DETECTION))

    # A genuine static site (no framework, no build, no package manager).
    real_static = {
        "runtime": "static", "framework": "unknown", "language": "HTML",
        "package_manager": "unknown", "build_cmd": None, "start_cmd": None, "port": 8080,
        "services": [],
    }
    check("genuine static is not false static", not is_false_static(real_static))

    # React with build command should be detected as native, not static.
    react_plan = _plan(REACT_HTML_DETECTION)
    check("React project deploys natively (not static)",
          react_plan["strategy"]["strategy"] == "NATIVE",
          react_plan["strategy"]["strategy"])

    # Django with templates should be detected as native, not static.
    django_plan = _plan(DJANGO_HTML_DETECTION)
    check("Django project deploys natively (not static)",
          django_plan["strategy"]["strategy"] == "NATIVE",
          django_plan["strategy"]["strategy"])

    # The _is_native function catches false static.
    from app.deployment_strategy import _is_native
    check("_is_native catches React false static", _is_native(REACT_HTML_DETECTION))
    check("_is_native catches Django false static", _is_native(DJANGO_HTML_DETECTION))


# ══════════════════════════════════════════════════════════════════════════
# 10. Ambiguous vs unsupported detection
# ══════════════════════════════════════════════════════════════════════════

def test_detection_confidence():
    # Recognized: clear runtime + framework + build command.
    check("java+spring is recognized",
          detection_confidence(JAVA_DETECTION) == "recognized")

    # Recognized: runtime + package manager.
    check("python+fastapi is recognized",
          detection_confidence(PYTHON_DETECTION) == "recognized")

    # Ambiguous: only language, no framework, no build command.
    ambiguous = {"runtime": "", "framework": "unknown", "language": "Python",
                 "package_manager": "", "build_cmd": None}
    check("language-only is ambiguous",
          detection_confidence(ambiguous) == "ambiguous")

    # Unsupported: unknown runtime with no signals.
    unsupported = {"runtime": "cobol", "framework": "unknown", "language": "COBOL",
                   "package_manager": "", "build_cmd": None}
    check("cobol is unsupported",
          detection_confidence(unsupported) == "unsupported")

    # Recognized: even with unknown framework, a known runtime + build is recognized.
    recognized_weak = {"runtime": "java 21", "framework": "unknown", "language": "Java",
                       "package_manager": "maven", "build_cmd": "mvn package"}
    check("java with unknown framework but build is recognized",
          detection_confidence(recognized_weak) == "recognized")


# ══════════════════════════════════════════════════════════════════════════
# 11. Runtime-version parsing
# ══════════════════════════════════════════════════════════════════════════

def test_version_parsing():
    cases = [
        # (input_runtime_string, expected_id, expected_version)
        ("Python 3.11", "python", "3.11"),
        ("python3", "python", ""),
        ("python3.11", "python", "3.11"),
        ("Node 20", "node.js", "20"),
        ("Node.js 20.11", "node.js", "20.11"),
        ("java 21", "java", "21"),
        ("OpenJDK 21", "java", "21"),
        (".NET 8", ".net", "8"),
        ("dotnet 8", ".net", "8"),
        ("Go 1.22", "go", "1.22"),
        ("golang 1.21", "go", "1.21"),
        ("kotlin", "kotlin", ""),
        ("Kotlin 1.9", "kotlin", "1.9"),
        ("scala", "scala", ""),
        ("Scala 2.13", "scala", "2.13"),
        ("bun", "bun", ""),
        ("Bun 1.0", "bun", "1.0"),
        ("deno", "deno", ""),
        ("Deno 1.40", "deno", "1.40"),
        ("rust", "rust", ""),
        ("Ruby 3.2", "ruby", "3.2"),
        ("PHP 8.3", "php", "8.3"),
        ("c#", ".net", ""),
        (".net 8", ".net", "8"),
    ]

    for runtime_str, expected_id, expected_version in cases:
        detection = {"runtime": runtime_str, "framework": "unknown", "language": "unknown"}
        rts = normalize_runtimes(detection)
        check(f"'{runtime_str}' resolves to {expected_id}",
              rts.ids == [expected_id],
              f"got {rts.ids}")
        if expected_version and rts.runtimes:
            check(f"'{runtime_str}' has version {expected_version}",
                  rts.runtimes[0].version == expected_version,
                  f"got '{rts.runtimes[0].version}'")


# ══════════════════════════════════════════════════════════════════════════
# 12. Deterministic artifact discovery
# ══════════════════════════════════════════════════════════════════════════

def test_deterministic_artifact_discovery():
    # Java artifact discovery uses find, not ls.
    java_snippet = artifact_discovery_snippet("java")
    check("java discovery uses find", "find" in java_snippet, java_snippet[:200])
    check("java discovery does NOT use ls", "ls " not in java_snippet, java_snippet[:200])
    check("java discovery filters -sources", "-sources" in java_snippet or "noise" in java_snippet.lower(),
          java_snippet[:200])
    check("java discovery sorts by time", "sort" in java_snippet, java_snippet[:200])
    check("java discovery assigns to variable", "artifact=" in java_snippet or "artifact=$" in java_snippet,
          java_snippet[:200])

    # .NET artifact discovery also uses find.
    dotnet_snippet = artifact_discovery_snippet(".net")
    check(".net discovery uses find", "find" in dotnet_snippet, dotnet_snippet[:200])

    # Non-compiled runtimes return no discovery snippet.
    check("python has no artifact discovery", artifact_discovery_snippet("python") == "")
    check("node.js has no artifact discovery", artifact_discovery_snippet("node.js") == "")
    check("static has no artifact discovery", artifact_discovery_snippet("static") == "")

    # The launcher script uses the discovery snippet for compiled runtimes.
    java_rts = normalize_runtimes(JAVA_DETECTION)
    launcher = launcher_script(java_rts)
    check("java launcher exists", launcher is not None)
    check("java launcher uses find", "find" in launcher, launcher[:300])
    check("java launcher has error handling", "exit 1" in launcher)

    # Non-compiled runtimes have no launcher.
    python_rts = normalize_runtimes(PYTHON_DETECTION)
    check("python has no launcher", launcher_script(python_rts) is None)

    node_rts = normalize_runtimes(NODE_DETECTION)
    check("node.js has no launcher", launcher_script(node_rts) is None)


# ══════════════════════════════════════════════════════════════════════════
# Runner
# ══════════════════════════════════════════════════════════════════════════

def main() -> int:
    test_different_projects_different_services()
    test_deploy_b_does_not_modify_a()
    test_port_collision_detected()
    test_docker_projects_isolated()
    test_version_mismatch_blocks()
    test_java_kotlin_scala_detection()
    test_node_bun_deno_separate()
    test_npm_is_package_manager()
    test_no_false_static()
    test_detection_confidence()
    test_version_parsing()
    test_deterministic_artifact_discovery()

    print(f"\n{len(PASSED)} passed, {len(FAILED)} failed\n")
    if FAILED:
        print("FAILURES")
        for line in FAILED:
            print(f"  FAIL: {line}")
        return 1
    print("All multi-app and runtime matrix checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
