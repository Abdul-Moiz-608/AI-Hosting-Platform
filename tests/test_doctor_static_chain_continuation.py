"""Regression: REPAIR_STATIC_ROOT failed once, deployment ended.

User screenshot (2026-12-28 after 9c8e340): correct wrong-root headline,
Doctor tried ONLY REPAIR_STATIC_ROOT FAILED. Cause: fallback chain was
gated on detection flags; repair failure output was not surfaced; root
search only checked top-level dist/build/out/public/.
"""
import os
import subprocess

from app.command_policy import (
    _build_static_output, _repair_static_root, _static_root_finder_shell,
    classify_failure)
from app.doctor_loop import Evidence, rank_hypotheses
from app.doctor_tools import build_step_diagnostics

# Detection deliberately empty: chain must not depend on staticish flags.
PLAN = {
    "detection": {},
    "resources": {"service_name": "launchforge-x", "app_slug": "x",
                  "release_directory": "/opt/launchforge/x/releases/abc",
                  "host_port": 30908, "health_check_path": "/"},
}
TEXT = "LAUNCHFORGE_HEALTH_NO_ROUTE=1\nCaddy serving static files on :30908\n"


def test_chain_continues_without_detection_flags():
    ids = [h.diagnosis.remediation_id
           for h in rank_hypotheses(Evidence("VERIFY_HEALTH", TEXT), PLAN)]
    assert ids[0] == "REPAIR_STATIC_ROOT"
    for expected in ("SERVE_STATIC_FALLBACK", "BUILD_STATIC_OUTPUT",
                     "REINSTALL_SERVICE_UNIT", "RESTART_OWNED_SERVICE"):
        assert expected in ids, ids


def test_static_root_not_found_classified_any_step():
    diag = classify_failure(
        "START_SERVICE",
        "LAUNCHFORGE_STATIC_ROOT_NOT_FOUND: no index.html anywhere", PLAN)
    assert diag.remediation_id == "REPAIR_STATIC_ROOT"


def _run_finder(release):
    cmd = _static_root_finder_shell(str(release)) + 'echo "ROOT=$root_rel INDEX=$index_name"'
    return subprocess.run(["bash", "-c", cmd], capture_output=True, text=True)


def test_finder_variants(tmp_path):
    for rel in ("dist", "build", "out", "public", ".", "apps/web/dist"):
        release = tmp_path / rel.replace("/", "_").replace(".", "root")
        root = release / rel
        (root / "assets").mkdir(parents=True)
        (root / "index.html").write_text("<html>ok</html>")
        result = _run_finder(release)
        assert result.returncode == 0, (rel, result.stdout, result.stderr)
        assert f"ROOT={rel}" in result.stdout, (rel, result.stdout)


def test_finder_case_variant_and_permissions(tmp_path):
    release = tmp_path / "rel"
    root = release / "dist"
    root.mkdir(parents=True)
    (root / "Index.html").write_text("<html>ok</html>")
    os.chmod(release, 0o750)
    os.chmod(root, 0o700)
    result = _run_finder(release)
    assert result.returncode == 0, result.stderr
    assert "INDEX=Index.html" in result.stdout
    assert (root / "index.html").exists()  # symlink for python fallback
    assert os.stat(root).st_mode & 0o005 == 0o005


def test_finder_absent_reports_candidates_and_tree(tmp_path):
    release = tmp_path / "rel"
    (release / "src").mkdir(parents=True)
    (release / "src" / "main.jsx").write_text("x")
    result = _run_finder(release)
    assert result.returncode == 1
    assert "LAUNCHFORGE_STATIC_ROOT_NOT_FOUND" in result.stderr
    assert "main.jsx" in result.stderr  # tree evidence


def test_build_static_output_produces_index(tmp_path):
    release = tmp_path / "rel"
    release.mkdir()
    (release / "package.json").write_text(
        '{"scripts":{"build":"mkdir -p dist && echo ok > dist/index.html"}}')
    cmd = _build_static_output({"release": str(release)}, {})
    result = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True)
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert (release / "dist" / "index.html").exists()
    assert "LAUNCHFORGE_FIX_VERIFIED" in result.stdout


def test_repair_failure_detail_in_diagnostics():
    tried = [{"remediation_id": "REPAIR_STATIC_ROOT", "result": "FAILED",
              "detail": "candidate: dist/index.html\n"
                        "LAUNCHFORGE_STATIC_SERVE_FAILED: last HTTP 404"}]
    diag = build_step_diagnostics(PLAN, "VERIFY_HEALTH", TEXT, {}, tried)
    joined = "\n".join(diag["root_cause_lines"])
    assert "REPAIR_STATIC_ROOT failed:" in joined
    assert "LAUNCHFORGE_STATIC_SERVE_FAILED" in joined


def test_repair_shell_valid():
    cmd = _repair_static_root(
        {"service": "launchforge-x", "release": "/tmp/rel", "port": 30908}, {})
    assert subprocess.run(["bash", "-n"], input=cmd.encode()).returncode == 0
    assert "maxdepth 6" in cmd and "iname" in cmd


def test_chain_advances_after_failed_repair_to_live():
    """Injected REPAIR_STATIC_ROOT failure -> SERVE_STATIC_FALLBACK -> 200."""
    from app.execution_transport import CommandResult
    from app.step_runner import run_plan

    class Session:
        user = "root"
        host_key_fingerprint = "SHA256:test"

        def __init__(self):
            self.fixes = []
            self.live = False

        def run(self, command, timeout=60, privileged=True):
            if "auto-discovering" in command:  # VERIFY_HEALTH
                if self.live:
                    return CommandResult(exit_code=0, stdout="healthy")
                return CommandResult(
                    exit_code=1,
                    stdout="LAUNCHFORGE_HEALTH_NO_ROUTE=1\n"
                           "Caddy serving static files on :30908")
            if "launchforge-static.Caddyfile" in command:  # REPAIR_STATIC_ROOT
                self.fixes.append("REPAIR_STATIC_ROOT")
                return CommandResult(
                    exit_code=1,
                    stderr="LAUNCHFORGE_STATIC_SERVE_FAILED: last HTTP 404")
            if "http.server" in command:  # SERVE_STATIC_FALLBACK
                self.fixes.append("SERVE_STATIC_FALLBACK")
                self.live = True
                return CommandResult(
                    exit_code=0, stdout="LAUNCHFORGE_FIX_VERIFIED static-fallback")
            if "journalctl" in command:
                return CommandResult(
                    exit_code=0, stdout="Caddy serving static files on :30908")
            return CommandResult(exit_code=0, stdout="")

        def run_detached(self, command, timeout, **kwargs):
            return self.run(command, timeout)

        def close(self):
            pass

    plan = {**PLAN, "strategy": {"strategy": "NATIVE"}, "artifacts": [],
            "steps": [{"id": "VERIFY_HEALTH", "title": "Verify application health",
                       "timeout_seconds": 60, "risk": "HIGH"}]}
    session = Session()
    events = []
    report = run_plan(session, plan,
                      on_event=lambda k, s, d: events.append((k, s, d)))
    assert session.fixes == ["REPAIR_STATIC_ROOT", "SERVE_STATIC_FALLBACK"]
    assert report.steps[0].outcome.value in {"SUCCEEDED", "SUCCESS", "PASSED"} or \
        "succeed" in str(report.steps[0].outcome).lower()
