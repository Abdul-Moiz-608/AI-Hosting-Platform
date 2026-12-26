"""Detached-step launcher + Node/npm provisioning regressions (real E2E).

1. `A && B && setsid ... & echo` backgrounds the whole AND-list; its
   subshell holds the SSH stdout pipe until the detached work finishes,
   so any install step longer than the 60s launcher timeout failed and
   orphaned the still-running work. Only the setsid worker may be
   backgrounded, brace-grouped with all fds redirected.
2. Node provisioning must not downgrade a newer Node to the declared
   floor just to restore a missing npm.
3. A package.json without a lockfile still means npm is required.
"""
import os
import subprocess
import time

import pytest

from app.execution_transport import Session
from app.repository_analysis import analyze_rules
from app.runtime_provisioning import _node_install


class _FakeClient:
    pass


def _session():
    return Session(host="127.0.0.1", port=2222, user="root", client=_FakeClient())


def test_launcher_backgrounds_only_the_worker(monkeypatch):
    captured = {}

    def fake_run(command, timeout=60, privileged=True):
        captured["command"] = command
        from app.execution_transport import CommandResult
        return CommandResult(exit_code=0, stdout="started", command=command,
                             started_at="now")

    session = _session()
    monkeypatch.setattr(session, "run", fake_run)
    session._launch("sleep 1", "/tmp/work", "install_runtime", True)
    assert "{ setsid nohup bash -c" in captured["command"]
    assert "& } && echo started" in captured["command"]


@pytest.mark.skipif(os.name != "posix", reason="launcher is bash")
def test_launcher_returns_immediately_while_work_continues(tmp_path):
    session = _session()
    # Run the launcher through a real local bash with a pipe, exactly the
    # shape that used to block until the detached work finished.
    def local_run(command, timeout=60, privileged=True):
        from app.execution_transport import CommandResult
        started = time.monotonic()
        result = subprocess.run(["bash", "-lc", f"set -o pipefail; {command}"],
                                capture_output=True, text=True, timeout=timeout)
        return CommandResult(exit_code=result.returncode, stdout=result.stdout,
                             stderr=result.stderr, command=command,
                             started_at="now",
                             duration_seconds=time.monotonic() - started)

    session.run = local_run
    result = session._launch("sleep 5; echo done", str(tmp_path),
                             "install_runtime", True)
    assert result.ok
    assert result.duration_seconds < 4, result.duration_seconds
    # The detached worker is still running / finishes on its own.
    deadline = time.monotonic() + 10
    exit_file = tmp_path / ".launchforge-install_runtime.exit"
    while time.monotonic() < deadline and not exit_file.exists():
        time.sleep(0.2)
    assert exit_file.exists() and exit_file.read_text() == "0"


def test_node_install_never_downgrades_below_current_major():
    command = _node_install("18")
    assert "launchforge_node_want" in command
    assert "setup_${launchforge_node_want}.x" in command
    assert "setup_18.x" not in command


def test_package_json_without_lockfile_means_npm(tmp_path):
    (tmp_path / "package.json").write_text(
        '{"name":"x","scripts":{"start":"node server.js"}}')
    (tmp_path / "server.js").write_text("require('http').createServer().listen(3000)\n")
    detection, _ = analyze_rules(tmp_path)
    assert detection.package_manager == "npm"
