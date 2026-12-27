"""Detached long-step supervision regressions (real local bash).

The install step used to die as "stopped without recording exit code
(killed/stalled), resumed 3 times" in ~40s: the probe only checked
``kill -0`` on the leader pid, so a leader that exited while its npm
child kept working read as vanished on the first probe, the resume
path group-killed the surviving child, and the relaunch burned the
next resume the same way. There was also no reattach: an SSH drop or
Doctor retry killed and restarted healthy work.

These tests pin the fix: process-group + CPU-tick probe, vanished only
after consecutive dead probes past a grace period, observer loss never
counts as death, launch-token reattach, CPU-aware stall detection, and
an exit sentinel that ``exit``/``exec`` inside the command cannot skip.
"""
import hashlib
import os
import shlex
import signal
import subprocess
import threading
import time

import pytest

from app.execution_transport import CommandResult, Session, TransportError

posix_only = pytest.mark.skipif(os.name != "posix", reason="detached steps are bash")


def _local_session() -> Session:
    """A Session whose SSH round trips are real local bash, same shape
    (``bash -lc 'set -o pipefail; ...'``) as the wire."""
    session = Session(host="127.0.0.1", port=2222, user="root", client=object())

    def local_run(command, timeout=60, privileged=True):
        started = time.monotonic()
        result = subprocess.run(
            ["bash", "-lc", f"set -o pipefail; {command}"],
            capture_output=True, text=True, timeout=timeout)
        return CommandResult(
            exit_code=result.returncode, stdout=result.stdout,
            stderr=result.stderr, command=command, started_at="now",
            duration_seconds=time.monotonic() - started)

    session.run = local_run
    return session


def _run(session, command, work_dir, tag, **kwargs):
    kwargs.setdefault("poll_seconds", 0.5)
    return session.run_detached(command, timeout=0, work_dir=str(work_dir),
                                tag=tag, **kwargs)


def _wait_for(path, needle=None, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists() and (needle is None or needle in path.read_text()):
            return True
        time.sleep(0.05)
    return False


def test_probe_output_parsing_is_backward_compatible():
    # v1 line: marker, state, size, alive.
    state, size, alive, payload, cpu, token = Session._parse_probe_output(
        "LAUNCHFORGE_STATE RUNNING 42 1\nhello\nworld", offset=0)
    assert (state, size, alive, cpu, token) == ("RUNNING", 42, True, 0, "-")
    assert payload == "hello\nworld"
    # v2 line adds cpu ticks and the launch token.
    state, size, alive, payload, cpu, token = Session._parse_probe_output(
        "LAUNCHFORGE_STATE 0 42 0 1234 abc123\nhello", offset=0)
    assert (state, size, alive, cpu, token) == ("0", 42, False, 1234, "abc123")
    assert payload == "hello"


@posix_only
def test_slow_command_with_output_completes_across_poll_cycles(tmp_path):
    progress = []
    result = _run(
        _local_session(),
        "for i in 1 2 3; do echo line-$i; sleep 1; done; echo slow-done",
        tmp_path, "slow", on_progress=progress.append, stall_seconds=10)
    assert result.ok and result.resumed == 0
    assert result.duration_seconds >= 2.8
    for line in ("line-1", "line-2", "line-3", "slow-done"):
        assert line in result.stdout
    assert "line-1" in "".join(progress)


@posix_only
def test_probe_reports_group_cpu_ticks_and_token(tmp_path):
    session = _local_session()
    command = "end=$((SECONDS+4)); while [ $SECONDS -lt $end ]; do :; done; echo busy-done"
    session._launch(command, str(tmp_path), "busy", True)
    try:
        time.sleep(0.7)
        _s, _size, alive1, _p, cpu1, token = session._probe(str(tmp_path), "busy", 0, True)
        time.sleep(0.8)
        _s, _size, alive2, _p, cpu2, _t = session._probe(str(tmp_path), "busy", 0, True)
        assert alive1 and alive2
        assert cpu2 > cpu1, (cpu1, cpu2)
        assert token == hashlib.sha256(command.encode()).hexdigest()
    finally:
        session.kill_detached(str(tmp_path), "busy", True)


@posix_only
def test_leader_killed_but_child_alive_is_not_vanished_or_killed(tmp_path):
    marker = shlex.quote(str(tmp_path / "ran-once"))
    command = (
        f"if [ -f {marker} ]; then echo second-run; "
        f"else touch {marker}; echo leader-started; "
        "(sleep 2; echo child-done) & wait; echo after-wait; fi"
    )
    session = _local_session()
    outcome = {}

    def observe():
        outcome["result"] = _run(
            session, command, tmp_path, "leader", resume_attempts=1,
            vanished_grace_seconds=0.5, vanished_dead_probes=2)

    thread = threading.Thread(target=observe)
    thread.start()
    log = tmp_path / ".launchforge-leader.log"
    assert _wait_for(log, "leader-started")
    pgid = int((tmp_path / ".launchforge-leader.pgid").read_text())
    os.kill(pgid, signal.SIGTERM)  # leader only; the child keeps working
    thread.join(timeout=20)
    assert not thread.is_alive()
    result = outcome["result"]
    # The child was neither declared vanished nor group-killed: its
    # output landed. Only after the whole group died (no sentinel,
    # because the leader that writes it was killed) did it resume.
    assert "child-done" in result.stdout
    assert "second-run" in result.stdout
    assert result.ok and result.resumed == 1


@posix_only
def test_reattach_to_running_work_instead_of_relaunching(tmp_path):
    marker = tmp_path / "count"
    command = (
        f"count=$(cat {shlex.quote(str(marker))} 2>/dev/null || echo 0); "
        f"count=$((count+1)); printf '%s' \"$count\" > {shlex.quote(str(marker))}; "
        "sleep 3; echo reattach-done"
    )
    first = {}

    def observe_first():
        first["result"] = _run(_local_session(), command, tmp_path, "install")

    thread = threading.Thread(target=observe_first)
    thread.start()
    assert _wait_for(marker, "1")
    # Observer restart (SSH drop / Doctor retry): a brand-new session,
    # same command/tag/workdir, must reattach, not kill + relaunch.
    second = _run(_local_session(), command, tmp_path, "install")
    thread.join(timeout=20)
    assert not thread.is_alive()
    assert first["result"].ok and second.ok
    assert marker.read_text() == "1", "command was relaunched instead of reattached"
    assert "reattached" in second.stdout
    assert "reattach-done" in second.stdout
    assert second.resumed == 0


@posix_only
def test_live_work_with_mismatched_token_is_killed_and_relaunched(tmp_path):
    session = _local_session()
    session._launch("sleep 30; echo a-done", str(tmp_path), "install", True)
    assert _wait_for(tmp_path / ".launchforge-install.pgid")
    time.sleep(0.3)
    result = _run(session, "echo b-done", tmp_path, "install")
    assert result.ok
    assert "b-done" in result.stdout and "a-done" not in result.stdout
    token = (tmp_path / ".launchforge-install.token").read_text()
    assert token == hashlib.sha256(b"echo b-done").hexdigest()


@posix_only
def test_probe_failures_are_observer_loss_not_death(tmp_path):
    marker = tmp_path / "count"
    command = (
        f"count=$(cat {shlex.quote(str(marker))} 2>/dev/null || echo 0); "
        f"count=$((count+1)); printf '%s' \"$count\" > {shlex.quote(str(marker))}; "
        "sleep 2; echo ssh-done"
    )
    session = _local_session()
    real_probe = session._probe
    calls = {"n": 0}

    def flaky_probe(work_dir, tag, offset, privileged):
        calls["n"] += 1
        # Call 1 is the pre-launch reattach probe; calls 2-3 are poll
        # probes whose SSH observer has dropped (run_resilient already
        # exhausted inside them).
        if calls["n"] in (2, 3):
            raise TransportError("ssh dropped")
        return real_probe(work_dir, tag, offset, privileged)

    session._probe = flaky_probe
    result = _run(session, command, tmp_path, "install", resume_attempts=0)
    assert result.ok and result.resumed == 0
    assert marker.read_text() == "1", "observer loss relaunched the work"
    assert "lost contact" in result.stdout
    assert "ssh-done" in result.stdout


@posix_only
def test_busy_but_quiet_command_is_not_stalled(tmp_path):
    result = _run(
        _local_session(),
        "end=$((SECONDS+3)); while [ $SECONDS -lt $end ]; do :; done; echo busy-done",
        tmp_path, "busy", stall_seconds=1, resume_attempts=0)
    assert result.ok and not result.stalled
    assert "busy-done" in result.stdout


@posix_only
def test_silent_idle_command_stalls_and_resumes_bounded(tmp_path):
    result = _run(
        _local_session(), "sleep 30", tmp_path, "idle",
        stall_seconds=1, resume_attempts=1)
    assert result.exit_code == 1 and result.stalled and result.resumed == 1
    assert "resume budget is exhausted" in result.stderr
    assert result.duration_seconds < 15


@posix_only
def test_vanished_needs_dead_probes_and_grace_period(tmp_path):
    # $$ is the outer leader even inside the command subshell; killing
    # it leaves no sentinel and a dead group almost immediately. The
    # step must still not be declared vanished before the grace period.
    result = _run(
        _local_session(), "kill -KILL $$", tmp_path, "gone",
        resume_attempts=0, vanished_grace_seconds=2.0, vanished_dead_probes=3)
    assert result.exit_code == 1 and result.resumed == 0
    assert "without recording an exit code" in result.stderr
    assert result.duration_seconds >= 1.9


@posix_only
def test_exit_inside_command_still_writes_sentinel(tmp_path):
    result = _run(_local_session(), "echo before-exit; exit 7", tmp_path, "exit7")
    assert result.exit_code == 7
    assert "before-exit" in result.stdout
    assert (tmp_path / ".launchforge-exit7.exit").read_text() == "7"


@posix_only
def test_pipefail_inside_subshell_propagates(tmp_path):
    result = _run(_local_session(), "false | true", tmp_path, "pipe")
    assert result.exit_code == 1


@posix_only
def test_heartbeat_exit_trap_fires_at_subshell_exit(tmp_path):
    marker = tmp_path / "heartbeat-fired"
    command = (
        f"( sleep 1; echo fired > {shlex.quote(str(marker))} ) & "
        "lf_hb=$!; trap 'kill $lf_hb 2>/dev/null || true' EXIT; echo main-done"
    )
    result = _run(_local_session(), command, tmp_path, "heartbeat")
    assert result.ok and "main-done" in result.stdout
    time.sleep(1.6)
    assert not marker.exists(), "heartbeat survived the command's EXIT trap"
