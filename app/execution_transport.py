"""Part E - SSH/SFTP transport for the execution phase.

The bootstrap flow already installed this platform's public key in the target
server's ``authorized_keys``; the matching private key is in the vault.  This
module is the only place that opens that session, and it deliberately offers a
narrow surface:

  * :meth:`Session.run`      - one bounded command, captured and redacted.
  * :meth:`Session.run_detached` - a long step that keeps running if SSH drops,
    streams its progress, and can be resumed or cancelled.
  * :meth:`Session.upload`   - SFTP write of one file.

It never composes a command from user input: callers pass fully-formed commands
from the fixed step library, and every dynamic value they interpolate is shell
quoted with :func:`quote`.

Two properties every command in this module inherits:

  * **pipefail everywhere.**  Both the outer login shell *and* the detached inner
    shell run under ``set -o pipefail``, so a failure in ``pip``, ``npm``,
    ``docker`` or ``go vet`` is never masked by a ``tail``/``head``/``grep`` that
    follows it in the pipeline.  The real exit code always propagates.
  * **no orphans.**  A detached step is started in its own session and its process
    group is recorded, so a step that is cancelled, stalled or abandoned is killed
    rather than left running on the user's server.
"""
from __future__ import annotations

import hashlib
import io
import logging
import posixpath
import shlex
import socket
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable

try:
    from .config import get_settings
    from .security import LocalVault
except ImportError:  # Supports the existing direct `python main.py` entrypoint.
    from config import get_settings
    from security import LocalVault

logger = logging.getLogger(__name__)

quote = shlex.quote

# Output kept per command *for storage*. Enough to diagnose a build failure
# without turning the audit log into a transcript of every compiler line. The
# full stream is captured first and truncated here, never truncated on the host
# by a pipeline that could mask the real exit code.
MAX_CAPTURED_CHARS = 20_000
# Hard ceiling on what one detached step may accumulate in memory while it
# streams. A runaway build log is bounded here rather than on the host.
MAX_STREAMED_CHARS = 4_000_000
# Marker the progress probe prints before the new log bytes.
_STATE_MARKER = "LAUNCHFORGE_STATE"
# A detached step is only declared vanished after this many consecutive
# probes find its whole process group dead *and* at least this long has
# passed since launch. One dead probe proves nothing: the pgid file may
# not exist yet, the leader may have exited while a child (npm, pip)
# still works, or the probe itself may have raced a transient error.
# Declaring vanished early used to group-kill that surviving child and
# relaunch from scratch, burning the resume budget in ~40s.
_VANISHED_DEAD_PROBES = 3
_VANISHED_GRACE_SECONDS = 15.0
# How many consecutive ultimately-failed probes (SSH observer loss) are
# waited out before giving up *observing*. The work is never killed for
# observer loss; a later retry reattaches to it via its launch token.
_OBSERVER_RETRIES = 8


class TransportError(RuntimeError):
    """Raised when the SSH session cannot be opened or verified."""


class HostKeyMismatch(TransportError):
    """Raised when the server presents a different host key than the trusted one.

    This is refused, not warned about: a changed host key means either the server
    was rebuilt or the connection is being intercepted, and neither is safe to
    deploy over without the operator confirming first.
    """

    def __init__(self, message: str, expected: str, actual: str):
        super().__init__(message)
        # Fingerprints are public values, safe to surface for comparison.
        self.expected = expected
        self.actual = actual


class CommandTimeout(RuntimeError):
    """Raised when a command exceeds the timeout its plan step declared."""


class CommandCancelled(RuntimeError):
    """Raised when a caller cancelled a step while it was running."""


@dataclass
class CommandResult:
    exit_code: int
    stdout: str = ""
    stderr: str = ""
    duration_seconds: float = 0.0
    detached: bool = False
    # ── Stage result contract (Part 7) ────────────────────────────────────
    # The exact command that produced this result, for the audit trail.
    command: str = ""
    started_at: str = ""
    # True when a caller cancelled the step; the remote process was killed.
    cancelled: bool = False
    # True when the step produced no output for longer than the stall budget.
    stalled: bool = False
    # How many times the step had to be resumed to reach this result.
    resumed: int = 0
    # Where the full log lives on the host, for a detached step.
    log_path: str = ""
    # None means the transport observed a normal exit status. Paramiko does not
    # expose a signal for every SSH channel, so we never infer one from a code.
    signal: int | None = None

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and not self.cancelled

    @property
    def output(self) -> str:
        """Combined output, newest information last, bounded for storage."""
        merged = "\n".join(part for part in (self.stdout.strip(), self.stderr.strip()) if part)
        return truncate_output(merged)


def truncate_output(text: str, limit: int = MAX_CAPTURED_CHARS) -> str:
    """Truncate at *display* time, keeping the head and the tail.

    Truncation happens here rather than in a remote pipeline, because piping a
    command into ``tail`` replaces its exit code with ``tail``'s and hides the
    failure the output was captured to explain.
    """
    if len(text) <= limit:
        return text
    head = text[: limit // 2]
    tail = text[-(limit // 2):]
    dropped = len(text) - limit
    return f"{head}\n… {dropped} characters truncated from the middle …\n{tail}"


@dataclass
class Session:
    """An opened SSH session to one registered server."""

    host: str
    port: int
    user: str
    client: object  # paramiko.SSHClient
    host_key_fingerprint: str = ""
    # True when the fingerprint was checked against a previously trusted value;
    # False on the first connection, which establishes that value.
    host_key_trusted: bool = False
    # True when the session user is not root and every privileged command has to
    # be prefixed. Resolved once at connect time.
    needs_sudo: bool = False
    sudo_available: bool = False
    # Re-opens the underlying SSH client after a dropped connection. Set by
    # :func:`connect`; it re-verifies the pinned host key exactly as the first
    # connection did, so resuming never lowers the security bar.
    reopen: Callable[[], object] | None = field(default=None, repr=False)
    _sftp: object | None = field(default=None, repr=False)

    # ── Commands ──────────────────────────────────────────────────────────

    def run(self, command: str, timeout: int = 60, privileged: bool = True) -> CommandResult:
        """Run one command to completion under a hard timeout."""
        full = self._wrap(command, privileged)
        started = time.monotonic()
        started_at = datetime.utcnow().isoformat()
        try:
            _, stdout, stderr = self.client.exec_command(full, timeout=timeout, get_pty=False)
            channel = stdout.channel
            channel.settimeout(timeout)
            out = stdout.read().decode("utf-8", errors="replace")
            err = stderr.read().decode("utf-8", errors="replace")
            code = channel.recv_exit_status()
        except socket.timeout as exc:
            raise CommandTimeout(f"The command exceeded its {timeout}s timeout.") from exc
        return CommandResult(
            exit_code=code, stdout=out, stderr=err, command=command, started_at=started_at,
            duration_seconds=round(time.monotonic() - started, 2),
        )

    def run_resilient(self, command: str, timeout: int = 60, privileged: bool = True,
                      attempts: int = 3) -> CommandResult:
        """Run one command, re-opening the SSH connection if it has dropped.

        Used by the progress probe of a long step: the work itself survives a
        dropped connection because it is detached, so losing the *observer* must
        not fail the deployment.
        """
        last: Exception | None = None
        for attempt in range(1, max(1, attempts) + 1):
            try:
                return self.run(command, timeout=timeout, privileged=privileged)
            except Exception as exc:  # Timeout, dropped channel, closed transport, EOF.
                last = exc
                if attempt >= max(1, attempts):
                    break
                logger.info("SSH probe failed (%s); re-opening the session", exc)
                if not self._reopen():
                    time.sleep(min(5.0, 1.5 * attempt))
        raise TransportError(
            f"The SSH connection to {self.host} could not be re-established: {last}"
        )

    def _reopen(self) -> bool:
        """Replace the underlying client after a drop. Returns True on success."""
        if self.reopen is None:
            return False
        try:
            if self._sftp is not None:
                try:
                    self._sftp.close()
                except Exception:
                    logger.debug("SFTP channel already closed")
                self._sftp = None
            try:
                self.client.close()
            except Exception:
                logger.debug("SSH client already closed")
            self.client = self.reopen()
            logger.info("Re-opened the SSH session to %s as %s", self.host, self.user)
            return True
        except Exception:
            logger.warning("Could not re-open the SSH session to %s", self.host)
            return False

    # ── Detached execution ────────────────────────────────────────────────

    def _paths(self, work_dir: str, tag: str) -> tuple[str, str, str, str]:
        return (
            posixpath.join(work_dir, f".launchforge-{tag}.log"),
            posixpath.join(work_dir, f".launchforge-{tag}.exit"),
            posixpath.join(work_dir, f".launchforge-{tag}.pgid"),
            posixpath.join(work_dir, f".launchforge-{tag}.token"),
        )

    @staticmethod
    def _launch_token(command: str) -> str:
        """Identity of one detached command, for reattach matching."""
        return hashlib.sha256(command.encode("utf-8")).hexdigest()

    def _launch(self, command: str, work_dir: str, tag: str, privileged: bool) -> CommandResult:
        """Start the detached worker, clearing any previous run's sentinels.

        ``set -o pipefail`` is applied *inside* the detached shell as well as the
        outer one. Without it the long steps - dependency install, image build,
        application build - would be the only commands in the platform whose
        pipeline failures were silently discarded, which is exactly where a
        masked failure does the most damage.

        The command itself runs in a subshell, so an ``exit`` (or ``exec``)
        inside it cannot skip the exit sentinel: the outer shell always
        regains control, captures the subshell's code, and publishes it
        atomically (write ``.exit.tmp``, then ``mv``) so a probe never reads
        a half-written code. A ``trap ... EXIT`` set by the command (the
        install heartbeat) fires when the subshell exits, exactly as it
        would at the end of a plain shell.
        """
        log_path, code_path, pgid_path, token_path = self._paths(work_dir, tag)
        body = (
            "set -o pipefail; "
            f"printf '%s' \"$$\" > {quote(pgid_path)}; "
            f"( set -o pipefail; {command} ); "
            "launchforge_code=$?; "
            f"printf '%s' \"$launchforge_code\" > {quote(code_path + '.tmp')}; "
            f"mv -f {quote(code_path + '.tmp')} {quote(code_path)}"
        )
        # Brace-group the backgrounding: `A && B && setsid ... & echo`
        # backgrounds the whole AND-list, whose subshell keeps the SSH
        # stdout pipe open until the detached work finishes - the launch
        # then "times out" at 60s and orphans a still-running install
        # (real E2E: Node runtime provisioning). Grouped, only the
        # setsid worker is backgrounded, with all fds redirected, and
        # the launcher returns immediately.
        # The launch token is written *before* the worker starts, so a
        # probe can never see live work whose token is not yet on disk
        # and mistake it for a different command's leftovers.
        launcher = (
            f"mkdir -p {quote(work_dir)} && "
            f"rm -f {quote(code_path)} {quote(code_path + '.tmp')} {quote(log_path)} "
            f"{quote(pgid_path)} {quote(token_path)} && "
            f"printf '%s' {quote(self._launch_token(command))} > {quote(token_path)} && "
            f"{{ setsid nohup bash -c {quote(body)} "
            f"> {quote(log_path)} 2>&1 < /dev/null & }} && echo started"
        )
        return self.run(launcher, timeout=60, privileged=privileged)

    @staticmethod
    def _parse_probe_output(stdout: str, offset: int) -> tuple[str, int, bool, str, int, str]:
        """Parse one probe reply: ``(state, size, alive, payload, cpu, token)``.

        Backward compatible: a v1 state line (marker, state, size, alive)
        still parses, with cpu ticks 0 and no token.
        """
        state, size, alive, payload, cpu_ticks, token = "RUNNING", offset, False, "", 0, "-"
        lines = stdout.splitlines()
        for index, line in enumerate(lines):
            if not line.startswith(_STATE_MARKER):
                continue
            parts = line.split()
            if len(parts) >= 4:
                state = parts[1]
                size = int(parts[2]) if parts[2].isdigit() else offset
                alive = parts[3] == "1"
            if len(parts) >= 5 and parts[4].isdigit():
                cpu_ticks = int(parts[4])
            if len(parts) >= 6:
                token = parts[5]
            payload = "\n".join(lines[index + 1:])
            break
        return state, size, alive, payload, cpu_ticks, token

    def _probe(self, work_dir: str, tag: str, offset: int,
               privileged: bool) -> tuple[str, int, bool, str, int, str]:
        """One round trip: ``(state, log_size, alive, new_output, cpu, token)``.

        The state line is printed first and the new log bytes follow it, so one
        command carries both the control information and the incremental output.

        ``alive`` means *any* member of the worker's process group is alive,
        not just the leader: the leader shell can exit (or be killed) while
        npm/pip children keep working, and treating that as vanished used to
        group-kill the surviving install. ``cpu`` is the group's summed
        utime+stime ticks from ``/proc/*/stat``, so a busy-but-quiet install
        is distinguishable from a hung one. Zombie members do not count as
        alive. Where ``/proc`` is unavailable the group signal
        ``kill -0 -pgid`` is the fallback.
        """
        log_path, code_path, pgid_path, token_path = self._paths(work_dir, tag)
        probe = (
            f"if [ -f {quote(code_path)} ]; then launchforge_state=$(cat {quote(code_path)} 2>/dev/null); "
            "else launchforge_state=RUNNING; fi; "
            "[ -n \"$launchforge_state\" ] || launchforge_state=RUNNING; "
            f"launchforge_size=$(wc -c < {quote(log_path)} 2>/dev/null || echo 0); "
            "set -- $launchforge_size; launchforge_size=${1:-0}; "
            "case \"$launchforge_size\" in ''|*[!0-9]*) launchforge_size=0;; esac; "
            f"launchforge_pid=$(cat {quote(pgid_path)} 2>/dev/null || echo ''); "
            "case \"$launchforge_pid\" in ''|*[!0-9]*) launchforge_pid='';; esac; "
            f"launchforge_token=$(cat {quote(token_path)} 2>/dev/null || echo '-'); "
            "[ -n \"$launchforge_token\" ] || launchforge_token='-'; "
            "launchforge_alive=0; launchforge_cpu=0; launchforge_seen=0; "
            "if [ -n \"$launchforge_pid\" ]; then "
            "for launchforge_stat in /proc/[0-9]*/stat; do "
            "[ -r \"$launchforge_stat\" ] || continue; "
            # Builtin read: no fork per process in the scan.
            "IFS= read -r launchforge_line 2>/dev/null < \"$launchforge_stat\" || continue; "
            # comm is parenthesised and may contain spaces/parens; fields
            # after the last ") " are: state ppid pgrp ... utime stime
            # (overall fields 14/15, i.e. ${12}/${13} after comm).
            "launchforge_rest=${launchforge_line##*) }; "
            "set -- $launchforge_rest; "
            "if [ \"$3\" = \"$launchforge_pid\" ]; then "
            "launchforge_seen=1; "
            "case \"$1\" in Z|X|x) ;; *) launchforge_alive=1;; esac; "
            "launchforge_cpu=$((launchforge_cpu + ${12} + ${13})); "
            "fi; done; "
            "if [ \"$launchforge_seen\" = 0 ] && kill -0 -\"$launchforge_pid\" 2>/dev/null; "
            "then launchforge_alive=1; fi; "
            "fi; "
            f"printf '%s %s %s %s %s %s\\n' {quote(_STATE_MARKER)} \"$launchforge_state\" "
            "\"$launchforge_size\" \"$launchforge_alive\" \"$launchforge_cpu\" \"$launchforge_token\"; "
            # tail -c +N is a plain read, not a pipeline: nothing can mask an error
            # and nothing truncates the stream on the host.
            f"tail -c +{max(1, offset + 1)} {quote(log_path)} 2>/dev/null || true"
        )
        result = self.run_resilient(probe, timeout=60, privileged=privileged)
        return self._parse_probe_output(result.stdout, offset)

    def _probe_with_observer_retry(
        self, work_dir: str, tag: str, offset: int, privileged: bool, *,
        poll_seconds: float, observer_retries: int,
        on_observer_loss: Callable[[], None] | None = None,
    ) -> tuple[str, int, bool, str, int, str]:
        """Probe, treating probe failure as observer loss, never as death.

        ``run_resilient`` already re-opens SSH inside one probe; if it
        ultimately raises, the detached work is almost certainly still
        running on the host. Wait and retry a bounded number of times
        instead of counting the failure as a dead probe or killing work
        we merely cannot see. On exhaustion raise :class:`TransportError`
        leaving the work untouched: a later retry reattaches via token.
        """
        failures = 0
        while True:
            try:
                return self._probe(work_dir, tag, offset, privileged)
            except Exception as exc:
                failures += 1
                if failures > max(0, observer_retries):
                    raise TransportError(
                        f"Lost contact with {self.host} while observing detached step "
                        f"'{tag}'; the work was left running on the host and a retry "
                        f"will reattach to it. Last probe error: {exc}"
                    ) from exc
                logger.info(
                    "Probe of detached step %s failed (%s); waiting to re-observe, "
                    "work left running", tag, exc)
                if failures == 1 and on_observer_loss is not None:
                    on_observer_loss()
                time.sleep(max(0.5, poll_seconds))

    def kill_detached(self, work_dir: str, tag: str, privileged: bool = True) -> None:
        """Terminate a detached step's whole process group. Never leaves an orphan."""
        _, _, pgid_path, _ = self._paths(work_dir, tag)
        command = (
            f"launchforge_pid=$(cat {quote(pgid_path)} 2>/dev/null || echo ''); "
            "case \"$launchforge_pid\" in ''|*[!0-9]*) launchforge_pid='';; esac; "
            "if [ -n \"$launchforge_pid\" ]; then "
            # The worker was started with setsid, so its pid is its process-group
            # id: the negative signal reaches every child it spawned. No
            # single-pid fallback: if the group is gone the worker is gone,
            # and signalling the bare pid could hit a reused pid.
            "kill -TERM -\"$launchforge_pid\" 2>/dev/null || true; "
            "launchforge_wait=0; "
            "while [ \"$launchforge_wait\" -lt 30 ] && kill -0 -\"$launchforge_pid\" 2>/dev/null; "
            "do sleep 0.1; launchforge_wait=$((launchforge_wait + 1)); done; "
            "kill -KILL -\"$launchforge_pid\" 2>/dev/null || true; "
            "fi; echo terminated"
        )
        try:
            self.run_resilient(command, timeout=60, privileged=privileged, attempts=2)
        except Exception:
            logger.warning("Could not confirm termination of detached step %s", tag)

    def run_detached(
        self,
        command: str,
        timeout: int,
        work_dir: str,
        tag: str,
        poll_seconds: float = 3.0,
        privileged: bool = True,
        on_progress: Callable[[str], None] | None = None,
        stall_seconds: int = 0,
        resume_attempts: int = 0,
        cancelled: Callable[[], bool] | None = None,
        vanished_grace_seconds: float = _VANISHED_GRACE_SECONDS,
        vanished_dead_probes: int = _VANISHED_DEAD_PROBES,
        observer_retries: int = _OBSERVER_RETRIES,
    ) -> CommandResult:
        """Run a long step so it survives a dropped SSH session.

        The command is started with ``setsid nohup`` under ``set -o pipefail`` and
        writes its own exit code to a sentinel file. Progress is then polled, and
        each poll returns only the bytes the log has grown by - so the dashboard
        sees the install advance package by package instead of waiting for a
        single block of output at the end.

        Before launching, any existing worker for this tag is probed: if its
        process group is alive and its launch token matches this command, we
        *reattach* to that work (collecting its log from the start) instead of
        killing and relaunching it - an SSH drop or Doctor retry must not
        restart a healthy install. Live work with a mismatched token is a
        different command's leftover and is killed before a fresh launch.

        ``timeout`` of ``0`` or less means *no deployment-level deadline*: a slow
        mirror or a very large lockfile is not a deployment failure. The work is
        still supervised, so nothing is orphaned:

          * ``stall_seconds`` bounds *silence*, not duration. A step with no
            log growth *and* no CPU-tick advance for that long is treated as
            stuck and resumed; a busy-but-quiet install survives.
          * A step is *vanished* only after ``vanished_dead_probes``
            consecutive probes find its whole process group dead and at
            least ``vanished_grace_seconds`` have passed since launch.
            Probe failures are observer loss, never death.
          * ``resume_attempts`` bounds how many times a stalled or vanished step is
            restarted. Every detached step in the library is idempotent, so a
            restart is safe.
          * ``cancelled`` is polled every round trip; when it returns True the
            remote process group is killed and the result records the cancellation.
        """
        log_path, _, _, _ = self._paths(work_dir, tag)
        started = time.monotonic()
        started_at = datetime.utcnow().isoformat()
        notify = on_progress or (lambda _text: None)
        deadline = started + timeout if timeout and timeout > 0 else None
        attempts_left = max(0, resume_attempts)
        resumed = 0
        collected: list[str] = []
        collected_chars = 0

        def result_for(exit_code: int, *, cancelled_flag: bool = False, stalled: bool = False) -> CommandResult:
            return CommandResult(
                exit_code=exit_code, stdout="".join(collected), stderr="",
                duration_seconds=round(time.monotonic() - started, 2), detached=True,
                command=command, started_at=started_at, cancelled=cancelled_flag,
                stalled=stalled, resumed=resumed, log_path=log_path,
            )

        def add_notice(text: str) -> None:
            nonlocal collected_chars
            collected.append(text)
            collected_chars += len(text)
            notify(text)

        def observer_notice() -> None:
            add_notice(
                "\n[launchforge] lost contact with the host while observing the "
                "step — the work keeps running there; waiting to re-observe it.\n"
            )

        first_attempt = True
        while True:
            reattached = False
            if first_attempt:
                # Reattach check, before any rm/kill/launch. Observer loss
                # here must not fall through to a duplicate launch.
                _state, _size, alive, _payload, _cpu, token = (
                    self._probe_with_observer_retry(
                        work_dir, tag, 0, privileged, poll_seconds=poll_seconds,
                        observer_retries=observer_retries,
                        on_observer_loss=observer_notice)
                )
                if alive and token == self._launch_token(command):
                    reattached = True
                    add_notice(
                        "\n[launchforge] this step is already running on the host — "
                        "reattached to it instead of restarting it.\n"
                    )
                elif alive:
                    logger.info(
                        "Detached step %s has live work from a different command; "
                        "terminating it before a fresh launch", tag)
                    self.kill_detached(work_dir, tag, privileged)
            first_attempt = False

            if not reattached:
                try:
                    launch = self._launch(command, work_dir, tag, privileged)
                except (CommandTimeout, TransportError):
                    # The launcher channel died but the detached worker may
                    # well have started; the probe/sentinel below is the
                    # judge. Failing here would orphan running work, and
                    # the vanished grace covers a worker that never started.
                    logger.warning(
                        "Detached launch for %s failed on the launcher channel; "
                        "probing for the worker instead of failing the step", tag)
                    launch = None
                if launch is not None and not launch.ok:
                    return CommandResult(
                        exit_code=launch.exit_code, stdout=launch.stdout, stderr=launch.stderr,
                        detached=True, command=command, started_at=started_at, log_path=log_path,
                    )

            offset = 0
            attempt_started = time.monotonic()
            last_progress = attempt_started
            last_cpu: int | None = None
            consecutive_dead = 0
            outcome: str | None = None  # "done" | "stalled" | "vanished" | "timeout" | "cancelled"
            exit_code = 1

            while outcome is None:
                if cancelled is not None and cancelled():
                    self.kill_detached(work_dir, tag, privileged)
                    outcome = "cancelled"
                    break
                if deadline is not None and time.monotonic() >= deadline:
                    outcome = "timeout"
                    break
                time.sleep(max(0.5, poll_seconds))
                state, size, alive, payload, cpu_ticks, _token = (
                    self._probe_with_observer_retry(
                        work_dir, tag, offset, privileged, poll_seconds=poll_seconds,
                        observer_retries=observer_retries,
                        on_observer_loss=observer_notice)
                )
                now = time.monotonic()
                if size > offset:
                    if payload:
                        chunk = payload
                        if collected_chars + len(chunk) > MAX_STREAMED_CHARS:
                            chunk = chunk[: max(0, MAX_STREAMED_CHARS - collected_chars)]
                        if chunk:
                            collected.append(chunk)
                            collected_chars += len(chunk)
                            notify(chunk)
                    offset = size
                    last_progress = now
                # CPU activity is progress too: a silent install that is
                # burning CPU (linking, compiling, unpacking) is not
                # stalled. A drop means a busy child exited - also progress.
                if last_cpu is not None and cpu_ticks != last_cpu:
                    last_progress = now
                last_cpu = cpu_ticks

                if state != "RUNNING":
                    try:
                        exit_code = int(state.split()[-1])
                    except (ValueError, IndexError):
                        exit_code = 1
                    outcome = "done"
                    break
                if alive:
                    consecutive_dead = 0
                else:
                    consecutive_dead += 1
                    if (consecutive_dead >= max(1, vanished_dead_probes)
                            and now - attempt_started >= max(0.0, vanished_grace_seconds)):
                        # Whole group dead, repeatedly, well past launch:
                        # the work died without recording an exit code - a
                        # reboot, an OOM kill, or the host dropping it.
                        outcome = "vanished"
                        break
                if (alive and stall_seconds > 0
                        and now - last_progress > stall_seconds):
                    outcome = "stalled"
                    break

            if outcome == "done":
                return result_for(exit_code)
            if outcome == "cancelled":
                return result_for(exit_code=130, cancelled_flag=True)
            if outcome == "timeout":
                self.kill_detached(work_dir, tag, privileged)
                raise CommandTimeout(
                    f"The step exceeded its {timeout}s timeout and was stopped on the host so "
                    f"nothing was left running. Its log is at {log_path}.\n"
                    f"{truncate_output(''.join(collected))}"
                )

            # Stalled or vanished. Both are resumable: every detached step in the
            # library is safe to re-run verbatim. Only a stalled step is
            # killed - it is alive; a vanished group is already dead, and
            # signalling its pgid could only hit a reused id.
            if attempts_left <= 0:
                if outcome == "stalled":
                    self.kill_detached(work_dir, tag, privileged)
                reason = (
                    f"produced no output and used no CPU for {stall_seconds}s, so it was treated as stuck"
                    if outcome == "stalled" else
                    "stopped on the host without recording an exit code"
                )
                return CommandResult(
                    exit_code=1,
                    stdout="".join(collected),
                    stderr=(
                        f"The step {reason}, and the resume budget is exhausted. "
                        f"Its log is at {log_path}."
                    ),
                    duration_seconds=round(time.monotonic() - started, 2), detached=True,
                    command=command, started_at=started_at,
                    stalled=outcome == "stalled", resumed=resumed, log_path=log_path,
                )
            attempts_left -= 1
            resumed += 1
            if outcome == "stalled":
                self.kill_detached(work_dir, tag, privileged)
            notice = (
                f"\n[launchforge] no progress for {stall_seconds}s — resuming the step "
                f"(attempt {resumed + 1}).\n"
                if outcome == "stalled" else
                f"\n[launchforge] the step stopped without an exit code — resuming it "
                f"(attempt {resumed + 1}).\n"
            )
            add_notice(notice)

    def _wrap(self, command: str, privileged: bool) -> str:
        """Apply the strict shell and, when required, non-interactive sudo."""
        body = f"set -o pipefail; {command}"
        if privileged and self.needs_sudo:
            return f"sudo -n bash -lc {quote(body)}"
        return f"bash -lc {quote(body)}"

    # ── SFTP ──────────────────────────────────────────────────────────────

    @property
    def sftp(self):
        if self._sftp is None:
            self._sftp = self.client.open_sftp()
        return self._sftp

    def makedirs(self, remote_dir: str) -> None:
        """Create a remote directory tree, tolerating parts that already exist."""
        parts, current = [p for p in remote_dir.split("/") if p], ""
        for part in parts:
            current = f"{current}/{part}"
            try:
                self.sftp.stat(current)
            except IOError:
                try:
                    self.sftp.mkdir(current)
                except IOError:
                    # A concurrent create is fine; anything else fails on write.
                    pass

    def upload(self, data: bytes, remote_path: str, mode: int = 0o644) -> int:
        """Write one file, creating its parent directory first.

        SFTP is used rather than a shell heredoc so a file's *contents* never
        appear in a command line, where they would be visible in the host's
        process list and in this platform's own command audit trail. That is what
        makes it safe to write the runtime environment file this way.
        """
        self.makedirs(posixpath.dirname(remote_path))
        with self.sftp.open(remote_path, "wb") as handle:
            handle.set_pipelined(True)
            handle.write(data)
        try:
            self.sftp.chmod(remote_path, mode)
        except IOError:
            logger.debug("Could not set mode on %s", remote_path)
        return len(data)

    def close(self) -> None:
        try:
            if self._sftp is not None:
                self._sftp.close()
        except Exception:
            logger.debug("SFTP channel already closed")
        try:
            self.client.close()
        except Exception:
            logger.debug("SSH client already closed")


def _fingerprint(key) -> str:
    import hashlib
    import base64

    digest = hashlib.sha256(key.asbytes()).digest()
    return f"{key.get_name()} SHA256:{base64.b64encode(digest).decode().rstrip('=')}"


def candidate_users() -> list[str]:
    """Login names to try, in order.

    The bootstrap script installs the key for ``$SUDO_USER`` when it is invoked
    through sudo, so the working account differs per provider image. Trying the
    configured list keeps that behaviour intact without changing bootstrap.
    """
    raw = (get_settings().execution_ssh_users or "root").split(",")
    users = [name.strip() for name in raw if name.strip()]
    return list(dict.fromkeys(users)) or ["root"]


def _load_key(server):
    """Decrypt and parse the deployment key, leaking nothing on failure."""
    import paramiko

    if not server.encrypted_private_key:
        raise TransportError("This server has no deployment key on record. Reconnect it to reissue one.")
    try:
        private_bytes = LocalVault().decrypt(server.encrypted_private_key)
    except Exception:
        # Deliberately not chained with `from exc`: the underlying error and its
        # traceback frames can carry the ciphertext, and nothing about the
        # failure mode needs it.
        raise TransportError(
            "The stored deployment key could not be decrypted. Confirm VAULT_MASTER_KEY is unchanged."
        ) from None
    try:
        return paramiko.Ed25519Key.from_private_key(io.StringIO(private_bytes.decode()))
    except Exception:
        # Same reasoning: never chain an exception that saw the key bytes.
        raise TransportError("The stored deployment key is not a usable OpenSSH private key.") from None
    finally:
        # The decoded key exists only for the load above.
        del private_bytes


def _open_client(server, timeout: int) -> tuple[object, str, str]:
    """Authenticate and verify one SSH client. Returns ``(client, user, fingerprint)``.

    The pinned host key is checked here, before a single command is sent - and it
    is checked on every re-open too, so resuming a long step can never downgrade
    to an unverified connection.
    """
    import paramiko

    trusted = (getattr(server, "host_key_fingerprint", "") or "").strip()
    pkey = _load_key(server)
    failures: list[str] = []

    for user in candidate_users():
        client = paramiko.SSHClient()
        client.load_system_host_keys()
        # First contact is trust-on-first-use; every later contact is checked
        # against the pinned fingerprint below before any command is sent.
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(
                hostname=server.host, port=server.ssh_port, username=user, pkey=pkey,
                timeout=timeout, banner_timeout=timeout, auth_timeout=timeout,
                allow_agent=False, look_for_keys=False,
            )
        except paramiko.AuthenticationException:
            failures.append(f"{user}: key rejected")
            client.close()
            continue
        except (paramiko.SSHException, OSError) as exc:
            client.close()
            raise TransportError(
                f"Could not reach {server.host}:{server.ssh_port} over SSH ({exc}). "
                "Confirm the server is running and the SSH port is open."
            ) from exc

        transport = client.get_transport()
        fingerprint = ""
        if transport is not None and transport.get_remote_server_key() is not None:
            fingerprint = _fingerprint(transport.get_remote_server_key())

        if trusted and fingerprint and fingerprint != trusted:
            client.close()
            raise HostKeyMismatch(
                f"The SSH host key for {server.host} does not match the key trusted for this server. "
                f"Trusted: {trusted}. Presented: {fingerprint}. "
                "If this server was intentionally rebuilt, reconnect it to trust the new key. "
                "Otherwise treat this as an intercepted connection and do not deploy.",
                expected=trusted, actual=fingerprint,
            )
        if trusted and not fingerprint:
            client.close()
            raise HostKeyMismatch(
                f"The SSH host key for {server.host} could not be read, so it cannot be checked "
                "against the trusted fingerprint for this server. The deployment was stopped.",
                expected=trusted, actual="",
            )
        return client, user, fingerprint

    raise TransportError(
        "The deployment key was rejected by every candidate login "
        f"({', '.join(failures) or 'none tried'}). Re-run the bootstrap command on the server so the "
        "current key is installed, then retry."
    )


def connect(server, timeout: int | None = None, on_retry=None, attempts: int = 3) -> Session:
    """Open and verify an SSH session to ``server``.

    Host key handling is trust-on-first-use with pinning: when the server record
    already carries a fingerprint, a different one raises
    :class:`HostKeyMismatch` before a single command is sent. When it carries
    none, the observed fingerprint is returned on the session so the caller can
    persist it as the trusted value.

    Raises :class:`TransportError` with an actionable message when the key is
    unusable, no candidate login authenticates, or the account cannot reach root
    for the privileged steps the plan declares. No message ever contains key
    material - only public fingerprints.
    """
    try:
        import paramiko  # noqa: F401  - imported for the clear dependency error below.
    except ImportError as exc:  # pragma: no cover - dependency is declared.
        raise TransportError(
            "The SSH client library (paramiko) is not installed on the platform host. "
            "Install the platform requirements and retry."
        ) from exc

    settings = get_settings()
    timeout = timeout or settings.execution_ssh_connect_timeout_seconds
    trusted = (getattr(server, "host_key_fingerprint", "") or "").strip()

    # A slow handshake/identity probe (busy server, first-boot apt locks,
    # network blip) must never kill the deployment on the first timeout:
    # retry the whole verified connect with backoff, reporting each retry
    # so the UI can show Doctor fixing/verifying instead of a failure.
    last_error: Exception | None = None
    for attempt in range(1, max(1, attempts) + 1):
        try:
            return _connect_once(server, timeout, trusted)
        except HostKeyMismatch:
            raise
        except (CommandTimeout, TransportError) as exc:
            last_error = exc
            # Key/auth/sudo problems do not heal by retrying.
            message = str(exc).lower()
            if any(marker in message for marker in (
                "rejected by every candidate", "passwordless sudo",
                "could not be decrypted", "not a usable openssh",
            )):
                raise
            if attempt >= max(1, attempts):
                break
            if on_retry is not None:
                try:
                    on_retry(attempt, exc)
                except Exception:
                    logger.debug("connect on_retry callback failed", exc_info=True)
            time.sleep(min(10.0, 2.0 * attempt))
    raise TransportError(
        f"Could not establish a verified SSH session to {server.host}:{server.ssh_port} "
        f"after {max(1, attempts)} attempts: {last_error} "
        "Confirm the server is running and the SSH port is open, then retry."
    ) from last_error


def _connect_once(server, timeout: int, trusted: str) -> Session:
    client, user, fingerprint = _open_client(server, timeout)
    session = Session(
        host=server.host, port=server.ssh_port, user=user, client=client,
        host_key_fingerprint=fingerprint, host_key_trusted=bool(trusted),
        # Resuming a long step re-opens the connection through the same verified
        # path, so a dropped network costs a reconnect and never the deployment.
        reopen=lambda: _open_client(server, timeout)[0],
    )
    whoami = session.run("id -un", timeout=120, privileged=False)
    identity = whoami.stdout.strip() or user
    session.needs_sudo = identity != "root"
    if session.needs_sudo:
        probe = session.run("sudo -n true", timeout=120, privileged=False)
        session.sudo_available = probe.ok
        if not probe.ok:
            session.close()
            raise TransportError(
                f"Connected as '{identity}', but passwordless sudo is not available. "
                "The deployment steps need root. Grant NOPASSWD sudo to this account, or "
                "re-bootstrap the server as root, then retry."
            )
    else:
        session.sudo_available = True
    logger.info("SSH session opened to %s as %s", server.host, identity)
    return session
