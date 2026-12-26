"""Transfer-reuse-on-retry tests.

User request (2026-12-26): if the project was already transferred and a
later stage failed, retrying must reuse the release already on the server
instead of transferring the same project again.

A fake SSH session simulates the remote filesystem: uploads land in a dict,
the unpack command extracts the real tar archive into it, the marker is
read back with ``cat`` and the verification script's verdict is computed
from the simulated files. No real server is contacted.
"""
from __future__ import annotations

import io
import json
import os
import sys
import tarfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("VAULT_MASTER_KEY", "test")

import app.project_transfer as transfer_module
from app.execution_models import CheckOutcome, TransferredFile
from app.execution_transport import CommandResult
from app.project_transfer import MARKER_NAME, payload_fingerprint, transfer_project

RELEASE = "/opt/launchforge/demo/releases/abc123abc123"
COMMIT = "a" * 40
PLAN = {
    "commit_sha": COMMIT,
    "resources": {"release_directory": RELEASE},
    "artifacts": [],
}


class FakeRemoteSession:
    """Simulates the server filesystem behind the SSH session interface."""

    def __init__(self):
        self.files: dict[str, bytes] = {}
        self.uploads: list[str] = []
        self.commands: list[str] = []
        self.fail_marker_reads = 0

    # ── session interface ──────────────────────────────────────────────
    def makedirs(self, path):
        pass

    def upload(self, data, remote_path, mode=0o644):
        self.uploads.append(remote_path)
        self.files[remote_path] = bytes(data)
        return len(data)

    def run(self, command, timeout=60, privileged=True):
        self.commands.append(command)
        if command.startswith("cat ") and MARKER_NAME in command:
            if self.fail_marker_reads > 0:
                self.fail_marker_reads -= 1
                raise ConnectionError("ssh dropped")
            marker = self.files.get(f"{RELEASE}/{MARKER_NAME}")
            if marker is None:
                return CommandResult(exit_code=1, stdout="")
            return CommandResult(exit_code=0, stdout=marker.decode("utf-8"))
        if "base64 -d | python3" in command and "expected.json" in command:
            return CommandResult(exit_code=0, stdout=json.dumps(self._adopt()))
        if "base64 -d | python3" in command:
            return CommandResult(exit_code=0, stdout=json.dumps(self._verify()))
        if "tar -xzf" in command:
            # Marker is dropped before unpack, exactly as on the server.
            self.files.pop(f"{RELEASE}/{MARKER_NAME}", None)
            staging = f"{RELEASE}.incoming.tar.gz"
            archive = self.files.pop(staging, b"")
            with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
                for member in tar.getmembers():
                    if member.isfile():
                        self.files[f"{RELEASE}/{member.name}"] = tar.extractfile(member).read()
            return CommandResult(exit_code=0, stdout="")
        if "find " in command and "wc -l" in command:
            count = sum(1 for path in self.files if path.startswith(RELEASE + "/"))
            return CommandResult(exit_code=0, stdout=f"{count}\n")
        return CommandResult(exit_code=0, stdout="")

    def _verify(self):
        raw = self.files.get(f"{RELEASE}/{MARKER_NAME}")
        if raw is None:
            return {"ok": False, "error": "no marker"}
        marker = json.loads(raw)
        missing = mismatched = 0
        for entry in marker.get("manifest") or []:
            data = self.files.get(f"{RELEASE}/{entry['path']}")
            if data is None:
                missing += 1
            elif len(data) != entry["size_bytes"]:
                mismatched += 1
        return {"ok": missing == 0 and mismatched == 0,
                "missing": missing, "mismatched": mismatched}

    def _adopt(self):
        import hashlib

        raw = self.files.pop(f"{RELEASE}.expected.json", None)
        if raw is None:
            return {"ok": False, "bad": 1}
        bad = 0
        for entry in json.loads(raw):
            data = self.files.get(f"{RELEASE}/{entry['path']}")
            if data is None or hashlib.sha256(data).hexdigest() != entry["sha256"]:
                bad += 1
        return {"ok": bad == 0, "bad": bad}

    @property
    def archive_uploads(self) -> int:
        return sum(1 for path in self.uploads if path.endswith(".incoming.tar.gz"))


def make_checkout(monkeypatch, files: dict[str, str], commit: str = COMMIT):
    calls = {"count": 0}

    def fake_checkout(repository_url, commit_sha, destination, timeout):
        calls["count"] += 1
        destination.mkdir(parents=True, exist_ok=True)
        for relative, content in files.items():
            path = destination / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        return commit

    monkeypatch.setattr(transfer_module, "checkout_approved_commit", fake_checkout)
    return calls


FILES = {"app.py": "print('hello')\n", "requirements.txt": "fastapi\n",
         "static/index.html": "<h1>hi</h1>\n"}


def test_first_transfer_writes_completion_marker(monkeypatch):
    make_checkout(monkeypatch, FILES)
    session = FakeRemoteSession()
    events = []
    report = transfer_project(session, PLAN, "https://github.com/x/y",
                              on_progress=lambda kind, data: events.append(kind))
    assert report.outcome is CheckOutcome.PASS
    assert report.reused is False
    assert report.fingerprint
    assert session.archive_uploads == 1
    marker = json.loads(session.files[f"{RELEASE}/{MARKER_NAME}"])
    assert marker["fingerprint"] == report.fingerprint
    assert marker["commit_sha"] == COMMIT
    assert marker["total_files"] == report.total_files == 3
    assert marker["completed_at"]
    assert "transfer.done" in events


def test_retry_same_project_reuses_without_transfer(monkeypatch):
    calls = make_checkout(monkeypatch, FILES)
    session = FakeRemoteSession()
    first = transfer_project(session, PLAN, "https://github.com/x/y")
    assert first.reused is False

    events = []
    second = transfer_project(session, PLAN, "https://github.com/x/y",
                              on_progress=lambda kind, data: events.append((kind, data)))
    assert second.outcome is CheckOutcome.PASS
    assert second.reused is True
    assert second.total_files == first.total_files
    assert second.total_bytes == first.total_bytes
    assert second.fingerprint == first.fingerprint
    # No second archive upload, and the fast path did not even re-fetch.
    assert session.archive_uploads == 1
    assert calls["count"] == 1
    assert [kind for kind, _ in events] == ["transfer.reused"]


def test_changed_code_retransfers(monkeypatch):
    make_checkout(monkeypatch, FILES)
    session = FakeRemoteSession()
    transfer_project(session, PLAN, "https://github.com/x/y")

    changed = dict(FILES, **{"app.py": "print('v2')\n"})
    make_checkout(monkeypatch, changed, commit="b" * 40)
    plan = dict(PLAN, commit_sha="b" * 40)
    report = transfer_project(session, plan, "https://github.com/x/y")
    assert report.reused is False
    assert session.archive_uploads == 2
    assert session.files[f"{RELEASE}/app.py"] == b"print('v2')\n"
    marker = json.loads(session.files[f"{RELEASE}/{MARKER_NAME}"])
    assert marker["commit_sha"] == "b" * 40


def test_changed_artifact_retransfers(monkeypatch):
    make_checkout(monkeypatch, FILES)
    session = FakeRemoteSession()
    transfer_project(session, PLAN, "https://github.com/x/y")

    plan = dict(PLAN, artifacts=[{
        "path": "deploy/app.service", "content": "[Unit]\n", "source": "GENERATED",
    }])
    report = transfer_project(session, plan, "https://github.com/x/y")
    assert report.reused is False
    assert session.archive_uploads == 2
    assert f"{RELEASE}/deploy/app.service" in session.files


def test_missing_marker_complete_release_is_adopted(monkeypatch):
    """A release transferred before markers existed is adopted after a
    full hash verification, and the marker is written for next time."""
    make_checkout(monkeypatch, FILES)
    session = FakeRemoteSession()
    transfer_project(session, PLAN, "https://github.com/x/y")
    del session.files[f"{RELEASE}/{MARKER_NAME}"]
    report = transfer_project(session, PLAN, "https://github.com/x/y")
    assert report.reused is True
    assert session.archive_uploads == 1
    assert f"{RELEASE}/{MARKER_NAME}" in session.files


def test_interrupted_transfer_is_never_reused(monkeypatch):
    """No marker AND incomplete files: adoption hash check fails."""
    make_checkout(monkeypatch, FILES)
    session = FakeRemoteSession()
    transfer_project(session, PLAN, "https://github.com/x/y")
    del session.files[f"{RELEASE}/{MARKER_NAME}"]
    del session.files[f"{RELEASE}/app.py"]
    report = transfer_project(session, PLAN, "https://github.com/x/y")
    assert report.reused is False
    assert session.archive_uploads == 2
    assert f"{RELEASE}/app.py" in session.files


def test_corrupt_marker_complete_release_is_adopted(monkeypatch):
    make_checkout(monkeypatch, FILES)
    session = FakeRemoteSession()
    transfer_project(session, PLAN, "https://github.com/x/y")
    session.files[f"{RELEASE}/{MARKER_NAME}"] = b"{not json"
    report = transfer_project(session, PLAN, "https://github.com/x/y")
    assert report.reused is True
    assert session.archive_uploads == 1
    # Marker rewritten as valid JSON.
    assert json.loads(session.files[f"{RELEASE}/{MARKER_NAME}"])["fingerprint"]


def test_damaged_release_retransfers(monkeypatch):
    """Marker matches but a file vanished: verification fails, re-transfer."""
    make_checkout(monkeypatch, FILES)
    session = FakeRemoteSession()
    transfer_project(session, PLAN, "https://github.com/x/y")
    del session.files[f"{RELEASE}/app.py"]
    report = transfer_project(session, PLAN, "https://github.com/x/y")
    assert report.reused is False
    assert session.archive_uploads == 2
    assert f"{RELEASE}/app.py" in session.files


def test_reuse_check_ssh_failure_never_blocks(monkeypatch):
    """Marker read drops: warn, then either verified adoption or a normal
    transfer — never a blocked deployment."""
    make_checkout(monkeypatch, FILES)
    session = FakeRemoteSession()
    transfer_project(session, PLAN, "https://github.com/x/y")
    session.fail_marker_reads = 1
    report = transfer_project(session, PLAN, "https://github.com/x/y")
    assert report.outcome is CheckOutcome.PASS
    assert any("existing transferred release" in w for w in report.warnings)


def test_reuse_check_ssh_failure_on_fresh_server_transfers(monkeypatch):
    make_checkout(monkeypatch, FILES)
    session = FakeRemoteSession()
    session.fail_marker_reads = 1
    report = transfer_project(session, PLAN, "https://github.com/x/y")
    assert report.outcome is CheckOutcome.PASS
    assert report.reused is False
    assert session.archive_uploads == 1


def test_fingerprint_is_content_addressed():
    a = [TransferredFile(path="a.py", size_bytes=3, sha256="1" * 64),
         TransferredFile(path="b.py", size_bytes=4, sha256="2" * 64)]
    assert payload_fingerprint(a) == payload_fingerprint(list(reversed(a)))
    changed = [a[0], TransferredFile(path="b.py", size_bytes=4, sha256="3" * 64)]
    assert payload_fingerprint(a) != payload_fingerprint(changed)
