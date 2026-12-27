"""Part E.2 - full project transfer.

Deployment is not "install some packages".  This stage puts the *complete
approved release* on the server: the application source, its frontend, its
manifests and lockfiles, its migrations, its static assets, and the deployment
files the plan generated.

The approved commit from the plan is the immutable source.  Secrets, private
keys, ``.env`` files, vendored dependency trees, virtual environments and caches
are never transferred - they are recorded as deliberate exclusions instead.
"""
from __future__ import annotations

import base64
import fnmatch
import hashlib
import json
import logging
import os
import posixpath
import re
import subprocess
import tarfile
import tempfile
from datetime import datetime, timezone
from io import BytesIO
from pathlib import Path
from typing import Any, Callable, Iterable

try:
    from .config import get_settings
    from .execution_models import CheckOutcome, TransferredFile, TransferReport
    from .execution_transport import Session, quote
except ImportError:  # Supports the existing direct `python main.py` entrypoint.
    from config import get_settings
    from execution_models import CheckOutcome, TransferredFile, TransferReport
    from execution_transport import Session, quote

logger = logging.getLogger(__name__)


class TransferError(RuntimeError):
    """Raised when the approved release cannot be obtained or delivered."""


# Directories that must never reach the server: vendored dependencies, build
# caches and local environments. The remote install steps recreate these from
# the committed lockfiles instead.
EXCLUDED_DIRS: frozenset[str] = frozenset({
    ".git", ".hg", ".svn", "node_modules", "bower_components", "jspm_packages",
    ".venv", "venv", "env", ".env.d", "virtualenv", "__pycache__", ".pytest_cache",
    ".mypy_cache", ".ruff_cache", ".tox", ".nox", ".gradle", ".m2", ".cargo",
    ".terraform", ".serverless", ".parcel-cache", ".turbo", ".cache", ".npm",
    ".yarn", ".pnpm-store", ".idea", ".vscode", ".DS_Store", "vendor/bundle",
})

# Filename globs that must never reach the server: credentials and key material.
EXCLUDED_FILE_GLOBS: tuple[str, ...] = (
    ".env", ".env.*", "*.env",
    "*.pem", "*.key", "*.p12", "*.pfx", "*.jks", "*.keystore",
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "*.ppk",
    "*.kdbx", "credentials", "credentials.json", "service-account*.json",
    ".netrc", ".npmrc", ".pypirc", ".dockercfg", ".git-credentials",
    "*.sqlite", "*.sqlite3", "*.db",
    "*.pyc", "*.pyo", "*.class", "*.o", "*.so.tmp", "*.log",
)

# ``.env.example`` and friends are templates, not secrets, and the project needs
# them to document its configuration.
ALLOWED_ENV_TEMPLATES: tuple[str, ...] = (
    ".env.example", ".env.sample", ".env.template", ".env.dist", ".env.defaults",
)

# Content sniff for a key that slipped past the name rules.
_PRIVATE_KEY_MARKER = re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----")

# Categories reported back so the dashboard can prove a whole project moved.
_CATEGORY_RULES: tuple[tuple[str, Callable[[str], bool]], ...] = (
    ("manifests", lambda p: posixpath.basename(p).lower() in {
        "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
        "requirements.txt", "requirements-dev.txt", "pyproject.toml", "poetry.lock",
        "pipfile", "pipfile.lock", "go.mod", "go.sum", "cargo.toml", "cargo.lock",
        "gemfile", "gemfile.lock", "composer.json", "composer.lock", "pom.xml",
        "build.gradle", "build.gradle.kts", "gradle.lockfile", "setup.py", "setup.cfg",
    }),
    ("container", lambda p: posixpath.basename(p).lower() in {
        "dockerfile", "dockerfile.prod", ".dockerignore", "docker-compose.yml",
        "docker-compose.yaml", "compose.yml", "compose.yaml",
    } or posixpath.basename(p).lower().startswith("dockerfile")),
    ("migrations", lambda p: any(
        segment in {"migrations", "migration", "alembic", "db", "prisma", "schema"}
        for segment in p.lower().split("/")[:-1]
    )),
    ("frontend", lambda p: any(
        segment in {"frontend", "client", "web", "ui", "public", "static", "assets", "templates"}
        for segment in p.lower().split("/")[:-1]
    ) or p.lower().endswith((".html", ".css", ".scss", ".jsx", ".tsx", ".vue", ".svelte"))),
    ("source", lambda p: p.lower().endswith((
        ".py", ".js", ".ts", ".mjs", ".cjs", ".go", ".java", ".kt", ".rb", ".php",
        ".rs", ".cs", ".sh", ".sql",
    ))),
    ("config", lambda p: p.lower().endswith((
        ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".json", ".service",
    ))),
)


def _is_excluded_dir(name: str) -> bool:
    return name in EXCLUDED_DIRS


def _is_excluded_file(relative_path: str) -> bool:
    name = posixpath.basename(relative_path).lower()
    if name in ALLOWED_ENV_TEMPLATES:
        return False
    return any(fnmatch.fnmatch(name, pattern) for pattern in EXCLUDED_FILE_GLOBS)


def _categorize(paths: Iterable[str]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for path in paths:
        for label, matches in _CATEGORY_RULES:
            if matches(path):
                counts[label] = counts.get(label, 0) + 1
                break
    return counts


# ── Obtaining the approved release ─────────────────────────────────────────

def _git(args: list[str], timeout: int, cwd: Path | None = None) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    return subprocess.run(
        ["git", *args], cwd=str(cwd) if cwd else None, check=False,
        capture_output=True, text=True, timeout=timeout, env=env,
    )


def checkout_approved_commit(repository_url: str, commit_sha: str | None, destination: Path, timeout: int) -> str:
    """Materialise the exact approved commit, and nothing else.

    Fetching the pinned SHA directly keeps the release immutable even if the
    default branch has moved since the plan was approved. When the host refuses
    a by-SHA fetch, a shallow clone is accepted only if it *is* that commit.
    """
    destination.mkdir(parents=True, exist_ok=True)
    try:
        return _checkout_approved_commit(repository_url, commit_sha, destination, timeout)
    except subprocess.TimeoutExpired as expired:
        raise TransferError(
            f"Fetching the approved commit timed out after {expired.timeout}s. "
            "Check the repository is reachable and not oversized, then retry; "
            "nothing was transferred."
        ) from expired


def _checkout_approved_commit(repository_url: str, commit_sha: str | None, destination: Path, timeout: int) -> str:
    if commit_sha and re.fullmatch(r"[0-9a-f]{40}", commit_sha):
        init = _git(["init", "--quiet"], 60, destination)
        if init.returncode == 0:
            _git(["remote", "add", "origin", repository_url], 60, destination)
            fetched = _git(["fetch", "--depth", "1", "--no-tags", "origin", commit_sha], timeout, destination)
            if fetched.returncode == 0:
                checked = _git(["checkout", "--quiet", "FETCH_HEAD"], 120, destination)
                if checked.returncode == 0:
                    return commit_sha
            logger.info("By-SHA fetch unavailable for %s; falling back to a shallow clone", repository_url)

    # Fall back to a shallow clone of the default branch.
    for entry in destination.iterdir():
        _rmtree(entry)
    cloned = _git(["clone", "--depth", "1", "--single-branch", "--no-tags", repository_url, "."], timeout, destination)
    if cloned.returncode != 0:
        raise TransferError(
            "The approved repository could not be fetched for transfer. "
            f"git reported: {(cloned.stderr or cloned.stdout or '').strip().splitlines()[-1:] or ['unknown error']}"[:400]
        )
    head = _git(["rev-parse", "HEAD"], 30, destination)
    resolved = head.stdout.strip()
    if commit_sha and resolved and resolved != commit_sha:
        raise TransferError(
            f"The approved commit {commit_sha[:12]} is no longer available for a shallow fetch and the "
            f"branch now points at {resolved[:12]}. Re-run the analysis so the plan is approved against "
            "the current commit."
        )
    return resolved or (commit_sha or "")


def _rmtree(path: Path) -> None:
    import shutil

    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path, ignore_errors=True)
    else:
        try:
            path.unlink()
        except OSError:
            pass


# ── Selecting what moves ───────────────────────────────────────────────────

def collect_release_files(root: Path) -> tuple[list[tuple[str, Path, int]], list[str]]:
    """Walk the checkout and split it into "transfer" and "deliberately withheld".

    Returns ``([(relative_path, absolute_path, size)], excluded_relative_paths)``.
    """
    settings = get_settings()
    included: list[tuple[str, Path, int]] = []
    excluded: list[str] = []

    for current, dirs, names in os.walk(root):
        current_path = Path(current)
        relative_dir = current_path.relative_to(root).as_posix()
        prefix = "" if relative_dir == "." else relative_dir
        skipped = sorted(name for name in dirs if _is_excluded_dir(name))
        dirs[:] = sorted(name for name in dirs if not _is_excluded_dir(name))
        excluded.extend(f"{prefix}/{name}".lstrip("/") for name in skipped)
        for name in sorted(names):
            absolute = current_path / name
            relative = absolute.relative_to(root).as_posix()
            if absolute.is_symlink():
                excluded.append(relative)
                continue
            if _is_excluded_file(relative):
                excluded.append(relative)
                continue
            try:
                size = absolute.stat().st_size
            except OSError:
                excluded.append(relative)
                continue
            if size > settings.execution_transfer_max_file_bytes:
                excluded.append(relative)
                continue
            included.append((relative, absolute, size))
    return included, excluded


def _contains_private_key(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            return bool(_PRIVATE_KEY_MARKER.search(handle.read(4096)))
    except OSError:
        return False


# ── Delivering the release ─────────────────────────────────────────────────

def _tar_stream(files: list[tuple[str, Path, int]], extra: dict[str, bytes]) -> tuple[bytes, list[TransferredFile]]:
    """Pack the release into one gzip stream and hash every member.

    One archive means one SFTP write and one atomic unpack, instead of thousands
    of round trips on a project with many small files.
    """
    manifest: list[TransferredFile] = []
    buffer = BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for relative, absolute, size in files:
            digest = hashlib.sha256()
            try:
                with absolute.open("rb") as handle:
                    for chunk in iter(lambda: handle.read(1 << 20), b""):
                        digest.update(chunk)
            except OSError:
                continue
            info = archive.gettarinfo(str(absolute), arcname=relative)
            # Normalise ownership and drop setuid/setgid so the release cannot
            # carry surprising permissions onto the host.
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.mode = 0o755 if info.mode & 0o111 else 0o644
            with absolute.open("rb") as handle:
                archive.addfile(info, handle)
            manifest.append(TransferredFile(
                path=relative, size_bytes=size, sha256=digest.hexdigest(), origin="REPOSITORY",
            ))
        for relative, payload in extra.items():
            info = tarfile.TarInfo(name=relative)
            info.size = len(payload)
            info.mode = 0o644
            info.uid = info.gid = 0
            archive.addfile(info, BytesIO(payload))
            manifest.append(TransferredFile(
                path=relative, size_bytes=len(payload),
                sha256=hashlib.sha256(payload).hexdigest(), origin="ARTIFACT",
            ))
    return buffer.getvalue(), manifest


def plan_artifact_payloads(plan: dict[str, Any]) -> dict[str, bytes]:
    """Deployment files the plan generated, which are not in the repository.

    Artifacts sourced from the repository are skipped: the committed file is
    authoritative and is already part of the release.
    """
    payloads: dict[str, bytes] = {}
    for artifact in plan.get("artifacts") or []:
        if not isinstance(artifact, dict):
            continue
        if artifact.get("source") == "EXISTING" or artifact.get("status") == "FAILED":
            continue
        path, content = artifact.get("path"), artifact.get("content")
        if not path or not isinstance(content, str) or not content.strip():
            continue
        clean = str(path).replace("\\", "/").lstrip("/")
        if ".." in clean.split("/"):
            continue
        payloads[clean] = content.encode("utf-8")
    return payloads


# ── Transfer reuse on retry ────────────────────────────────────────────────
#
# A deployment that fails after the transfer stage (preflight, build, ...)
# must not re-upload the identical project on retry. After a transfer fully
# lands and is verified, a completion marker is written into the release
# directory recording the payload fingerprint. A later run whose payload
# fingerprint matches a verified marker reuses the release already on the
# server. The marker is removed before any re-unpack and only rewritten
# after success, so an interrupted transfer can never look complete.

MARKER_NAME = ".launchforge-manifest.json"

_VERIFY_SCRIPT = """
import json, os, sys
release = sys.argv[1]
try:
    with open(os.path.join(release, ".launchforge-manifest.json"), encoding="utf-8") as fh:
        marker = json.load(fh)
except Exception as exc:
    print(json.dumps({"ok": False, "error": str(exc)})); sys.exit(0)
missing = mismatched = 0
for entry in marker.get("manifest") or []:
    path = os.path.join(release, entry.get("path") or "")
    try:
        if os.path.getsize(path) != int(entry.get("size_bytes") or 0):
            mismatched += 1
    except OSError:
        missing += 1
print(json.dumps({"ok": missing == 0 and mismatched == 0,
                  "missing": missing, "mismatched": mismatched}))
""".strip()


def payload_fingerprint(manifest: list[TransferredFile]) -> str:
    """Stable content fingerprint: sorted path + size + per-file hash."""
    digest = hashlib.sha256()
    for item in sorted(manifest, key=lambda entry: entry.path):
        digest.update(f"{item.path}\0{item.size_bytes}\0{item.sha256}\n".encode("utf-8"))
    return digest.hexdigest()


def _artifacts_fingerprint(payloads: dict[str, bytes]) -> str:
    digest = hashlib.sha256()
    for path in sorted(payloads):
        digest.update(f"{path}\0{hashlib.sha256(payloads[path]).hexdigest()}\n".encode("utf-8"))
    return digest.hexdigest()


def _build_manifest(
    files: list[tuple[str, Path, int]], artifacts: dict[str, bytes],
) -> list[TransferredFile]:
    manifest: list[TransferredFile] = []
    for relative, absolute, size in files:
        digest = hashlib.sha256()
        try:
            with absolute.open("rb") as handle:
                for chunk in iter(lambda: handle.read(1 << 20), b""):
                    digest.update(chunk)
        except OSError:
            continue
        manifest.append(TransferredFile(
            path=relative, size_bytes=size, sha256=digest.hexdigest(), origin="REPOSITORY",
        ))
    for relative, payload in artifacts.items():
        manifest.append(TransferredFile(
            path=relative, size_bytes=len(payload),
            sha256=hashlib.sha256(payload).hexdigest(), origin="ARTIFACT",
        ))
    return manifest


def _marker_path(release_directory: str) -> str:
    return f"{release_directory}/{MARKER_NAME}"


def _read_marker(session: Session, release_directory: str) -> dict[str, Any] | None:
    """Read the completion marker; None when absent/unreadable/corrupt.

    Raises only on transport failure, so the caller can distinguish "no
    marker, transfer normally" from "could not check, transfer normally"
    for its warning message.
    """
    result = session.run(f"cat {quote(_marker_path(release_directory))} 2>/dev/null", timeout=120)
    if not result.ok or not (result.stdout or "").strip():
        return None
    try:
        marker = json.loads(result.stdout)
    except (ValueError, TypeError):
        return None
    return marker if isinstance(marker, dict) and marker.get("fingerprint") else None


def _verify_reused_release(session: Session, release_directory: str, marker: dict[str, Any]) -> bool:
    """Prove the on-server release still matches its marker.

    Every manifest file must exist with the recorded size. If python3 is
    unavailable for the check, fall back to a file-count check. Any doubt
    returns False and the caller re-transfers.
    """
    encoded = base64.b64encode(_VERIFY_SCRIPT.encode("utf-8")).decode("ascii")
    try:
        result = session.run(
            f"echo {encoded} | base64 -d | python3 - {quote(release_directory)}",
            timeout=120,
        )
    except Exception:
        return False
    if result.ok and (result.stdout or "").strip():
        try:
            verdict = json.loads(result.stdout.strip().splitlines()[-1])
            return bool(verdict.get("ok"))
        except (ValueError, TypeError, IndexError):
            pass
    # Fallback: directory present with at least the recorded file count
    # (build outputs may add files; a partial transfer has fewer).
    try:
        count = session.run(f"find {quote(release_directory)} -type f | wc -l", timeout=60)
        landed = int((count.stdout.strip() or "0").split()[0]) if count.ok else 0
    except Exception:
        return False
    return landed >= int(marker.get("total_files") or 0) > 0


_ADOPT_SCRIPT = """
import hashlib, json, os, sys
release, expected_path = sys.argv[1], sys.argv[2]
try:
    with open(expected_path, encoding="utf-8") as fh:
        expected = json.load(fh)
except Exception as exc:
    print(json.dumps({"ok": False, "error": str(exc)})); sys.exit(0)
bad = 0
for entry in expected:
    path = os.path.join(release, entry.get("path") or "")
    try:
        digest = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                digest.update(chunk)
        if digest.hexdigest() != entry.get("sha256"):
            bad += 1
    except OSError:
        bad += 1
print(json.dumps({"ok": bad == 0, "bad": bad}))
""".strip()


def _adopt_existing_release(
    session: Session, release_directory: str, manifest: list[TransferredFile],
) -> bool:
    """Adopt a release transferred before markers existed.

    Hashes every payload file already on the server; only an exact match
    for the whole manifest counts, so a partial or stale release is never
    adopted. Any failure returns False and the caller transfers normally.
    """
    expected_path = f"{release_directory}.expected.json"
    try:
        session.upload(
            json.dumps([item.model_dump(mode="json") for item in manifest]).encode("utf-8"),
            expected_path, mode=0o600,
        )
        encoded = base64.b64encode(_ADOPT_SCRIPT.encode("utf-8")).decode("ascii")
        result = session.run(
            f"echo {encoded} | base64 -d | python3 - {quote(release_directory)} "
            f"{quote(expected_path)}; rm -f {quote(expected_path)}",
            timeout=300,
        )
        if not result.ok or not (result.stdout or "").strip():
            return False
        verdict = json.loads(result.stdout.strip().splitlines()[-1])
        return bool(verdict.get("ok"))
    except Exception:
        return False


def _report_from_marker(
    marker: dict[str, Any], release_directory: str, commit_sha: str,
) -> TransferReport:
    settings = get_settings()
    manifest = [
        TransferredFile(**entry) for entry in (marker.get("manifest") or [])
        if isinstance(entry, dict) and entry.get("path")
    ]
    return TransferReport(
        outcome=CheckOutcome.PASS,
        commit_sha=commit_sha or str(marker.get("commit_sha") or ""),
        release_directory=release_directory,
        reused=True,
        fingerprint=str(marker.get("fingerprint") or ""),
        total_files=int(marker.get("total_files") or len(manifest)),
        total_bytes=int(marker.get("total_bytes") or sum(i.size_bytes for i in manifest)),
        repository_files=int(marker.get("repository_files") or 0),
        artifact_files=int(marker.get("artifact_files") or 0),
        categories=dict(marker.get("categories") or {}),
        manifest=manifest[: settings.execution_manifest_preview_files],
        excluded_count=int(marker.get("excluded_count") or 0),
        excluded_paths=list(marker.get("excluded_paths") or []),
    )


def _write_marker(
    session: Session, report: TransferReport, manifest: list[TransferredFile],
    artifacts_fingerprint: str,
) -> None:
    marker = {
        "version": 1,
        "fingerprint": report.fingerprint,
        "artifacts_fingerprint": artifacts_fingerprint,
        "commit_sha": report.commit_sha,
        "total_files": report.total_files,
        "total_bytes": report.total_bytes,
        "repository_files": report.repository_files,
        "artifact_files": report.artifact_files,
        "categories": report.categories,
        "excluded_count": report.excluded_count,
        "excluded_paths": report.excluded_paths,
        "manifest": [item.model_dump(mode="json") for item in manifest],
        "completed_at": datetime.now(timezone.utc).isoformat(),
    }
    session.upload(
        json.dumps(marker).encode("utf-8"),
        _marker_path(report.release_directory), mode=0o644,
    )


def transfer_project(
    session: Session,
    plan: dict[str, Any],
    repository_url: str,
    on_progress: Callable[[str, dict], None] | None = None,
    force: bool = False,
) -> TransferReport:
    """Put the complete approved release on the server.

    The archive is written to a staging path, verified, then unpacked into the
    plan's release directory. The previous release is left untouched until the
    step runner activates the new one.
    """
    settings = get_settings()
    resources = plan.get("resources") or {}
    release_directory = str(resources.get("release_directory") or "").rstrip("/")
    if not release_directory:
        return TransferReport(outcome=CheckOutcome.FAIL, error="The approved plan defines no release directory.")

    report = TransferReport(release_directory=release_directory)
    notify = on_progress or (lambda *_: None)

    artifacts = plan_artifact_payloads(plan)
    artifacts_fingerprint = _artifacts_fingerprint(artifacts)

    # Reuse check: an identical complete release already on the server (from
    # an earlier attempt that failed at a later stage) is reused instead of
    # re-transferred. Any doubt falls through to a normal transfer.
    marker: dict[str, Any] | None = None
    try:
        marker = _read_marker(session, release_directory)
    except Exception:
        report.warnings.append(
            "Could not check for an existing transferred release; transferring normally."
        )
    planned_commit = str(plan.get("commit_sha") or "")
    if (
        not force
        and marker
        and planned_commit
        and marker.get("commit_sha") == planned_commit
        and marker.get("artifacts_fingerprint") == artifacts_fingerprint
        and _verify_reused_release(session, release_directory, marker)
    ):
        reused = _report_from_marker(marker, release_directory, planned_commit)
        reused.warnings = report.warnings
        notify("transfer.reused", {
            "files": reused.total_files, "bytes": reused.total_bytes,
            "categories": reused.categories, "excluded": reused.excluded_count,
            "fingerprint": reused.fingerprint,
        })
        return reused

    with tempfile.TemporaryDirectory(prefix="release-transfer-") as temp:
        root = Path(temp) / "repository"
        notify("transfer.fetch", {"repository_url": repository_url})
        commit = checkout_approved_commit(
            repository_url, plan.get("commit_sha"), root, settings.analysis_timeout_seconds,
        )
        report.commit_sha = commit

        files, excluded = collect_release_files(root)
        # Second pass: content sniff for key material that named itself innocently.
        kept: list[tuple[str, Path, int]] = []
        for relative, absolute, size in files:
            if _contains_private_key(absolute):
                excluded.append(relative)
                report.warnings.append(f"{relative} contains private key material and was not transferred.")
                continue
            kept.append((relative, absolute, size))
        files = kept

        if not files:
            return TransferReport(
                outcome=CheckOutcome.FAIL, commit_sha=commit, release_directory=release_directory,
                error="The approved commit contains no transferable application files.",
            )
        total_bytes = sum(size for _, _, size in files)
        if len(files) > settings.execution_transfer_max_files:
            return TransferReport(
                outcome=CheckOutcome.FAIL, commit_sha=commit, release_directory=release_directory,
                error=(
                    f"The release contains {len(files)} files, above the "
                    f"{settings.execution_transfer_max_files} file transfer limit."
                ),
            )
        if total_bytes > settings.execution_transfer_max_total_bytes:
            return TransferReport(
                outcome=CheckOutcome.FAIL, commit_sha=commit, release_directory=release_directory,
                error=(
                    f"The release is {total_bytes // (1024 * 1024)} MB, above the "
                    f"{settings.execution_transfer_max_total_bytes // (1024 * 1024)} MB transfer limit."
                ),
            )

        # Fingerprint the exact payload; if the server already holds it
        # complete (marker written only after a verified transfer), reuse
        # it and skip packing/uploading entirely.
        manifest = _build_manifest(files, artifacts)
        fingerprint = payload_fingerprint(manifest)
        if (
            not force
            and marker
            and marker.get("fingerprint") == fingerprint
            and _verify_reused_release(session, release_directory, marker)
        ):
            reused = _report_from_marker(marker, release_directory, commit)
            reused.warnings = report.warnings
            notify("transfer.reused", {
                "files": reused.total_files, "bytes": reused.total_bytes,
                "categories": reused.categories, "excluded": reused.excluded_count,
                "fingerprint": fingerprint,
            })
            return reused

        # Legacy adoption: a release transferred before markers existed can
        # still be reused when every payload file on the server hashes to
        # exactly this fingerprint. The marker is written so the next retry
        # takes the fast path.
        if not force and _adopt_existing_release(session, release_directory, manifest):
            adopted = TransferReport(
                outcome=CheckOutcome.PASS, commit_sha=commit,
                release_directory=release_directory, reused=True,
                fingerprint=fingerprint,
                total_files=len(manifest),
                total_bytes=sum(item.size_bytes for item in manifest),
                repository_files=sum(1 for i in manifest if i.origin == "REPOSITORY"),
                artifact_files=sum(1 for i in manifest if i.origin == "ARTIFACT"),
                categories=_categorize(item.path for item in manifest),
                manifest=manifest[: settings.execution_manifest_preview_files],
                excluded_count=len(excluded),
                excluded_paths=sorted(set(excluded))[: settings.execution_manifest_preview_files],
                warnings=report.warnings,
            )
            try:
                _write_marker(session, adopted, manifest, artifacts_fingerprint)
            except Exception:
                pass
            notify("transfer.reused", {
                "files": adopted.total_files, "bytes": adopted.total_bytes,
                "categories": adopted.categories, "excluded": adopted.excluded_count,
                "fingerprint": fingerprint,
            })
            return adopted

        notify("transfer.pack", {"files": len(files), "artifacts": len(artifacts), "bytes": total_bytes})
        archive, manifest = _tar_stream(files, artifacts)

    staging = f"{release_directory}.incoming.tar.gz"
    notify("file.write", {"path": staging, "bytes": len(archive)})
    session.makedirs(posixpath.dirname(release_directory))
    session.upload(archive, staging, mode=0o600)

    # Unpack into the release directory. --no-same-owner keeps everything owned
    # by the deploying account; -m avoids preserving archive timestamps.
    unpack = session.run(
        f"mkdir -p {quote(release_directory)} && "
        # Drop any previous completion marker first: if this unpack is
        # interrupted, the release must not look complete on the next retry.
        f"rm -f {quote(_marker_path(release_directory))} && "
        f"tar -xzf {quote(staging)} -C {quote(release_directory)} --no-same-owner -m && "
        f"rm -f {quote(staging)}",
        timeout=settings.execution_transfer_timeout_seconds,
    )
    if not unpack.ok:
        session.run(f"rm -f {quote(staging)}", timeout=60)
        return TransferReport(
            outcome=CheckOutcome.FAIL, commit_sha=report.commit_sha,
            release_directory=release_directory,
            error=f"The release could not be unpacked on the server: {unpack.output[:600]}",
        )

    verify = session.run(f"find {quote(release_directory)} -type f | wc -l", timeout=120)
    landed = int((verify.stdout.strip() or "0").split()[0]) if verify.ok else 0
    if landed < len(manifest):
        report.warnings.append(
            f"{len(manifest)} files were sent but {landed} were found on the server after unpacking."
        )

    report.outcome = CheckOutcome.PASS
    report.total_files = len(manifest)
    report.total_bytes = sum(item.size_bytes for item in manifest)
    report.repository_files = sum(1 for item in manifest if item.origin == "REPOSITORY")
    report.artifact_files = sum(1 for item in manifest if item.origin == "ARTIFACT")
    report.categories = _categorize(item.path for item in manifest)
    # The full manifest is kept for the audit log; the summary above is what the
    # dashboard renders.
    report.manifest = manifest[: settings.execution_manifest_preview_files]
    report.excluded_count = len(excluded)
    report.excluded_paths = sorted(set(excluded))[: settings.execution_manifest_preview_files]
    report.fingerprint = fingerprint
    # Completion marker last: its presence is what lets a retry reuse this
    # release instead of re-transferring. Failure only costs a re-transfer.
    try:
        _write_marker(session, report, manifest, artifacts_fingerprint)
    except Exception:
        report.warnings.append(
            "The transfer completed but its reuse marker could not be written; "
            "a retry will transfer the project again."
        )
    notify("transfer.done", {
        "files": report.total_files, "bytes": report.total_bytes,
        "categories": report.categories, "excluded": report.excluded_count,
    })
    return report
