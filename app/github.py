from __future__ import annotations

import json
import logging
import os
import re
import shutil
import ssl
import subprocess
import threading
import time
from pathlib import Path
from dataclasses import dataclass
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen

try:
    from .config import get_settings
except ImportError:
    from config import get_settings

logger = logging.getLogger(__name__)
_REPOSITORY = re.compile(r"^(?P<owner>[A-Za-z0-9][A-Za-z0-9_.-]{0,38})/(?P<repo>[A-Za-z0-9_.-]{1,100})$")

# Transient error substrings that indicate a retryable network/TLS failure.
_TRANSIENT_MARKERS = (
    "timed out",
    "timeout",
    "connection reset",
    "connection refused",
    "connection aborted",
    "connection closed",
    "eof!",
    "broken pipe",
    "network is unreachable",
    "no route to host",
    "name or service not known",
    "could not resolve host",
    "ssl: wrong_version_number",
    "_ssl.c:",
)


class RepositoryUrlError(ValueError):
    pass


class RepositoryNotFound(LookupError):
    pass


class BranchNotFound(LookupError):
    pass


class GitHubRateLimitError(RuntimeError):
    """GitHub REST API quota exhausted.

    Carries the reset moment so callers/UI can show an exact retry
    countdown instead of a bare failure. Deployment of public repos
    does not depend on the REST API (git ls-remote/clone), so this is
    only raised when neither git nor a cached metadata copy can answer.
    """

    def __init__(self, message: str, *, reset_at: float | None = None,
                 retry_after_seconds: int | None = None):
        super().__init__(message)
        self.reset_at = reset_at
        if retry_after_seconds is None and reset_at:
            retry_after_seconds = max(1, int(reset_at - time.time()))
        self.retry_after_seconds = retry_after_seconds or 60


class GitHubFetchError(RuntimeError):
    pass


class GitHubTimeoutError(GitHubFetchError):
    pass


@dataclass(frozen=True)
class RepositoryRef:
    owner: str
    repo: str
    normalized_url: str


def _parts_from_url(value: str) -> tuple[str, str] | None:
    parsed = urlsplit(value)
    if parsed.scheme == "https" and parsed.hostname == "github.com" and not parsed.username:
        if parsed.port is not None or parsed.query or parsed.fragment:
            return None
        path = parsed.path.strip("/")
    elif parsed.scheme == "ssh" and parsed.hostname == "github.com" and parsed.username == "git":
        if parsed.port not in (None, 22) or parsed.query or parsed.fragment:
            return None
        path = parsed.path.strip("/")
    else:
        return None
    if path.endswith(".git"):
        path = path[:-4]
    match = _REPOSITORY.fullmatch(path)
    return (match.group("owner"), match.group("repo")) if match else None


def parse_repository_url(value: str) -> RepositoryRef:
    raw = value.strip()
    # urlsplit parses git@github.com:owner/repo as a path, so handle the only
    # supported SCP-style SSH form explicitly and keep all other hosts rejected.
    if raw.lower().startswith("git@github.com:"):
        parts = ("git", raw.split(":", 1)[1])
        path = parts[1].strip("/")
        if path.endswith(".git"):
            path = path[:-4]
        match = _REPOSITORY.fullmatch(path)
        parsed_parts = (match.group("owner"), match.group("repo")) if match else None
    else:
        parsed_parts = _parts_from_url(raw)
    if not parsed_parts:
        raise RepositoryUrlError("Enter a GitHub HTTPS or SSH repository URL, such as https://github.com/owner/repo.")
    owner, repo = parsed_parts
    return RepositoryRef(owner, repo, f"https://github.com/{owner}/{repo}")


# ---------------------------------------------------------------------------
# Git-first repository access (no REST API quota)
#
# Public-repository validation, default-branch and branch/commit lookup are
# done with ``git ls-remote`` -- the same transport the clone uses -- so the
# unauthenticated REST quota (60/hour/IP) can never block a deployment.
# The REST API is optional enrichment only (description/stars/language),
# cached with ETag conditional requests; any API failure (including rate
# limiting) degrades to git-derived metadata instead of failing.
# ---------------------------------------------------------------------------

_CACHE_LOCK = threading.Lock()
_METADATA_CACHE: dict[str, dict] = {}


def _cache_path() -> Path:
    return Path(__file__).resolve().parent.parent / "data" / "github_metadata_cache.json"


def _cache_ttl(settings) -> int:
    ttl = getattr(settings, "github_cache_ttl_seconds", 3600)
    return ttl if isinstance(ttl, int) and ttl > 0 else 0


def _load_cache() -> dict:
    try:
        data = json.loads(_cache_path().read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _cache_get(key: str) -> dict | None:
    with _CACHE_LOCK:
        entry = _METADATA_CACHE.get(key)
        if entry is None:
            entry = _load_cache().get(key)
            if isinstance(entry, dict):
                _METADATA_CACHE[key] = entry
        return entry if isinstance(entry, dict) else None


def _cache_put(key: str, entry: dict) -> None:
    with _CACHE_LOCK:
        _METADATA_CACHE[key] = entry
        try:
            path = _cache_path()
            path.parent.mkdir(parents=True, exist_ok=True)
            stored = _load_cache()
            stored[key] = entry
            path.write_text(json.dumps(stored), encoding="utf-8")
        except OSError:
            logger.debug("GitHub metadata cache could not be persisted", exc_info=True)


def _clear_metadata_cache() -> None:
    with _CACHE_LOCK:
        _METADATA_CACHE.clear()
        try:
            _cache_path().unlink(missing_ok=True)
        except OSError:
            pass


def _git_env(settings) -> dict:
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    token = str(getattr(settings, "github_token", "") or "").strip()
    if token:
        # Authenticate git transport without putting the token in the URL,
        # argv, or logs: an extraheader via environment config.
        import base64
        basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
        env["GIT_CONFIG_COUNT"] = "1"
        env["GIT_CONFIG_KEY_0"] = "http.https://github.com/.extraheader"
        env["GIT_CONFIG_VALUE_0"] = f"AUTHORIZATION: basic {basic}"
    return env


def _ls_remote(repository: RepositoryRef, settings, *refs: str) -> dict | None:
    """Return {default_branch, branches:{name:sha}, head_sha} via git.

    None means git could not answer (no git binary, network failure);
    callers then fall back to the REST API. A reachable-but-empty repo
    returns empty branches. RepositoryNotFound is raised only when git
    clearly reports the repository does not exist / is not accessible
    AND no token is configured to retry with (private repos need one).
    """
    if getattr(settings, "github_prefer_git", True) is not True:
        return None
    if not shutil.which("git"):
        return None
    timeout = max(5, min(30, int(getattr(settings, "github_timeout_seconds", 30) or 30)))
    cmd = ["git", "ls-remote", "--symref", repository.normalized_url,
           *(refs or ("HEAD", "refs/heads/*"))]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=timeout, env=_git_env(settings))
    except (OSError, subprocess.TimeoutExpired):
        logger.warning("git ls-remote unavailable for %s/%s; falling back to API",
                       repository.owner, repository.repo)
        return None
    if proc.returncode != 0:
        err = (proc.stderr or "").lower()
        if "repository not found" in err or "not found" in err:
            raise RepositoryNotFound(
                "Repository was not found or is private. For a private "
                "repository, configure GITHUB_TOKEN (fine-grained, "
                "read-only) and retry.")
        logger.warning("git ls-remote failed for %s/%s; falling back to API",
                       repository.owner, repository.repo)
        return None
    default_branch = None
    branches: dict[str, str] = {}
    head_sha = None
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line.startswith("ref: refs/heads/") and line.endswith("HEAD"):
            default_branch = line[len("ref: refs/heads/"):-len("HEAD")].strip()
            continue
        parts = line.split()
        if len(parts) != 2 or not re.fullmatch(r"[0-9a-f]{40}", parts[0]):
            continue
        sha, ref = parts
        if ref == "HEAD":
            head_sha = sha
        elif ref.startswith("refs/heads/"):
            branches[ref[len("refs/heads/"):]] = sha
    if default_branch is None and branches:
        default_branch = "main" if "main" in branches else sorted(branches)[0]
    return {"default_branch": default_branch, "branches": branches,
            "head_sha": head_sha}


def _rate_limit_error(exc: HTTPError) -> GitHubRateLimitError:
    reset_raw = exc.headers.get("X-RateLimit-Reset") if exc.headers else None
    retry_raw = exc.headers.get("Retry-After") if exc.headers else None
    reset_at = None
    retry_after = None
    try:
        if reset_raw:
            reset_at = float(reset_raw)
    except (TypeError, ValueError):
        pass
    try:
        if retry_raw:
            retry_after = int(retry_raw)
    except (TypeError, ValueError):
        pass
    if retry_after is None and reset_at:
        retry_after = max(1, int(reset_at - time.time()))
    wait = retry_after or 60
    return GitHubRateLimitError(
        f"GitHub API rate limit reached; it resets in about {wait} seconds. "
        "Public repositories deploy without the API; configure GITHUB_TOKEN "
        "(fine-grained, read-only) for private repositories and higher limits.",
        reset_at=reset_at, retry_after_seconds=wait)


def _is_rate_limited(exc: HTTPError) -> bool:
    if exc.code not in (403, 429):
        return False
    remaining = exc.headers.get("X-RateLimit-Remaining") if exc.headers else None
    return remaining == "0" or exc.code == 429 or "rate limit" in str(exc).lower()


def _api_enrichment(repository: RepositoryRef, settings) -> tuple[dict, dict]:
    """Best-effort REST enrichment. Returns (fields, status).

    Never raises for rate limiting/network/HTTP errors: status reports
    degraded + retry countdown so the UI can say exactly what happened
    while deployment proceeds on git-derived data.
    """
    key = f"{repository.owner}/{repository.repo}".lower()
    ttl = _cache_ttl(settings)
    cached = _cache_get(key) if ttl else None
    now = time.time()
    if cached and ttl and now - float(cached.get("fetched_at") or 0) < ttl:
        return dict(cached.get("fields") or {}), {"source": "cache", "degraded": False}
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "LaunchForge"}
    token = str(getattr(settings, "github_token", "") or "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if cached and cached.get("etag"):
        headers["If-None-Match"] = str(cached["etag"])
    api_url = (f"https://api.github.com/repos/{quote(repository.owner)}/"
               f"{quote(repository.repo)}")
    timeout = max(5, int(getattr(settings, "github_timeout_seconds", 30) or 30))
    try:
        with urlopen(Request(api_url, headers=headers), timeout=timeout) as response:
            data = json.loads(response.read().decode("utf-8"))
            etag = response.headers.get("ETag") if getattr(response, "headers", None) else None
    except HTTPError as exc:
        if exc.code == 304 and cached:
            refreshed = {**cached, "fetched_at": now}
            if ttl:
                _cache_put(key, refreshed)
            return dict(cached.get("fields") or {}), {"source": "cache-etag", "degraded": False}
        if _is_rate_limited(exc):
            err = _rate_limit_error(exc)
            logger.warning("GitHub API rate limited; continuing with git metadata "
                           "(resets in ~%ss)", err.retry_after_seconds)
            fields = dict(cached.get("fields") or {}) if cached else {}
            return fields, {"source": "git", "degraded": True,
                            "rate_limited": True,
                            "retry_after_seconds": err.retry_after_seconds,
                            "reset_at": err.reset_at}
        logger.warning("GitHub enrichment HTTP %s; continuing with git metadata", exc.code)
        return (dict(cached.get("fields") or {}) if cached else {}), \
            {"source": "git", "degraded": True}
    except (URLError, TimeoutError, OSError, json.JSONDecodeError):
        logger.warning("GitHub enrichment unreachable; continuing with git metadata")
        return (dict(cached.get("fields") or {}) if cached else {}), \
            {"source": "git", "degraded": True}
    fields = {
        "description": data.get("description"),
        "language": data.get("language") or "Unknown",
        "stars": int(data.get("stargazers_count") or 0),
        "forks": int(data.get("forks_count") or 0),
        "size": int(data.get("size") or 0),
        "last_commit": data.get("pushed_at") or data.get("updated_at"),
        "visibility": data.get("visibility") or ("private" if data.get("private") else "public"),
        "archived": bool(data.get("archived")),
        "api_default_branch": data.get("default_branch"),
    }
    if ttl:
        _cache_put(key, {"fields": fields, "etag": etag, "fetched_at": now})
    return fields, {"source": "api", "degraded": False}


def _fetch_metadata_via_api(repository: RepositoryRef) -> dict:
    settings = get_settings()
    api_url = f"https://api.github.com/repos/{quote(repository.owner)}/{quote(repository.repo)}"
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "AI-Hosting-Platform"}
    if settings.github_token.strip():
        headers["Authorization"] = f"Bearer {settings.github_token.strip()}"
    timeout = max(5, settings.github_timeout_seconds)
    max_attempts = max(1, settings.github_retry_attempts)
    last_exc: BaseException | None = None
    for attempt in range(1, max_attempts + 1):
        try:
            with urlopen(Request(api_url, headers=headers), timeout=timeout) as response:
                data = json.loads(response.read().decode("utf-8"))
            break
        except HTTPError as exc:
            if exc.code == 404:
                raise RepositoryNotFound("Repository was not found or is private.") from exc
            if _is_rate_limited(exc):
                raise _rate_limit_error(exc) from exc
            if exc.code in (502, 503, 504) and attempt < max_attempts:
                logger.warning(
                    "GitHub metadata request got HTTP %s on attempt %d/%d; retrying",
                    exc.code, attempt, max_attempts,
                )
                time.sleep(min(2 ** attempt, 8))
                continue
            logger.exception("GitHub metadata request failed with HTTP %s", exc.code)
            raise GitHubFetchError("GitHub could not return repository metadata.") from exc
        except (TimeoutError, ssl.SSLError) as exc:
            last_exc = exc
            if attempt < max_attempts:
                logger.warning(
                    "GitHub metadata request timed out on attempt %d/%d; retrying",
                    attempt, max_attempts,
                )
                time.sleep(min(2 ** attempt, 8))
                continue
            logger.warning("GitHub metadata request timed out after %d attempt(s)", max_attempts)
            raise GitHubTimeoutError(
                f"GitHub metadata request failed after {max_attempts} attempt(s): "
                "TLS handshake timed out while connecting to GitHub."
            ) from exc
        except (URLError, OSError) as exc:
            err_text = str(exc).lower()
            is_transient = any(marker in err_text for marker in _TRANSIENT_MARKERS)
            if is_transient and attempt < max_attempts:
                logger.warning(
                    "GitHub metadata request failed on attempt %d/%d (%s); retrying",
                    attempt, max_attempts, type(exc).__name__,
                )
                time.sleep(min(2 ** attempt, 8))
                continue
            last_exc = exc
            if attempt >= max_attempts:
                break
            logger.exception("GitHub metadata request failed")
            raise GitHubFetchError("GitHub could not be reached. Please try again.") from exc
        except json.JSONDecodeError as exc:
            logger.exception("GitHub metadata request returned invalid JSON")
            raise GitHubFetchError("GitHub returned an invalid response.") from exc
    else:
        if last_exc is not None:
            raise GitHubFetchError(
                f"GitHub metadata request failed after {max_attempts} attempt(s): {last_exc}"
            ) from last_exc
    empty_repo = _repository_is_empty(repository, data.get("default_branch"), headers, timeout)
    return {
        "owner": repository.owner,
        "repo": repository.repo,
        "description": data.get("description"),
        "language": data.get("language") or "Unknown",
        "stars": int(data.get("stargazers_count") or 0),
        "forks": int(data.get("forks_count") or 0),
        "size": int(data.get("size") or 0),
        "default_branch": data.get("default_branch"),
        "last_commit": data.get("pushed_at") or data.get("updated_at"),
        "visibility": data.get("visibility") or ("private" if data.get("private") else "public"),
        "archived": bool(data.get("archived")),
        "empty_repo": empty_repo,
        "url": repository.normalized_url,
    }


def fetch_metadata(repository: RepositoryRef) -> dict:
    """Repository metadata, git-first.

    Existence, default branch, branch list and emptiness come from
    ``git ls-remote`` (no REST quota). Description/stars/language are
    optional cached REST enrichment; rate limiting degrades those fields
    only and never blocks validation or deployment of a public repo.
    """
    settings = get_settings()
    git_info = _ls_remote(repository, settings)
    if git_info is None:
        return _fetch_metadata_via_api(repository)
    fields, status = _api_enrichment(repository, settings)
    branches = git_info["branches"]
    return {
        "owner": repository.owner,
        "repo": repository.repo,
        "description": fields.get("description"),
        "language": fields.get("language") or "Unknown",
        "stars": int(fields.get("stars") or 0),
        "forks": int(fields.get("forks") or 0),
        "size": int(fields.get("size") or 0),
        "default_branch": git_info["default_branch"] or fields.get("api_default_branch"),
        "branches": sorted(branches),
        "head_commit_sha": git_info["head_sha"],
        "last_commit": fields.get("last_commit"),
        "visibility": fields.get("visibility") or "public",
        "archived": bool(fields.get("archived")),
        "empty_repo": not branches,
        "url": repository.normalized_url,
        "metadata_source": status.get("source", "git"),
        "metadata_degraded": bool(status.get("degraded")),
        "api_rate_limited": bool(status.get("rate_limited")),
        "api_retry_after_seconds": status.get("retry_after_seconds"),
        "api_rate_limit_reset_at": status.get("reset_at"),
    }


_BRANCH = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,200}$")


def validate_branch_name(branch: str) -> str:
    """Reject anything that is not a plain git branch name."""
    branch = str(branch or "").strip()
    if (not _BRANCH.match(branch) or ".." in branch or branch.endswith("/")
            or branch.endswith(".lock") or "//" in branch):
        raise BranchNotFound("Enter a valid branch name, such as main.")
    return branch


def fetch_branch(repository: RepositoryRef, branch: str) -> dict:
    """Verify the explicitly selected branch exists; return its commit.

    Deployment must never silently fall back to another branch: a
    missing branch is a hard validation error before any job exists.
    """
    branch = validate_branch_name(branch)
    settings = get_settings()
    git_info = _ls_remote(repository, settings, f"refs/heads/{branch}")
    if git_info is not None:
        sha = git_info["branches"].get(branch)
        if not sha:
            raise BranchNotFound(
                f"Branch '{branch}' does not exist in "
                f"{repository.owner}/{repository.repo}.")
        return {"branch": branch, "commit_sha": sha}
    api_url = (f"https://api.github.com/repos/{quote(repository.owner)}/"
               f"{quote(repository.repo)}/branches/{quote(branch, safe='')}")
    headers = {"Accept": "application/vnd.github+json",
               "User-Agent": "AI-Hosting-Platform"}
    if settings.github_token.strip():
        headers["Authorization"] = f"Bearer {settings.github_token.strip()}"
    timeout = max(5, settings.github_timeout_seconds)
    try:
        with urlopen(Request(api_url, headers=headers), timeout=timeout) as response:
            data = json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        if exc.code == 404:
            raise BranchNotFound(
                f"Branch '{branch}' does not exist in "
                f"{repository.owner}/{repository.repo}.") from exc
        if _is_rate_limited(exc):
            raise _rate_limit_error(exc) from exc
        raise GitHubFetchError("GitHub could not verify the selected branch.") from exc
    except (URLError, TimeoutError, OSError) as exc:
        raise GitHubFetchError("GitHub could not be reached to verify the branch.") from exc
    except json.JSONDecodeError as exc:
        raise GitHubFetchError("GitHub returned an invalid branch response.") from exc
    sha = ((data.get("commit") or {}).get("sha") or "").strip()
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise GitHubFetchError("GitHub returned no commit for the selected branch.")
    return {"branch": branch, "commit_sha": sha}


def _repository_is_empty(repository: RepositoryRef, default_branch: str | None, headers: dict[str, str], timeout: int = 30) -> bool:
    """Use the contents API instead of repository ``size`` for this flag.

    GitHub can return a zero size for repositories whose metadata is freshly
    indexed, even when their default branch contains files.
    """
    if not default_branch:
        return True
    contents_url = f"https://api.github.com/repos/{quote(repository.owner)}/{quote(repository.repo)}/contents?ref={quote(default_branch)}"
    try:
        with urlopen(Request(contents_url, headers=headers), timeout=timeout) as response:
            contents = json.loads(response.read().decode("utf-8"))
        return isinstance(contents, list) and len(contents) == 0
    except HTTPError as exc:
        if exc.code == 404:
            return True
        logger.warning("Could not inspect GitHub repository contents; treating it as non-empty")
        return False
    except (URLError, TimeoutError, OSError, json.JSONDecodeError):
        logger.warning("Could not inspect GitHub repository contents; treating it as non-empty")
        return False
