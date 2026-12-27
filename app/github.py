from __future__ import annotations

import json
import logging
import re
import ssl
import time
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
    pass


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


def fetch_metadata(repository: RepositoryRef) -> dict:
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
            if exc.code == 403 and (
                exc.headers.get("X-RateLimit-Remaining") == "0"
                or "rate limit" in str(exc).lower()
            ):
                raise GitHubRateLimitError(
                    "GitHub API rate limit reached. Try again later or configure GITHUB_TOKEN."
                ) from exc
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
        if exc.code == 403 and exc.headers.get("X-RateLimit-Remaining") == "0":
            raise GitHubRateLimitError(
                "GitHub API rate limit reached. Try again later or configure GITHUB_TOKEN.") from exc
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
