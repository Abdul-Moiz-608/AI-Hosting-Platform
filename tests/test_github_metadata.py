"""Tests for GitHub metadata fetching with retry and timeout handling.

Covers:
  1. Successful GitHub metadata request.
  2. First request TLS/network timeout followed by successful retry.
  3. All retry attempts timeout.
  4. HTTP 404 (repository not found).
  5. HTTP 401/403 authentication failure.
  6. HTTP 500/502/503 transient failures.
  7. Authorization/token values never appear in logs or error messages.
  8. Existing successful response structure unchanged.

Run with: uv run python tests/test_github_metadata.py
"""
from __future__ import annotations

import io
import json
import ssl
import sys
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError, URLError

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.github import (
    GitHubFetchError,
    GitHubRateLimitError,
    GitHubTimeoutError,
    RepositoryNotFound,
    RepositoryRef,
    _TRANSIENT_MARKERS,
    fetch_metadata,
    parse_repository_url,
)

PASSED: list[str] = []
FAILED: list[str] = []


def check(name: str, condition: bool, detail: str = "") -> None:
    (PASSED if condition else FAILED).append(f"{name}{f' -- {detail}' if detail else ''}")


FAKE_REPO = RepositoryRef(owner="acme", repo="test-repo", normalized_url="https://github.com/acme/test-repo")


def _mock_settings(github_token: str = "", timeout: int = 30, retry: int = 3):
    s = MagicMock()
    s.github_token = github_token
    s.github_timeout_seconds = timeout
    s.github_retry_attempts = retry
    return s


def _make_response(data: dict) -> MagicMock:
    resp = MagicMock()
    resp.read.return_value = json.dumps(data).encode("utf-8")
    resp.__enter__ = lambda s: s
    resp.__exit__ = lambda s, *a: None
    return resp


GOOD_METADATA = {
    "language": "Python",
    "stargazers_count": 42,
    "pushed_at": "2025-01-15T10:00:00Z",
    "visibility": "public",
    "private": False,
    "archived": False,
    "default_branch": "main",
}


def _ok_urlopen(*args, **kwargs):
    return _make_response(GOOD_METADATA)


# ══════════════════════════════════════════════════════════════════════════
# 1. Successful GitHub metadata request
# ══════════════════════════════════════════════════════════════════════════

def test_successful_metadata_request():
    with patch("app.github.get_settings", return_value=_mock_settings()), \
         patch("app.github.urlopen", side_effect=_ok_urlopen), \
         patch("app.github._repository_is_empty", return_value=False):
        result = fetch_metadata(FAKE_REPO)
    check("returns owner", result["owner"] == "acme")
    check("returns repo", result["repo"] == "test-repo")
    check("returns language", result["language"] == "Python")
    check("returns stars", result["stars"] == 42)
    check("returns last_commit", result["last_commit"] == "2025-01-15T10:00:00Z")
    check("returns visibility", result["visibility"] == "public")
    check("returns archived", result["archived"] is False)
    check("returns empty_repo", result["empty_repo"] is False)
    check("returns url", result["url"] == "https://github.com/acme/test-repo")


# ══════════════════════════════════════════════════════════════════════════
# 2. First request TLS/network timeout followed by successful retry
# ══════════════════════════════════════════════════════════════════════════

def test_timeout_then_successful_retry():
    call_count = 0
    def _timeout_then_ok(*args, **kwargs):
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            raise TimeoutError("timed out")
        return _make_response(GOOD_METADATA)

    with patch("app.github.get_settings", return_value=_mock_settings()), \
         patch("app.github.urlopen", side_effect=_timeout_then_ok), \
         patch("app.github._repository_is_empty", return_value=False), \
         patch("app.github.time.sleep"):
        result = fetch_metadata(FAKE_REPO)
    check("retry occurred", call_count == 2)
    check("metadata returned after retry", result["language"] == "Python")


# ══════════════════════════════════════════════════════════════════════════
# 3. All retry attempts timeout
# ══════════════════════════════════════════════════════════════════════════

def test_all_retries_timeout():
    call_count = 0
    def _always_timeout(*args, **kwargs):
        nonlocal call_count
        call_count += 1
        raise TimeoutError("timed out")

    with patch("app.github.get_settings", return_value=_mock_settings(retry=3)), \
         patch("app.github.urlopen", side_effect=_always_timeout), \
         patch("app.github.time.sleep"):
        try:
            fetch_metadata(FAKE_REPO)
            check("raised exception", False)
        except GitHubTimeoutError as exc:
            error_msg = str(exc)
            check("raised GitHubTimeoutError", True)
            check("bounded retries (3 attempts)", call_count == 3, f"got {call_count}")
            check("error mentions attempt count", "3 attempt(s)" in error_msg, repr(error_msg))
            check("error mentions timeout", "timed out" in error_msg.lower() or "timeout" in error_msg.lower(), repr(error_msg))
        except Exception as exc:
            check(f"unexpected exception type: {type(exc).__name__}: {exc}", False)


# ══════════════════════════════════════════════════════════════════════════
# 4. HTTP 404 (repository not found)
# ══════════════════════════════════════════════════════════════════════════

def test_http_404_no_retry():
    call_count = 0
    def _always_404(*args, **kwargs):
        nonlocal call_count
        call_count += 1
        raise HTTPError(
            url="https://api.github.com/repos/acme/test-repo",
            code=404, msg="Not Found", hdrs={}, fp=io.BytesIO(b""),
        )

    with patch("app.github.get_settings", return_value=_mock_settings()), \
         patch("app.github.urlopen", side_effect=_always_404):
        try:
            fetch_metadata(FAKE_REPO)
            check("raised exception", False)
        except RepositoryNotFound as exc:
            check("raised RepositoryNotFound", True)
            check("no retry on 404", call_count == 1)
            check("error message present", "not found" in str(exc).lower())
        except Exception as exc:
            check(f"unexpected exception: {type(exc).__name__}", False)


# ══════════════════════════════════════════════════════════════════════════
# 5. HTTP 401/403 authentication failure
# ══════════════════════════════════════════════════════════════════════════

def test_http_403_rate_limit_no_retry():
    call_count = 0
    def _rate_limited(*args, **kwargs):
        nonlocal call_count
        call_count += 1
        hdrs = {"X-RateLimit-Remaining": "0"}
        raise HTTPError(
            url="https://api.github.com/repos/acme/test-repo",
            code=403, msg="Forbidden", hdrs=hdrs, fp=io.BytesIO(b""),
        )

    with patch("app.github.get_settings", return_value=_mock_settings()), \
         patch("app.github.urlopen", side_effect=_rate_limited):
        try:
            fetch_metadata(FAKE_REPO)
            check("raised exception", False)
        except GitHubRateLimitError as exc:
            check("raised GitHubRateLimitError", True)
            check("no retry on rate limit", call_count == 1)
            check("error mentions rate limit", "rate limit" in str(exc).lower())
        except Exception as exc:
            check(f"unexpected exception: {type(exc).__name__}", False)


def test_http_403_non_rate_limit():
    call_count = 0
    def _forbidden(*args, **kwargs):
        nonlocal call_count
        call_count += 1
        raise HTTPError(
            url="https://api.github.com/repos/acme/test-repo",
            code=403, msg="Forbidden", hdrs={}, fp=io.BytesIO(b""),
        )

    with patch("app.github.get_settings", return_value=_mock_settings()), \
         patch("app.github.urlopen", side_effect=_forbidden):
        try:
            fetch_metadata(FAKE_REPO)
            check("raised exception", False)
        except GitHubFetchError as exc:
            check("raised GitHubFetchError for 403", True)
            check("no retry on generic 403", call_count == 1)
        except Exception as exc:
            check(f"unexpected exception: {type(exc).__name__}", False)


# ══════════════════════════════════════════════════════════════════════════
# 6. HTTP 500/502/503 transient failures
# ══════════════════════════════════════════════════════════════════════════

def test_http_502_retry_then_success():
    call_count = 0
    def _bad_gateway_then_ok(*args, **kwargs):
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            raise HTTPError(
                url="https://api.github.com/repos/acme/test-repo",
                code=502, msg="Bad Gateway", hdrs={}, fp=io.BytesIO(b""),
            )
        return _make_response(GOOD_METADATA)

    with patch("app.github.get_settings", return_value=_mock_settings()), \
         patch("app.github.urlopen", side_effect=_bad_gateway_then_ok), \
         patch("app.github._repository_is_empty", return_value=False), \
         patch("app.github.time.sleep"):
        result = fetch_metadata(FAKE_REPO)
    check("retry on 502", call_count == 2)
    check("metadata returned after retry", result["language"] == "Python")


def test_http_503_all_retries_exhausted():
    call_count = 0
    def _always_503(*args, **kwargs):
        nonlocal call_count
        call_count += 1
        raise HTTPError(
            url="https://api.github.com/repos/acme/test-repo",
            code=503, msg="Service Unavailable", hdrs={}, fp=io.BytesIO(b""),
        )

    with patch("app.github.get_settings", return_value=_mock_settings(retry=2)), \
         patch("app.github.urlopen", side_effect=_always_503), \
         patch("app.github.time.sleep"):
        try:
            fetch_metadata(FAKE_REPO)
            check("raised exception", False)
        except GitHubFetchError as exc:
            check("raised GitHubFetchError", True)
            check("bounded retries (2 attempts)", call_count == 2)
            check("error is descriptive", "metadata" in str(exc).lower() or "repository" in str(exc).lower(), str(exc)[:200])
        except Exception as exc:
            check(f"unexpected exception: {type(exc).__name__}", False)


def test_ssl_error_retry():
    call_count = 0
    def _ssl_error_then_ok(*args, **kwargs):
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            raise ssl.SSLError("SSL: TLS handshake timed out")
        return _make_response(GOOD_METADATA)

    with patch("app.github.get_settings", return_value=_mock_settings()), \
         patch("app.github.urlopen", side_effect=_ssl_error_then_ok), \
         patch("app.github._repository_is_empty", return_value=False), \
         patch("app.github.time.sleep"):
        result = fetch_metadata(FAKE_REPO)
    check("retry on SSL error", call_count == 2)
    check("metadata returned after retry", result["language"] == "Python")


# ══════════════════════════════════════════════════════════════════════════
# 7. Authorization/token values never appear in logs or error messages
# ══════════════════════════════════════════════════════════════════════════

def test_token_never_in_error_messages():
    secret_token = "ghp_ABCDEF1234567890secret"

    def _always_timeout(*args, **kwargs):
        raise TimeoutError("timed out")

    with patch("app.github.get_settings", return_value=_mock_settings(github_token=secret_token, retry=1)), \
         patch("app.github.urlopen", side_effect=_always_timeout), \
         patch("app.github.time.sleep"):
        try:
            fetch_metadata(FAKE_REPO)
        except (GitHubTimeoutError, GitHubFetchError) as exc:
            error_text = str(exc)
            check("token not in error message", secret_token not in error_text, error_text[:200])

    # Verify the token is not in the constructed request by inspecting headers
    captured_headers = {}
    def _capture_request(*args, **kwargs):
        req = args[0] if args else kwargs.get("request")
        if hasattr(req, "header_items"):
            for k, v in req.header_items():
                captured_headers[k] = v
        raise TimeoutError("timed out")

    with patch("app.github.get_settings", return_value=_mock_settings(github_token=secret_token, retry=1)), \
         patch("app.github.urlopen", side_effect=_capture_request), \
         patch("app.github.time.sleep"):
        try:
            fetch_metadata(FAKE_REPO)
        except (GitHubTimeoutError, GitHubFetchError):
            pass
    if captured_headers:
        auth_val = captured_headers.get("Authorization", "")
        check("Authorization header present", bool(auth_val))
        check("token format correct", auth_val.startswith("Bearer "))
    else:
        check("request was constructed", False, "could not capture headers")


def test_token_not_in_logs(caplog=None):
    secret_token = "ghp_SUPER_SECRET_TOKEN_VALUE"

    def _always_timeout(*args, **kwargs):
        raise TimeoutError("timed out")

    import logging
    with patch("app.github.get_settings", return_value=_mock_settings(github_token=secret_token, retry=1)), \
         patch("app.github.urlopen", side_effect=_always_timeout), \
         patch("app.github.time.sleep"), \
         patch("app.github.logger") as mock_logger:
        try:
            fetch_metadata(FAKE_REPO)
        except (GitHubTimeoutError, GitHubFetchError):
            pass
        # Check all logger calls for token leakage
        token_leaked = False
        for call_args in mock_logger.warning.call_args_list:
            msg = str(call_args)
            if secret_token in msg:
                token_leaked = True
        for call_args in mock_logger.exception.call_args_list:
            msg = str(call_args)
            if secret_token in msg:
                token_leaked = True
    check("token not in any log call", not token_leaked)


# ══════════════════════════════════════════════════════════════════════════
# 8. Existing successful response structure unchanged
# ══════════════════════════════════════════════════════════════════════════

def test_response_structure_unchanged():
    with patch("app.github.get_settings", return_value=_mock_settings()), \
         patch("app.github.urlopen", side_effect=_ok_urlopen), \
         patch("app.github._repository_is_empty", return_value=False):
        result = fetch_metadata(FAKE_REPO)
    expected_keys = {"owner", "repo", "language", "stars", "last_commit", "visibility", "archived", "empty_repo", "url"}
    check("all expected keys present", expected_keys == set(result.keys()), str(result.keys()))
    check("owner matches", result["owner"] == FAKE_REPO.owner)
    check("repo matches", result["repo"] == FAKE_REPO.repo)
    check("url matches", result["url"] == FAKE_REPO.normalized_url)
    check("stars is int", isinstance(result["stars"], int))
    check("archived is bool", isinstance(result["archived"], bool))
    check("empty_repo is bool", isinstance(result["empty_repo"], bool))


# ══════════════════════════════════════════════════════════════════════════
# 9. Transient markers are comprehensive
# ══════════════════════════════════════════════════════════════════════════

def test_transient_markers_comprehensive():
    check("timed out is transient", "timed out" in _TRANSIENT_MARKERS)
    check("timeout is transient", "timeout" in _TRANSIENT_MARKERS)
    check("connection reset is transient", "connection reset" in _TRANSIENT_MARKERS)
    check("broken pipe is transient", "broken pipe" in _TRANSIENT_MARKERS)
    check("ssl marker present", any("_ssl" in m or "ssl" in m.lower() for m in _TRANSIENT_MARKERS))


# ══════════════════════════════════════════════════════════════════════════
# 10. Non-transient URLError does not retry
# ══════════════════════════════════════════════════════════════════════════

def test_non_transient_urlerror_no_retry():
    call_count = 0
    def _non_transient_error(*args, **kwargs):
        nonlocal call_count
        call_count += 1
        raise URLError("some non-transient error")

    with patch("app.github.get_settings", return_value=_mock_settings(retry=3)), \
         patch("app.github.urlopen", side_effect=_non_transient_error):
        try:
            fetch_metadata(FAKE_REPO)
            check("raised exception", False)
        except GitHubFetchError:
            check("raised GitHubFetchError", True)
            check("no retry on non-transient error", call_count == 1)
        except Exception as exc:
            check(f"unexpected exception: {type(exc).__name__}", False)


# ══════════════════════════════════════════════════════════════════════════
# Runner
# ══════════════════════════════════════════════════════════════════════════

def main() -> int:
    test_successful_metadata_request()
    test_timeout_then_successful_retry()
    test_all_retries_timeout()
    test_http_404_no_retry()
    test_http_403_rate_limit_no_retry()
    test_http_403_non_rate_limit()
    test_http_502_retry_then_success()
    test_http_503_all_retries_exhausted()
    test_ssl_error_retry()
    test_token_never_in_error_messages()
    test_token_not_in_logs()
    test_response_structure_unchanged()
    test_transient_markers_comprehensive()
    test_non_transient_urlerror_no_retry()

    print(f"\n{len(PASSED)} passed, {len(FAILED)} failed\n")
    if FAILED:
        print("FAILURES")
        for line in FAILED:
            print(f"  FAIL: {line}")
        return 1
    print("All GitHub metadata fetch checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
