"""GitHub rate limit must never block public-repo deployment.

Validation/branch lookup is git ls-remote based; REST is cached optional
enrichment that degrades on 403/429. Covers rate-limited enrichment,
cache-hit zero API calls, ETag revalidation, branch via git, empty repo,
and exact retry countdown data.
"""
from __future__ import annotations

import io
import json
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest

from app import github


@pytest.fixture(autouse=True)
def isolated_cache(tmp_path, monkeypatch):
    monkeypatch.setattr(github, "_cache_path",
                        lambda: tmp_path / "github_metadata_cache.json")
    github._clear_metadata_cache()
    yield
    github._clear_metadata_cache()
from app.github import RepositoryRef, fetch_branch, fetch_metadata

REPO = RepositoryRef("acme", "test-repo", "https://github.com/acme/test-repo")
GIT_INFO = {"default_branch": "main",
            "branches": {"main": "a" * 40, "dev": "b" * 40},
            "head_sha": "a" * 40}


def settings(**kw):
    base = dict(github_token="", github_timeout_seconds=30,
                github_retry_attempts=3, github_prefer_git=True,
                github_cache_ttl_seconds=3600)
    base.update(kw)
    return SimpleNamespace(**base)


def rate_limited(reset_in=900):
    headers = {"X-RateLimit-Remaining": "0",
               "X-RateLimit-Reset": str(int(time.time()) + reset_in)}
    return HTTPError("https://api.github.com", 403, "rate limit", headers, io.BytesIO(b"{}"))


def ok_response(data, etag='"v1"'):
    resp = MagicMock()
    resp.read.return_value = json.dumps(data).encode()
    resp.headers = {"ETag": etag}
    resp.__enter__ = lambda s: s
    resp.__exit__ = lambda s, *a: None
    return resp


def test_rate_limited_api_still_validates_via_git():
    github._clear_metadata_cache()
    with patch("app.github.get_settings", return_value=settings()), \
         patch("app.github._ls_remote", return_value=GIT_INFO), \
         patch("app.github.urlopen", side_effect=rate_limited()):
        result = fetch_metadata(REPO)
    assert result["default_branch"] == "main"
    assert result["branches"] == ["dev", "main"]
    assert result["empty_repo"] is False
    assert result["api_rate_limited"] is True
    assert 800 < result["api_retry_after_seconds"] <= 900
    assert result["metadata_degraded"] is True


def test_cache_hit_zero_api_calls():
    github._clear_metadata_cache()
    github._cache_put("acme/test-repo", {
        "fields": {"description": "cached", "language": "Python", "stars": 7,
                   "forks": 1, "size": 10, "last_commit": None,
                   "visibility": "public", "archived": False},
        "etag": '"v1"', "fetched_at": time.time()})
    with patch("app.github.get_settings", return_value=settings()), \
         patch("app.github._ls_remote", return_value=GIT_INFO), \
         patch("app.github.urlopen", side_effect=AssertionError("API called")):
        result = fetch_metadata(REPO)
    assert result["description"] == "cached"
    assert result["metadata_source"] == "cache"


def test_etag_304_reuses_cache():
    github._clear_metadata_cache()
    github._cache_put("acme/test-repo", {
        "fields": {"description": "cached", "language": "Go", "stars": 3,
                   "forks": 0, "size": 5, "last_commit": None,
                   "visibility": "public", "archived": False},
        "etag": '"v1"', "fetched_at": time.time() - 7200})
    not_modified = HTTPError("https://api.github.com", 304, "not modified", {}, io.BytesIO(b""))
    with patch("app.github.get_settings", return_value=settings()), \
         patch("app.github._ls_remote", return_value=GIT_INFO), \
         patch("app.github.urlopen", side_effect=not_modified) as mock_open:
        result = fetch_metadata(REPO)
    assert result["language"] == "Go"
    assert result["metadata_source"] == "cache-etag"
    sent = mock_open.call_args[0][0]
    assert sent.headers.get("If-none-match") == '"v1"'


def test_branch_via_git_no_api():
    with patch("app.github.get_settings", return_value=settings()), \
         patch("app.github._ls_remote",
               return_value={"default_branch": "main",
                             "branches": {"main": "a" * 40}, "head_sha": "a" * 40}), \
         patch("app.github.urlopen", side_effect=AssertionError("API called")):
        assert fetch_branch(REPO, "main") == {"branch": "main", "commit_sha": "a" * 40}


def test_missing_branch_via_git():
    with patch("app.github.get_settings", return_value=settings()), \
         patch("app.github._ls_remote",
               return_value={"default_branch": "main", "branches": {}, "head_sha": None}):
        with pytest.raises(github.BranchNotFound):
            fetch_branch(REPO, "nope")


def test_empty_repo_via_git():
    github._clear_metadata_cache()
    empty = {"default_branch": None, "branches": {}, "head_sha": None}
    with patch("app.github.get_settings", return_value=settings()), \
         patch("app.github._ls_remote", return_value=empty), \
         patch("app.github.urlopen", side_effect=rate_limited()):
        result = fetch_metadata(REPO)
    assert result["empty_repo"] is True


def test_ls_remote_parsing():
    proc = MagicMock(returncode=0, stderr="", stdout=(
        "ref: refs/heads/main\tHEAD\n"
        + "a" * 40 + "\tHEAD\n"
        + "a" * 40 + "\trefs/heads/main\n"
        + "b" * 40 + "\trefs/heads/feature/x\n"))
    with patch("app.github.shutil.which", return_value="/usr/bin/git"), \
         patch("app.github.subprocess.run", return_value=proc) as run:
        info = github._ls_remote(REPO, settings())
    assert info["default_branch"] == "main"
    assert info["branches"]["feature/x"] == "b" * 40
    assert run.call_args.kwargs["env"]["GIT_TERMINAL_PROMPT"] == "0"
