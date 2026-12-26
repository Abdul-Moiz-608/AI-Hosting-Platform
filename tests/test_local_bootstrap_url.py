"""ALLOW_LOCAL_BOOTSTRAP_BASE_URL gate: loopback HTTP only, default off.

Production validation must not weaken: without the flag a loopback
PUBLIC_API_BASE_URL is rejected (tunnel/external HTTPS required), and
with the flag non-loopback HTTP is still rejected.
"""
import app.main as main


def _configured(monkeypatch, url, allow):
    monkeypatch.setattr(main.settings, "public_api_base_url", url)
    monkeypatch.setattr(main.settings, "allow_local_bootstrap_base_url", allow)
    return main._configured_public_url()


def test_loopback_http_rejected_by_default(monkeypatch):
    assert _configured(monkeypatch, "http://127.0.0.1:8000", False) is None
    assert _configured(monkeypatch, "http://localhost:8000", False) is None


def test_loopback_http_accepted_only_with_flag(monkeypatch):
    assert _configured(monkeypatch, "http://127.0.0.1:8000", True) == "http://127.0.0.1:8000"
    assert _configured(monkeypatch, "http://localhost:8000/", True) == "http://localhost:8000"


def test_non_loopback_http_rejected_even_with_flag(monkeypatch):
    assert _configured(monkeypatch, "http://203.0.113.10:8000", True) is None
    assert _configured(monkeypatch, "http://example.com", True) is None


def test_external_https_always_accepted(monkeypatch):
    assert _configured(monkeypatch, "https://launchforge.example.com", False) == "https://launchforge.example.com"
    assert _configured(monkeypatch, "https://127.0.0.1:8000", True) is None
