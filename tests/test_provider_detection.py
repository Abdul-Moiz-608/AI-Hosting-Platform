"""Provider auto-detection: ASN/org mapping, fallbacks, endpoint, creation.

All network access is mocked (fetch_json / resolve_host_ip /
ptr_rdap_evidence), so no live lookups happen in these tests.
"""
import os
import socket

os.environ.setdefault("VAULT_MASTER_KEY", "test")

import pytest
from fastapi.testclient import TestClient

import app.main as main
import app.provider_detection as detection_module
from app.provider_detection import (
    PROVIDER_LABELS, SUPPORTED_PROVIDERS, ProviderDetection,
    clear_detection_cache, detect_provider, normalize_provider,
)


@pytest.fixture(autouse=True)
def _clear_cache():
    clear_detection_cache()
    yield
    clear_detection_cache()


def ip_api_payload(asn, org, isp=None, ip="8.8.4.4"):
    return {
        "status": "success", "country": "Singapore", "city": "Singapore",
        "isp": isp or org, "org": org, "as": f"AS{asn} {org}",
        "query": ip, "hosting": True,
    }


@pytest.mark.parametrize("asn,org,expected", [
    (16509, "Amazon.com, Inc.", "aws"),
    (15169, "Google LLC", "google_cloud"),
    (8075, "Microsoft Corporation", "azure"),
    (31898, "Oracle Corporation", "oracle_cloud"),
    (45102, "Alibaba (US) Technology Co., Ltd.", "alibaba_cloud"),
    (24940, "Hetzner Online GmbH", "hetzner"),
    (14061, "DigitalOcean, LLC", "digitalocean"),
    (20473, "The Constant Company, LLC", "vultr"),
    (63949, "Linode, LLC", "linode"),
    (16276, "OVH SAS", "ovh"),
    (51167, "Contabo GmbH", "contabo"),
    (47583, "Hostinger International Limited", "hostinger"),
])
def test_asn_mapping(monkeypatch, asn, org, expected):
    monkeypatch.setattr(detection_module, "fetch_json",
                        lambda url, timeout=2.5: ip_api_payload(asn, org))
    result = detect_provider("8.8.4.4")
    assert result.provider == expected
    assert result.label == PROVIDER_LABELS[expected]
    assert result.status == "DETECTED"
    assert result.asn == asn
    assert result.country == "Singapore"
    assert result.confidence == "high"
    assert result.source == "ip-api.com"


@pytest.mark.parametrize("org,expected", [
    ("Alibaba Cloud (Singapore) Private Limited", "alibaba_cloud"),
    ("Choopa, LLC", "vultr"),
    ("Akamai Technologies, Inc.", "linode"),
    ("Hetzner Online GmbH", "hetzner"),
])
def test_org_text_mapping_when_asn_unknown(monkeypatch, org, expected):
    monkeypatch.setattr(detection_module, "fetch_json",
                        lambda url, timeout=2.5: ip_api_payload(64500, org))
    result = detect_provider("8.8.4.4")
    assert result.provider == expected
    assert result.status == "DETECTED"
    assert result.confidence == "medium"


def test_unknown_public_provider_is_generic_with_geo(monkeypatch):
    monkeypatch.setattr(detection_module, "fetch_json",
                        lambda url, timeout=2.5: ip_api_payload(64501, "Example ISP Ltd"))
    result = detect_provider("8.8.4.4")
    assert (result.provider, result.status) == ("byo_vps", "GENERIC")
    assert result.org == "Example ISP Ltd"
    assert result.city == "Singapore"


def test_hostname_is_resolved_before_lookup(monkeypatch):
    monkeypatch.setattr(detection_module, "resolve_host_ip", lambda host: "8.8.4.4")
    monkeypatch.setattr(detection_module, "fetch_json",
                        lambda url, timeout=2.5: ip_api_payload(45102, "Alibaba"))
    result = detect_provider("vps.example.com")
    assert result.provider == "alibaba_cloud"
    assert result.ip == "8.8.4.4"


def test_private_ip_is_generic_without_network(monkeypatch):
    def boom(*args, **kwargs):
        raise AssertionError("no lookup expected for a private IP")
    monkeypatch.setattr(detection_module, "fetch_json", boom)
    result = detect_provider("192.168.1.10")
    assert (result.provider, result.status, result.ip) == ("byo_vps", "GENERIC", "192.168.1.10")


def test_invalid_host_is_unknown_generic(monkeypatch):
    def fail(host):
        raise socket.gaierror("no such host")
    monkeypatch.setattr(detection_module, "resolve_host_ip", fail)
    result = detect_provider("not-a-real-host.invalid")
    assert (result.provider, result.status, result.ip) == ("byo_vps", "UNKNOWN", None)
    assert detect_provider("").status == "UNKNOWN"
    assert detect_provider(None).provider == "byo_vps"


def test_ipwho_fallback_when_ip_api_fails(monkeypatch):
    def fetch(url, timeout=2.5):
        if "ip-api.com" in url:
            raise OSError("down")
        return {"success": True, "ip": "8.8.4.4", "country": "Germany",
                "city": "Falkenstein",
                "connection": {"asn": 24940, "org": "Hetzner Online GmbH",
                               "isp": "Hetzner Online GmbH"}}
    monkeypatch.setattr(detection_module, "fetch_json", fetch)
    result = detect_provider("8.8.4.4")
    assert (result.provider, result.status, result.source) == ("hetzner", "DETECTED", "ipwho.is")
    assert result.city == "Falkenstein"


def test_ptr_rdap_fallback_when_apis_fail(monkeypatch):
    monkeypatch.setattr(detection_module, "fetch_json",
                        lambda url, timeout=2.5: (_ for _ in ()).throw(OSError("down")))
    monkeypatch.setattr(detection_module, "ptr_rdap_evidence",
                        lambda ip: ["ec2-8-8-4-4.compute.amazonaws.com"])
    result = detect_provider("8.8.4.4")
    assert (result.provider, result.status, result.source) == ("aws", "DETECTED", "ptr_rdap")


def test_api_failure_is_generic_not_an_error(monkeypatch):
    monkeypatch.setattr(detection_module, "fetch_json",
                        lambda url, timeout=2.5: (_ for _ in ()).throw(OSError("down")))
    monkeypatch.setattr(detection_module, "ptr_rdap_evidence", lambda ip: [])
    result = detect_provider("8.8.4.4")
    assert (result.provider, result.status) == ("byo_vps", "GENERIC")


def test_results_are_cached(monkeypatch):
    calls = []
    def fetch(url, timeout=2.5):
        calls.append(url)
        return ip_api_payload(45102, "Alibaba")
    monkeypatch.setattr(detection_module, "fetch_json", fetch)
    assert detect_provider("8.8.4.4").provider == "alibaba_cloud"
    assert detect_provider("8.8.4.4").provider == "alibaba_cloud"
    assert len(calls) == 1


@pytest.mark.parametrize("alias,expected", [
    ("oracle", "oracle_cloud"), ("digital_ocean", "digitalocean"),
    ("other", "byo_vps"), ("byo", "byo_vps"), ("gcp", "google_cloud"),
    ("google", "google_cloud"), ("microsoft_azure", "azure"),
    ("alibaba", "alibaba_cloud"), ("akamai", "linode"),
    ("Google Cloud", "google_cloud"), ("Linode (Akamai)", "linode"),
    ("OVHcloud", "ovh"),
])
def test_normalize_aliases(alias, expected):
    assert normalize_provider(alias) == expected


def test_catalogue_is_complete():
    assert SUPPORTED_PROVIDERS == {
        "aws", "google_cloud", "azure", "oracle_cloud", "alibaba_cloud",
        "hetzner", "digitalocean", "vultr", "linode", "ovh", "contabo",
        "hostinger", "byo_vps",
    }
    assert all(PROVIDER_LABELS[p] for p in SUPPORTED_PROVIDERS)
    with pytest.raises(ValueError):
        normalize_provider("not-a-provider")


def _fake_detection(host):
    return ProviderDetection(
        provider="alibaba_cloud", label="Alibaba Cloud", status="DETECTED",
        host=host, ip="8.8.4.4", asn=45102, isp="Alibaba", org="Alibaba",
        country="Singapore", city="Singapore", confidence="high",
        source="ip-api.com",
    )


def test_detect_endpoint_requires_admin_token_and_returns_shape(monkeypatch):
    monkeypatch.setattr(main.settings, "admin_token", "secret-token")
    monkeypatch.setattr(main, "detect_provider", _fake_detection)
    client = TestClient(main.app)
    assert client.post("/api/servers/detect-provider",
                       json={"host": "8.8.4.4"}).status_code == 401
    ok = client.post("/api/servers/detect-provider", json={"host": "8.8.4.4"},
                     headers={"Authorization": "Bearer secret-token"})
    assert ok.status_code == 200
    body = ok.json()
    assert body["provider"] == "alibaba_cloud"
    assert body["label"] == "Alibaba Cloud"
    assert body["status"] == "DETECTED"
    assert body["asn"] == 45102
    assert body["country"] == "Singapore"
    assert body["city"] == "Singapore"
    assert body["ip"] == "8.8.4.4"


def test_server_creation_without_provider_auto_detects(monkeypatch):
    from cryptography.fernet import Fernet
    monkeypatch.setattr(main.settings, "admin_token", "")
    monkeypatch.setattr(main.settings, "vault_master_key",
                        Fernet.generate_key().decode())
    monkeypatch.setattr(main, "detect_provider", _fake_detection)
    monkeypatch.setattr(main, "host_reachable", lambda host, port: True)
    monkeypatch.setattr(main, "ensure_public_base_url",
                        lambda: "https://launchforge.example.com")
    client = TestClient(main.app)
    created = client.post("/api/servers", json={"host": "8.8.4.4"})
    assert created.status_code == 201
    body = created.json()
    try:
        assert body["declared_provider"] == "alibaba_cloud"
        assert body["resolved_provider"] == "alibaba_cloud"
        assert body["provider_status"] == "DETECTED"
        assert body["provider_label"] == "Alibaba Cloud"
        assert body["label"] == "Alibaba Cloud server"
        assert body["provider_detection"]["asn"] == 45102
        assert body["bootstrap_command"]
    finally:
        client.delete(f"/api/servers/{body['id']}")


def test_supplied_provider_never_conflicts_detection_wins(monkeypatch):
    from cryptography.fernet import Fernet
    monkeypatch.setattr(main.settings, "admin_token", "")
    monkeypatch.setattr(main.settings, "vault_master_key",
                        Fernet.generate_key().decode())
    monkeypatch.setattr(main, "detect_provider", _fake_detection)
    monkeypatch.setattr(main, "host_reachable", lambda host, port: True)
    monkeypatch.setattr(main, "ensure_public_base_url",
                        lambda: "https://launchforge.example.com")
    client = TestClient(main.app)
    created = client.post("/api/servers",
                          json={"host": "8.8.4.4", "provider": "aws"})
    assert created.status_code == 201
    body = created.json()
    try:
        assert body["declared_provider"] == "aws"
        assert body["resolved_provider"] == "alibaba_cloud"
    finally:
        client.delete(f"/api/servers/{body['id']}")
