"""Read-only provider resolution and Provider Adapter handoff."""
from __future__ import annotations

import ipaddress
import json
import socket
from dataclasses import dataclass
from urllib.request import Request, urlopen

AWS, DIGITALOCEAN, ORACLE, HOSTINGER, BYO = "aws", "digitalocean", "oracle_cloud", "hostinger", "byo_vps"
SUPPORTED_PROVIDERS = {AWS, DIGITALOCEAN, ORACLE, HOSTINGER, BYO}
PROVIDER_LABELS = {AWS: "AWS", DIGITALOCEAN: "DigitalOcean", ORACLE: "Oracle Cloud", HOSTINGER: "Hostinger", BYO: "Other / BYO VPS"}


def normalize_provider(value: str | None) -> str:
    provider = (value or "").strip().lower().replace("-", "_").replace(" ", "_")
    provider = {"oracle": ORACLE, "digital_ocean": DIGITALOCEAN, "other": BYO, "byo": BYO}.get(provider, provider)
    if provider not in SUPPORTED_PROVIDERS:
        raise ValueError("Select a supported server provider.")
    return provider


def _provider_from_text(value: str) -> str | None:
    text = value.lower()
    if any(word in text for word in ("digitalocean", "digital ocean", "digitalocean.com")): return DIGITALOCEAN
    if any(word in text for word in ("amazon", "aws", "amazonaws.com")): return AWS
    if any(word in text for word in ("oracle cloud", "oracle", "oraclecloud.com")): return ORACLE
    if "hostinger" in text: return HOSTINGER
    return None


@dataclass(frozen=True)
class ProviderResolution:
    resolved_provider: str | None
    status: str


def resolve_provider(host: str, declared_provider: str) -> ProviderResolution:
    """Use only unauthenticated PTR/RDAP signals; failure is a safe fallback."""
    declared_provider = normalize_provider(declared_provider)
    try:
        address = socket.gethostbyname(host.strip())
        if not ipaddress.ip_address(address).is_global:
            return ProviderResolution(None, "UNKNOWN")
    except (OSError, ValueError):
        return ProviderResolution(None, "UNKNOWN")
    evidence = []
    try: evidence.append(socket.gethostbyaddr(address)[0])
    except (OSError, socket.herror): pass
    try:
        request = Request(f"https://rdap.org/ip/{address}", headers={"Accept": "application/rdap+json"})
        with urlopen(request, timeout=2.5) as response:
            evidence.append(json.dumps(json.load(response), ensure_ascii=True))
    except Exception: pass
    detected = next((item for item in (_provider_from_text(value) for value in evidence) if item), None)
    if detected == declared_provider: return ProviderResolution(detected, "VERIFIED")
    if detected: return ProviderResolution(detected, "CONFLICT")
    return ProviderResolution(declared_provider if declared_provider == BYO else None, "USER_CONFIRMED" if declared_provider == BYO else "UNKNOWN")


class ProviderAdapter:
    """Current providers preserve the existing generic VPS bootstrap flow."""
    def __init__(self, provider: str): self.provider = normalize_provider(provider)
    def steps(self) -> list[dict[str, str]]:
        return [{"id": "RESOLVE_TARGET", "title": "Resolve the Target", "status": "READY"}, {"id": "FIRST_BOOT", "title": "First Boot via Cloud-Init", "status": "PENDING"}, {"id": "DNS_TLS_PREP", "title": "DNS + TLS Prep", "status": "PENDING"}]


def adapter_for(provider: str) -> ProviderAdapter:
    return ProviderAdapter(provider)
