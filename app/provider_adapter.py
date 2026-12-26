"""Provider catalogue re-exports, legacy resolution, and adapter handoff.

The catalogue and auto-detection live in :mod:`app.provider_detection`; this
module keeps the original import surface (``normalize_provider``,
``resolve_provider``, ``adapter_for``, ``PROVIDER_LABELS`` ...) working for
existing callers, now covering every detected provider.
"""
from __future__ import annotations

from dataclasses import dataclass

try:
    from .provider_detection import (
        ALIBABA_CLOUD, AWS, AZURE, BYO, CONTABO, DIGITALOCEAN, GOOGLE_CLOUD,
        HETZNER, HOSTINGER, LINODE, ORACLE, OVH, PROVIDER_LABELS,
        SUPPORTED_PROVIDERS, VULTR, ProviderDetection, detect_provider,
        normalize_provider, provider_from_text,
    )
except ImportError:  # Supports the existing direct `python main.py` entrypoint.
    from provider_detection import (  # type: ignore[no-redef]
        ALIBABA_CLOUD, AWS, AZURE, BYO, CONTABO, DIGITALOCEAN, GOOGLE_CLOUD,
        HETZNER, HOSTINGER, LINODE, ORACLE, OVH, PROVIDER_LABELS,
        SUPPORTED_PROVIDERS, VULTR, ProviderDetection, detect_provider,
        normalize_provider, provider_from_text,
    )

__all__ = [
    "ALIBABA_CLOUD", "AWS", "AZURE", "BYO", "CONTABO", "DIGITALOCEAN",
    "GOOGLE_CLOUD", "HETZNER", "HOSTINGER", "LINODE", "ORACLE", "OVH",
    "PROVIDER_LABELS", "SUPPORTED_PROVIDERS", "VULTR", "ProviderAdapter",
    "ProviderDetection", "ProviderResolution", "adapter_for",
    "detect_provider", "normalize_provider", "provider_from_text",
    "resolve_provider",
]


@dataclass(frozen=True)
class ProviderResolution:
    resolved_provider: str | None
    status: str


def resolve_provider(host: str, declared_provider: str) -> ProviderResolution:
    """Legacy declared-vs-detected resolution, backed by auto-detection.

    Server creation no longer asks the user for a provider (the detected
    provider wins), but this keeps its original contract for any caller:
    VERIFIED when detection matches the declaration, CONFLICT when a
    different specific provider is detected, USER_CONFIRMED for a generic
    BYO host, and UNKNOWN when nothing specific could be detected.
    """
    declared_provider = normalize_provider(declared_provider)
    detection = detect_provider(host)
    if detection.status == "DETECTED":
        if detection.provider == declared_provider:
            return ProviderResolution(detection.provider, "VERIFIED")
        return ProviderResolution(detection.provider, "CONFLICT")
    if declared_provider == BYO:
        return ProviderResolution(BYO, "USER_CONFIRMED")
    return ProviderResolution(None, "UNKNOWN")


class ProviderAdapter:
    """All providers preserve the existing generic VPS bootstrap flow."""
    def __init__(self, provider: str): self.provider = normalize_provider(provider)
    def steps(self) -> list[dict[str, str]]:
        return [{"id": "RESOLVE_TARGET", "title": "Resolve the Target", "status": "READY"}, {"id": "FIRST_BOOT", "title": "First Boot via Cloud-Init", "status": "PENDING"}, {"id": "DNS_TLS_PREP", "title": "DNS + TLS Prep", "status": "PENDING"}]


def adapter_for(provider: str) -> ProviderAdapter:
    return ProviderAdapter(provider)
