"""Automatic cloud/VPS provider detection from a server IP or hostname.

The user only supplies a host (IP address or hostname).  Detection resolves
the host to an IP, asks a free IP-intelligence API which network (ASN / ISP /
organisation) owns that IP, and maps the answer onto the provider catalogue
below.  A second API and the older PTR/RDAP signals are fallbacks.

Detection is best-effort and never raises: private, unresolvable, or
unrecognised hosts come back as the generic ``byo_vps`` provider so server
registration always proceeds with the existing command-based bootstrap.
"""
from __future__ import annotations

import ipaddress
import json
import re
import socket
import threading
import time
from dataclasses import asdict, dataclass
from urllib.parse import urlparse
from urllib.request import Request, urlopen

# ── Provider catalogue ─────────────────────────────────────────────────────
AWS = "aws"
GOOGLE_CLOUD = "google_cloud"
AZURE = "azure"
ORACLE = "oracle_cloud"
ALIBABA_CLOUD = "alibaba_cloud"
HETZNER = "hetzner"
DIGITALOCEAN = "digitalocean"
VULTR = "vultr"
LINODE = "linode"
OVH = "ovh"
CONTABO = "contabo"
HOSTINGER = "hostinger"
BYO = "byo_vps"

PROVIDER_LABELS = {
    AWS: "AWS",
    GOOGLE_CLOUD: "Google Cloud",
    AZURE: "Microsoft Azure",
    ORACLE: "Oracle Cloud",
    ALIBABA_CLOUD: "Alibaba Cloud",
    HETZNER: "Hetzner",
    DIGITALOCEAN: "DigitalOcean",
    VULTR: "Vultr",
    LINODE: "Linode (Akamai)",
    OVH: "OVHcloud",
    CONTABO: "Contabo",
    HOSTINGER: "Hostinger",
    BYO: "Other / BYO VPS",
}
SUPPORTED_PROVIDERS = set(PROVIDER_LABELS)

_PROVIDER_ALIASES = {
    "amazon": AWS,
    "amazon_web_services": AWS,
    "gcp": GOOGLE_CLOUD,
    "google": GOOGLE_CLOUD,
    "googlecloud": GOOGLE_CLOUD,
    "google_cloud_platform": GOOGLE_CLOUD,
    "microsoft": AZURE,
    "microsoft_azure": AZURE,
    "windows_azure": AZURE,
    "oracle": ORACLE,
    "oraclecloud": ORACLE,
    "alibaba": ALIBABA_CLOUD,
    "alibabacloud": ALIBABA_CLOUD,
    "aliyun": ALIBABA_CLOUD,
    "hetzner_online": HETZNER,
    "digital_ocean": DIGITALOCEAN,
    "akamai": LINODE,
    "akamai_linode": LINODE,
    "linode_akamai": LINODE,
    "ovhcloud": OVH,
    "ovh_cloud": OVH,
    "other": BYO,
    "byo": BYO,
    "generic": BYO,
    "custom": BYO,
}


def normalize_provider(value: str | None) -> str:
    """Normalise a provider key/label/alias to a catalogue key."""
    provider = re.sub(r"[^a-z0-9]+", "_", (value or "").strip().lower()).strip("_")
    provider = _PROVIDER_ALIASES.get(provider, provider)
    if provider not in SUPPORTED_PROVIDERS:
        raise ValueError("Select a supported server provider.")
    return provider


# Autonomous System numbers operated by each provider.  ASN is the strongest
# signal: it identifies the network that actually routes the IP.
ASN_PROVIDERS = {
    16509: AWS, 14618: AWS, 7224: AWS,
    15169: GOOGLE_CLOUD, 396982: GOOGLE_CLOUD,
    8075: AZURE, 8069: AZURE, 8068: AZURE,
    31898: ORACLE, 6142: ORACLE,
    45102: ALIBABA_CLOUD, 37963: ALIBABA_CLOUD, 24429: ALIBABA_CLOUD,
    24940: HETZNER,
    14061: DIGITALOCEAN,
    20473: VULTR,
    63949: LINODE,
    16276: OVH,
    51167: CONTABO, 141995: CONTABO,
    47583: HOSTINGER, 136195: HOSTINGER,
}
# Akamai's CDN ASNs.  Only treated as Linode when the organisation text also
# says Linode/Akamai, so a plain Akamai CDN address is not mislabelled from
# the ASN alone without corroborating text.
_AKAMAI_ASNS = {20940, 16625}

# Organisation / ISP / reverse-DNS text signals, most specific first.
_TEXT_SIGNALS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (DIGITALOCEAN, ("digitalocean", "digital ocean")),
    (ALIBABA_CLOUD, ("alibaba", "aliyun")),
    (GOOGLE_CLOUD, ("google cloud", "googleusercontent", "1e100.net", "google llc", "google inc", "gcp")),
    (AZURE, ("microsoft azure", "windows azure", "microsoft corporation", "microsoft")),
    (AWS, ("amazon web services", "amazonaws", "amazon.com", "amazon", "aws")),
    (ORACLE, ("oracle cloud", "oraclecloud", "oracle")),
    (HETZNER, ("hetzner",)),
    (VULTR, ("vultr", "choopa")),
    (LINODE, ("linode", "akamai")),
    (OVH, ("ovhcloud", "ovh")),
    (CONTABO, ("contabo",)),
    (HOSTINGER, ("hostinger",)),
    (GOOGLE_CLOUD, ("google",)),
    (AZURE, ("azure",)),
)


def provider_from_text(value: str | None) -> str | None:
    """Map free text (org, ISP, PTR hostname, RDAP dump) to a provider."""
    text = (value or "").lower()
    if not text:
        return None
    for provider, needles in _TEXT_SIGNALS:
        for needle in needles:
            if needle in ("aws", "gcp", "ovh"):
                if re.search(rf"\b{needle}\b", text):
                    return provider
            elif needle in text:
                return provider
    return None


def provider_from_asn(asn: int | None, org_text: str = "") -> str | None:
    if asn is None:
        return None
    if asn in ASN_PROVIDERS:
        return ASN_PROVIDERS[asn]
    if asn in _AKAMAI_ASNS and provider_from_text(org_text) == LINODE:
        return LINODE
    return None


# ── Detection result ───────────────────────────────────────────────────────
@dataclass(frozen=True)
class ProviderDetection:
    provider: str
    label: str
    status: str  # DETECTED | GENERIC | UNKNOWN
    host: str = ""
    ip: str | None = None
    asn: int | None = None
    isp: str | None = None
    org: str | None = None
    country: str | None = None
    city: str | None = None
    confidence: str = "low"  # high | medium | low
    source: str = "generic"

    def to_dict(self) -> dict:
        data = asdict(self)
        data["provider_label"] = self.label
        return data


def _generic(host: str, *, ip: str | None, status: str, source: str, **extra) -> ProviderDetection:
    return ProviderDetection(
        provider=BYO, label=PROVIDER_LABELS[BYO], status=status,
        host=host, ip=ip, confidence="low", source=source, **extra,
    )


# ── Network helpers (module-level so tests can monkeypatch them) ───────────
HTTP_TIMEOUT_SECONDS = 2.5


def fetch_json(url: str, timeout: float = HTTP_TIMEOUT_SECONDS) -> dict:
    """GET a JSON document.  Tests monkeypatch this; no other HTTP is done."""
    request = Request(url, headers={"Accept": "application/json", "User-Agent": "LaunchForge/1.0"})
    with urlopen(request, timeout=timeout) as response:
        return json.load(response)


def resolve_host_ip(host: str) -> str:
    """Resolve a hostname/IP literal to an IP string (raises on failure)."""
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return socket.gethostbyname(host)


def ptr_rdap_evidence(ip: str) -> list[str]:
    """Unauthenticated PTR + RDAP text for an IP; empty on any failure."""
    evidence: list[str] = []
    try:
        evidence.append(socket.gethostbyaddr(ip)[0])
    except (OSError, socket.herror):
        pass
    try:
        evidence.append(json.dumps(fetch_json(f"https://rdap.org/ip/{ip}"), ensure_ascii=True))
    except Exception:
        pass
    return evidence


# ── Cache ──────────────────────────────────────────────────────────────────
_CACHE_TTL_SECONDS = 900.0
_cache: dict[str, tuple[float, ProviderDetection]] = {}
_cache_lock = threading.Lock()


def clear_detection_cache() -> None:
    with _cache_lock:
        _cache.clear()


def _cached(host: str) -> ProviderDetection | None:
    with _cache_lock:
        entry = _cache.get(host)
        if entry and time.monotonic() - entry[0] < _CACHE_TTL_SECONDS:
            return entry[1]
        _cache.pop(host, None)
    return None


def _store(host: str, result: ProviderDetection) -> ProviderDetection:
    # Do not cache UNKNOWN: a transient DNS/network failure should not pin a
    # host to "unknown" for the whole TTL.
    if result.status != "UNKNOWN":
        with _cache_lock:
            _cache[host] = (time.monotonic(), result)
    return result


# ── Detection ──────────────────────────────────────────────────────────────
def _clean_host(host: str | None) -> str:
    value = (host or "").strip()
    if "://" in value:
        value = urlparse(value).hostname or value
    value = value.split("/")[0].strip().rstrip(".")
    if value.startswith("[") and "]" in value:  # [IPv6]:port
        value = value[1:value.index("]")]
    elif value.count(":") == 1:  # host:port
        name, _, port = value.rpartition(":")
        if port.isdigit():
            value = name
    return value.strip().lower()


def _parse_asn(value) -> int | None:
    if isinstance(value, int):
        return value
    match = re.search(r"(?:AS)?(\d+)", str(value or ""), re.IGNORECASE)
    return int(match.group(1)) if match else None


def _from_ip_api(host: str, ip: str) -> ProviderDetection | None:
    """ip-api.com (free tier is HTTP-only).  None means 'try the fallback'."""
    fields = "status,message,country,city,isp,org,as,query,hosting"
    data = fetch_json(f"http://ip-api.com/json/{ip}?fields={fields}")
    if not isinstance(data, dict) or data.get("status") != "success":
        return None
    asn = _parse_asn(data.get("as"))
    org = data.get("org") or None
    isp = data.get("isp") or None
    text = " ".join(str(data.get(key) or "") for key in ("org", "isp", "as"))
    provider = provider_from_asn(asn, text) or provider_from_text(text)
    common = dict(host=host, ip=data.get("query") or ip, asn=asn, isp=isp, org=org,
                  country=data.get("country") or None, city=data.get("city") or None)
    if provider:
        return ProviderDetection(
            provider=provider, label=PROVIDER_LABELS[provider], status="DETECTED",
            confidence="high" if provider_from_asn(asn, text) else "medium",
            source="ip-api.com", **common,
        )
    return _generic(host, status="GENERIC", source="ip-api.com",
                    ip=common["ip"], asn=asn, isp=isp, org=org,
                    country=common["country"], city=common["city"])


def _from_ipwho(host: str, ip: str) -> ProviderDetection | None:
    """ipwho.is fallback.  None means 'try the PTR/RDAP fallback'."""
    data = fetch_json(f"https://ipwho.is/{ip}")
    if not isinstance(data, dict) or data.get("success") is False:
        return None
    connection = data.get("connection") or {}
    asn = _parse_asn(connection.get("asn"))
    org = connection.get("org") or None
    isp = connection.get("isp") or None
    text = " ".join(str(connection.get(key) or "") for key in ("org", "isp"))
    provider = provider_from_asn(asn, text) or provider_from_text(text)
    common = dict(host=host, ip=data.get("ip") or ip, asn=asn, isp=isp, org=org,
                  country=data.get("country") or None, city=data.get("city") or None)
    if provider:
        return ProviderDetection(
            provider=provider, label=PROVIDER_LABELS[provider], status="DETECTED",
            confidence="high" if provider_from_asn(asn, text) else "medium",
            source="ipwho.is", **common,
        )
    return _generic(host, status="GENERIC", source="ipwho.is",
                    ip=common["ip"], asn=asn, isp=isp, org=org,
                    country=common["country"], city=common["city"])


def detect_provider(host: str | None) -> ProviderDetection:
    """Detect the provider for a host IP/hostname.  Never raises."""
    cleaned = _clean_host(host)
    if not cleaned:
        return _generic(cleaned, ip=None, status="UNKNOWN", source="invalid_host")
    cached = _cached(cleaned)
    if cached is not None:
        return cached
    try:
        ip = resolve_host_ip(cleaned)
        address = ipaddress.ip_address(ip)
    except (OSError, ValueError):
        return _generic(cleaned, ip=None, status="UNKNOWN", source="unresolvable_host")
    if not address.is_global:
        return _store(cleaned, _generic(cleaned, ip=ip, status="GENERIC", source="private_ip"))

    for lookup in (_from_ip_api, _from_ipwho):
        try:
            result = lookup(cleaned, ip)
        except Exception:
            result = None
        if result is not None:
            return _store(cleaned, result)

    # Both APIs unreachable: fall back to PTR/RDAP evidence.
    try:
        evidence = ptr_rdap_evidence(ip)
    except Exception:
        evidence = []
    provider = next((p for p in (provider_from_text(item) for item in evidence) if p), None)
    if provider:
        return _store(cleaned, ProviderDetection(
            provider=provider, label=PROVIDER_LABELS[provider], status="DETECTED",
            host=cleaned, ip=ip, confidence="medium", source="ptr_rdap",
        ))
    return _generic(cleaned, ip=ip, status="GENERIC", source="lookup_failed")
