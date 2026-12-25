"""Threat-intelligence enrichment coordinator.

External enrichment is **off by default** and never happens implicitly:

* ``FORENSIX_EXTERNAL_ENRICHMENT`` must be true, and
* the caller must pass ``consent=True`` for that specific request.

Only hashes and public indicator values are ever transmitted.  File contents are
never uploaded.  Private, loopback, reserved and documentation addresses are
filtered out before any request is built.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from app.config import settings
from app.core.ioc_extractor import classify_ip
from app.database.models import IOCType
from app.utils.logging import get_logger
from app.utils.timestamps import utc_now

logger = get_logger(__name__)

CACHE_TTL_SECONDS = 24 * 3600
CACHE_PATH = settings.cases_dir / "threat_intel_cache.json"

# Indicator types that may be submitted to an external service.
SUBMITTABLE_TYPES = {
    IOCType.IPV4, IOCType.IPV6, IOCType.DOMAIN, IOCType.URL,
    IOCType.MD5, IOCType.SHA1, IOCType.SHA256,
}


@dataclass
class EnrichmentResult:
    """Reputation data for one indicator."""

    indicator: str
    ioc_type: str
    provider: str
    status: str
    data: Dict[str, Any] = field(default_factory=dict)
    looked_up_at: Optional[str] = None
    from_cache: bool = False
    message: str = ""

    def as_dict(self) -> Dict[str, Any]:
        return {
            "indicator": self.indicator,
            "ioc_type": self.ioc_type,
            "provider": self.provider,
            "status": self.status,
            "data": self.data,
            "looked_up_at": self.looked_up_at,
            "from_cache": self.from_cache,
            "message": self.message,
        }


def _load_cache() -> Dict[str, Any]:
    try:
        return json.loads(CACHE_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def _save_cache(cache: Dict[str, Any]) -> None:
    try:
        CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
        CACHE_PATH.write_text(json.dumps(cache, indent=2, default=str), encoding="utf-8")
    except OSError as exc:  # pragma: no cover
        logger.warning("Could not write threat-intel cache: %s", exc)


def cache_get(provider: str, indicator: str) -> Optional[Dict[str, Any]]:
    """Return a cached lookup if it is still fresh."""
    entry = _load_cache().get(f"{provider}:{indicator}")
    if not entry:
        return None
    if time.time() - float(entry.get("cached_at", 0)) > CACHE_TTL_SECONDS:
        return None
    return entry.get("payload")


def cache_put(provider: str, indicator: str, payload: Dict[str, Any]) -> None:
    """Store a lookup result in the on-disk cache."""
    cache = _load_cache()
    cache[f"{provider}:{indicator}"] = {"cached_at": time.time(), "payload": payload}
    _save_cache(cache)


def is_submittable(ioc_type: IOCType, value: str) -> tuple[bool, str]:
    """Decide whether an indicator may leave the platform.

    Returns ``(allowed, reason)``.  Addresses that are not publicly routable are
    always refused so internal topology is never disclosed.
    """
    if ioc_type not in SUBMITTABLE_TYPES:
        return False, f"indicator type '{ioc_type.value}' is never submitted externally"
    if ioc_type in {IOCType.IPV4, IOCType.IPV6}:
        info = classify_ip(value)
        if info is None:
            return False, "value is not a valid IP address"
        if not info["is_public"]:
            return False, (
                f"address is {info['scope']} and is excluded from external lookups"
            )
    return True, "indicator is public and may be submitted"


def enrichment_status() -> Dict[str, Any]:
    """Describe enrichment configuration for the dashboard and health check."""
    from app.threat_intel import abuseipdb, virustotal

    cache = _load_cache()
    return {
        "external_enrichment_enabled": settings.external_enrichment,
        "providers": {
            "virustotal": virustotal.status(),
            "abuseipdb": abuseipdb.status(),
        },
        "cached_lookups": len(cache),
        "cache_ttl_hours": CACHE_TTL_SECONDS // 3600,
        "policy": (
            "File contents are never uploaded. Only hashes and public indicator values "
            "are sent, and only when external enrichment is enabled and the investigator "
            "confirms the request."
        ),
    }


def enrich_indicator(
    ioc_type: IOCType,
    value: str,
    consent: bool = False,
    providers: Optional[Sequence[str]] = None,
) -> List[EnrichmentResult]:
    """Look up one indicator with the configured providers."""
    from app.threat_intel import abuseipdb, virustotal

    chosen = [p.lower() for p in (providers or ["virustotal", "abuseipdb"])]
    results: List[EnrichmentResult] = []

    allowed, reason = is_submittable(ioc_type, value)
    if not allowed:
        return [EnrichmentResult(
            indicator=value, ioc_type=ioc_type.value, provider="none",
            status="skipped", message=reason,
        )]

    if not settings.external_enrichment:
        return [EnrichmentResult(
            indicator=value, ioc_type=ioc_type.value, provider="none",
            status="disabled",
            message=(
                "External enrichment is disabled. Set FORENSIX_EXTERNAL_ENRICHMENT=true "
                "in .env to allow outbound reputation lookups."
            ),
        )]

    if not consent:
        return [EnrichmentResult(
            indicator=value, ioc_type=ioc_type.value, provider="none",
            status="consent_required",
            message=(
                "The investigator must explicitly confirm this lookup before the "
                "indicator leaves the platform."
            ),
        )]

    if "virustotal" in chosen:
        results.append(virustotal.lookup(ioc_type, value))
    if "abuseipdb" in chosen and ioc_type in {IOCType.IPV4, IOCType.IPV6}:
        results.append(abuseipdb.lookup(value))
    return results or [EnrichmentResult(
        indicator=value, ioc_type=ioc_type.value, provider="none",
        status="skipped", message="no provider supports this indicator type",
    )]


def manual_investigation_guidance(ioc_type: IOCType, value: str) -> Dict[str, Any]:
    """Checklist for investigating an indicator without any API access.

    Returned instead of reputation data when enrichment is disabled or no API
    key is configured, so the investigator still has a next step.
    """
    common = [
        "Search the remaining case evidence for the same value to establish how often and "
        "where it appears.",
        "Check whether the value appears in your organisation's allow-list or asset "
        "inventory before treating it as hostile.",
        "Record the result of any manual lookup in the case notes, including the source "
        "and the time it was performed.",
    ]
    specific: Dict[str, List[str]] = {
        IOCType.IPV4.value: [
            "Identify the owning network with a WHOIS lookup performed from a system "
            "authorised for external queries.",
            "Compare the address with VPN, firewall and proxy logs for the same period.",
            "Confirm whether the address belongs to a supplier or remote worker.",
        ],
        IOCType.DOMAIN.value: [
            "Check the registration date; very recently registered domains are higher risk.",
            "Resolve the domain from an isolated system and compare the address with the "
            "indicators already in the case.",
        ],
        IOCType.URL.value: [
            "Do not open the URL from a production system. Retrieve it only in an isolated "
            "analysis environment if retrieval is necessary.",
            "Check proxy logs for other hosts that contacted the same URL.",
        ],
        IOCType.SHA256.value: [
            "Compare the hash with your software baseline and with hashes from known-good "
            "installations of the same product.",
            "If the file is available, review its signature and compile timestamp.",
        ],
    }
    return {
        "indicator": value,
        "ioc_type": ioc_type.value,
        "automated_enrichment_available": False,
        "steps": specific.get(ioc_type.value, []) + common,
        "note": (
            "These steps need no API key. Perform external queries from a system that is "
            "authorised for them, never from the evidence host."
        ),
    }
