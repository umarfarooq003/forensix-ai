"""AbuseIPDB reputation lookups for public IP addresses (optional)."""
from __future__ import annotations

from typing import Any, Dict

from app.config import settings
from app.core.ioc_extractor import classify_ip
from app.database.models import IOCType
from app.utils.logging import get_logger
from app.utils.timestamps import utc_now

logger = get_logger(__name__)

BASE_URL = "https://api.abuseipdb.com/api/v2/check"
TIMEOUT = 20


def configured() -> bool:
    """True when an API key is present."""
    return bool(settings.abuseipdb_api_key)


def status() -> Dict[str, Any]:
    """Provider status for the dashboard."""
    return {
        "provider": "abuseipdb",
        "api_key_configured": configured(),
        "enabled": configured() and settings.external_enrichment,
        "supported_types": ["ipv4", "ipv6"],
        "note": (
            "Public IP addresses only; private, loopback, reserved and documentation "
            "ranges are never submitted."
            if configured() else
            "No API key configured. Set ABUSEIPDB_API_KEY in .env to enable lookups."
        ),
    }


def lookup(value: str, max_age_days: int = 90):
    """Query AbuseIPDB for one public IP address."""
    from app.threat_intel.enrichment import EnrichmentResult, cache_get, cache_put

    info = classify_ip(value)
    if info is None:
        return EnrichmentResult(
            indicator=value, ioc_type="ipv4", provider="abuseipdb",
            status="skipped", message="value is not a valid IP address",
        )
    if not info["is_public"]:
        return EnrichmentResult(
            indicator=value, ioc_type=f"ipv{info['version']}", provider="abuseipdb",
            status="skipped",
            message=f"address is {info['scope']} and is excluded from external lookups",
        )

    ioc_type = IOCType.IPV4.value if info["version"] == 4 else IOCType.IPV6.value
    if not configured():
        return EnrichmentResult(
            indicator=value, ioc_type=ioc_type, provider="abuseipdb",
            status="not_configured",
            message="ABUSEIPDB_API_KEY is not set; use manual investigation guidance.",
        )

    cached = cache_get("abuseipdb", value)
    if cached is not None:
        return EnrichmentResult(
            indicator=value, ioc_type=ioc_type, provider="abuseipdb", status="ok",
            data=cached, looked_up_at=cached.get("looked_up_at"), from_cache=True,
            message="served from local cache",
        )

    try:
        import httpx  # type: ignore
    except ImportError:  # pragma: no cover
        return EnrichmentResult(
            indicator=value, ioc_type=ioc_type, provider="abuseipdb",
            status="error", message="httpx is not installed",
        )

    headers = {"Key": settings.abuseipdb_api_key, "Accept": "application/json"}
    params = {"ipAddress": value, "maxAgeInDays": str(max_age_days), "verbose": ""}

    try:
        with httpx.Client(timeout=TIMEOUT) as client:
            response = client.get(BASE_URL, headers=headers, params=params)
    except Exception as exc:
        logger.warning("AbuseIPDB request failed: %s", type(exc).__name__)
        return EnrichmentResult(
            indicator=value, ioc_type=ioc_type, provider="abuseipdb",
            status="network_error", message=f"request failed: {type(exc).__name__}",
        )

    if response.status_code == 429:
        return EnrichmentResult(
            indicator=value, ioc_type=ioc_type, provider="abuseipdb",
            status="rate_limited", message="daily quota exceeded; retry later",
        )
    if response.status_code in (401, 403):
        return EnrichmentResult(
            indicator=value, ioc_type=ioc_type, provider="abuseipdb",
            status="unauthorised", message="API key was rejected; check ABUSEIPDB_API_KEY",
        )
    if response.status_code >= 400:
        return EnrichmentResult(
            indicator=value, ioc_type=ioc_type, provider="abuseipdb",
            status="error", message=f"HTTP {response.status_code}",
        )

    try:
        body = response.json().get("data", {})
    except ValueError:
        return EnrichmentResult(
            indicator=value, ioc_type=ioc_type, provider="abuseipdb",
            status="error", message="response was not valid JSON",
        )

    payload = {
        "abuse_confidence_score": body.get("abuseConfidenceScore"),
        "total_reports": body.get("totalReports"),
        "distinct_reporters": body.get("numDistinctUsers"),
        "country_code": body.get("countryCode"),
        "isp": body.get("isp"),
        "usage_type": body.get("usageType"),
        "domain": body.get("domain"),
        "is_whitelisted": body.get("isWhitelisted"),
        "last_reported_at": body.get("lastReportedAt"),
        "looked_up_at": utc_now().isoformat(),
        "source_url": f"https://www.abuseipdb.com/check/{value}",
    }
    cache_put("abuseipdb", value, payload)
    logger.info("AbuseIPDB lookup complete for a public address")
    return EnrichmentResult(
        indicator=value, ioc_type=ioc_type, provider="abuseipdb", status="ok",
        data=payload, looked_up_at=payload["looked_up_at"],
        message=(
            f"abuse confidence {payload['abuse_confidence_score']}% from "
            f"{payload['total_reports']} report(s)"
        ),
    )
