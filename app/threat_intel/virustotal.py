"""VirusTotal reputation lookups (optional).

Only hashes and public indicator values are submitted.  File contents are never
uploaded by this module.
"""
from __future__ import annotations

from typing import Any, Dict
from urllib.parse import quote

from app.config import settings
from app.database.models import IOCType
from app.utils.logging import get_logger
from app.utils.timestamps import utc_now

logger = get_logger(__name__)

BASE_URL = "https://www.virustotal.com/api/v3"
TIMEOUT = 20

_PATHS = {
    IOCType.IPV4: "ip_addresses",
    IOCType.IPV6: "ip_addresses",
    IOCType.DOMAIN: "domains",
    IOCType.MD5: "files",
    IOCType.SHA1: "files",
    IOCType.SHA256: "files",
    IOCType.URL: "urls",
}


def configured() -> bool:
    """True when an API key is present."""
    return bool(settings.virustotal_api_key)


def status() -> Dict[str, Any]:
    """Provider status for the dashboard."""
    return {
        "provider": "virustotal",
        "api_key_configured": configured(),
        "enabled": configured() and settings.external_enrichment,
        "supported_types": sorted(t.value for t in _PATHS),
        "note": (
            "Hashes and public indicators only; file contents are never uploaded."
            if configured() else
            "No API key configured. Set VIRUSTOTAL_API_KEY in .env to enable lookups."
        ),
    }


def lookup(ioc_type: IOCType, value: str):
    """Query VirusTotal for one indicator."""
    from app.threat_intel.enrichment import EnrichmentResult, cache_get, cache_put

    if not configured():
        return EnrichmentResult(
            indicator=value, ioc_type=ioc_type.value, provider="virustotal",
            status="not_configured",
            message="VIRUSTOTAL_API_KEY is not set; use manual investigation guidance.",
        )

    path = _PATHS.get(ioc_type)
    if path is None:
        return EnrichmentResult(
            indicator=value, ioc_type=ioc_type.value, provider="virustotal",
            status="unsupported",
            message=f"VirusTotal lookup is not supported for '{ioc_type.value}'",
        )

    cached = cache_get("virustotal", value)
    if cached is not None:
        return EnrichmentResult(
            indicator=value, ioc_type=ioc_type.value, provider="virustotal",
            status="ok", data=cached, looked_up_at=cached.get("looked_up_at"),
            from_cache=True, message="served from local cache",
        )

    try:
        import httpx  # type: ignore
    except ImportError:  # pragma: no cover - httpx is in requirements
        return EnrichmentResult(
            indicator=value, ioc_type=ioc_type.value, provider="virustotal",
            status="error", message="httpx is not installed",
        )

    identifier = quote(value, safe="") if ioc_type == IOCType.URL else value
    url = f"{BASE_URL}/{path}/{identifier}"
    headers = {"x-apikey": settings.virustotal_api_key, "accept": "application/json"}

    try:
        with httpx.Client(timeout=TIMEOUT) as client:
            response = client.get(url, headers=headers)
    except Exception as exc:
        logger.warning("VirusTotal request failed: %s", type(exc).__name__)
        return EnrichmentResult(
            indicator=value, ioc_type=ioc_type.value, provider="virustotal",
            status="network_error",
            message=f"request failed: {type(exc).__name__}",
        )

    if response.status_code == 404:
        payload = {"found": False, "looked_up_at": utc_now().isoformat()}
        cache_put("virustotal", value, payload)
        return EnrichmentResult(
            indicator=value, ioc_type=ioc_type.value, provider="virustotal",
            status="not_found", data=payload, looked_up_at=payload["looked_up_at"],
            message="VirusTotal holds no record for this indicator",
        )
    if response.status_code == 429:
        return EnrichmentResult(
            indicator=value, ioc_type=ioc_type.value, provider="virustotal",
            status="rate_limited",
            message="API quota exceeded; retry later or use manual guidance",
        )
    if response.status_code in (401, 403):
        return EnrichmentResult(
            indicator=value, ioc_type=ioc_type.value, provider="virustotal",
            status="unauthorised",
            message="API key was rejected; check VIRUSTOTAL_API_KEY",
        )
    if response.status_code >= 400:
        return EnrichmentResult(
            indicator=value, ioc_type=ioc_type.value, provider="virustotal",
            status="error", message=f"HTTP {response.status_code}",
        )

    try:
        body = response.json()
    except ValueError:
        return EnrichmentResult(
            indicator=value, ioc_type=ioc_type.value, provider="virustotal",
            status="error", message="response was not valid JSON",
        )

    attributes = (body.get("data") or {}).get("attributes") or {}
    stats = attributes.get("last_analysis_stats") or {}
    payload = {
        "found": True,
        "malicious": int(stats.get("malicious", 0)),
        "suspicious": int(stats.get("suspicious", 0)),
        "harmless": int(stats.get("harmless", 0)),
        "undetected": int(stats.get("undetected", 0)),
        "reputation": attributes.get("reputation"),
        "country": attributes.get("country"),
        "as_owner": attributes.get("as_owner"),
        "categories": attributes.get("categories"),
        "last_analysis_date": attributes.get("last_analysis_date"),
        "meaningful_name": attributes.get("meaningful_name"),
        "looked_up_at": utc_now().isoformat(),
        "source_url": f"https://www.virustotal.com/gui/search/{quote(value, safe='')}",
    }
    cache_put("virustotal", value, payload)
    logger.info("VirusTotal lookup complete for an indicator of type %s", ioc_type.value)
    return EnrichmentResult(
        indicator=value, ioc_type=ioc_type.value, provider="virustotal",
        status="ok", data=payload, looked_up_at=payload["looked_up_at"],
        message=(
            f"{payload['malicious']} engine(s) flagged this indicator as malicious, "
            f"{payload['suspicious']} as suspicious"
        ),
    )
