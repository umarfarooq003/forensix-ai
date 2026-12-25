"""IOC matching against local indicator lists.

Extracted indicators are compared with a locally held list of known-bad values
(``datasets/sample_iocs/``).  The bundled list is clearly marked as synthetic
demonstration data; an operator replaces it with their own feed.

Nothing in this module contacts the network - external reputation lookups live
in :mod:`app.threat_intel` and are opt-in.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence

from app.config import settings
from app.core.ioc_extractor import ExtractedIOC
from app.database.models import Confidence, IOCType, Severity
from app.utils.logging import get_logger

logger = get_logger(__name__)

IOC_LIST_DIR = settings.datasets_dir / "sample_iocs"

_CONFIDENCE_MAP = {
    "low": Confidence.LOW,
    "medium": Confidence.MEDIUM,
    "high": Confidence.HIGH,
    "confirmed": Confidence.CONFIRMED,
}


@dataclass
class KnownIndicator:
    """One entry from a local indicator list."""

    ioc_type: str
    value: str
    label: str
    confidence: Confidence
    source: str
    synthetic: bool = False
    list_name: str = ""

    @property
    def key(self) -> str:
        return f"{self.ioc_type.lower()}:{self.value.lower()}"


@dataclass
class IOCMatch:
    """An extracted indicator that matched a local list entry."""

    ioc_type: str
    value: str
    occurrences: int
    known: KnownIndicator
    source_evidence: Optional[str] = None
    context: str = ""

    def as_finding(self) -> Dict[str, Any]:
        """Render the match as a finding dictionary."""
        synthetic_note = (
            " The matching list is marked as synthetic demonstration data, so this match "
            "is for practice and must not be treated as real attribution."
            if self.known.synthetic else ""
        )
        return {
            "title": f"Known indicator observed: {self.value}",
            "description": (
                f"{self.ioc_type} indicator '{self.value}' was seen {self.occurrences} "
                f"time(s) in {self.source_evidence or 'the analysed evidence'} and appears "
                f"in the local indicator list '{self.known.list_name}' as: "
                f"{self.known.label}."
            ),
            "detection_reason": (
                f"The extracted value matched an entry in the local indicator list "
                f"(source: {self.known.source}, list confidence: "
                f"{self.known.confidence.value}).{synthetic_note}"
            ),
            "severity": (
                Severity.HIGH if self.known.confidence in
                (Confidence.HIGH, Confidence.CONFIRMED) else Severity.MEDIUM
            ),
            "confidence": self.known.confidence,
            "indicator_category": "malicious_ioc_match",
            "raw_reference": self.source_evidence,
            "extra": {
                "ioc_type": self.ioc_type,
                "ioc_value": self.value,
                "list_label": self.known.label,
                "list_source": self.known.source,
                "synthetic_list": self.known.synthetic,
            },
        }

    def as_dict(self) -> Dict[str, Any]:
        return {
            "ioc_type": self.ioc_type,
            "value": self.value,
            "occurrences": self.occurrences,
            "label": self.known.label,
            "list_confidence": self.known.confidence.value,
            "list_source": self.known.source,
            "synthetic": self.known.synthetic,
            "source_evidence": self.source_evidence,
        }


def load_indicator_lists(directory: Optional[Path] = None) -> Dict[str, KnownIndicator]:
    """Load every JSON indicator list in the directory, keyed by type:value."""
    target = Path(directory or IOC_LIST_DIR)
    indicators: Dict[str, KnownIndicator] = {}
    if not target.is_dir():
        logger.info("No indicator-list directory at %s", target)
        return indicators

    for path in sorted(target.glob("*.json")):
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            logger.warning("Could not read indicator list %s: %s", path.name, exc)
            continue
        synthetic = bool(payload.get("synthetic", False))
        list_name = str(payload.get("list_name", path.stem))
        for entry in payload.get("indicators", []):
            value = str(entry.get("value", "")).strip()
            ioc_type = str(entry.get("type", "")).strip().lower()
            if not value or not ioc_type:
                continue
            known = KnownIndicator(
                ioc_type=ioc_type,
                value=value,
                label=str(entry.get("label", "no description provided")),
                confidence=_CONFIDENCE_MAP.get(
                    str(entry.get("confidence", "medium")).lower(), Confidence.MEDIUM),
                source=str(entry.get("source", path.stem)),
                synthetic=synthetic,
                list_name=list_name,
            )
            indicators[known.key] = known

    logger.info("Loaded %d known indicator(s) from %s", len(indicators), target)
    return indicators


def match_iocs(
    iocs: Sequence[ExtractedIOC],
    indicator_lists: Optional[Dict[str, KnownIndicator]] = None,
) -> List[IOCMatch]:
    """Compare extracted indicators with the local lists."""
    known = indicator_lists if indicator_lists is not None else load_indicator_lists()
    if not known:
        return []
    matches: List[IOCMatch] = []
    for ioc in iocs:
        key = f"{ioc.ioc_type.value}:{ioc.value.lower()}"
        entry = known.get(key)
        if entry is None and ioc.ioc_type == IOCType.URL:
            # URLs are also matched on their bare form without a trailing slash.
            entry = known.get(f"url:{ioc.value.rstrip('/').lower()}")
        if entry is None:
            continue
        matches.append(IOCMatch(
            ioc_type=ioc.ioc_type.value, value=ioc.value, occurrences=ioc.occurrences,
            known=entry, source_evidence=ioc.source_evidence, context=ioc.context,
        ))
    if matches:
        logger.info("%d extracted indicator(s) matched the local lists", len(matches))
    return matches


def list_status() -> Dict[str, Any]:
    """Summary of the loaded indicator lists for the dashboard."""
    known = load_indicator_lists()
    by_type: Dict[str, int] = {}
    synthetic_lists = set()
    for entry in known.values():
        by_type[entry.ioc_type] = by_type.get(entry.ioc_type, 0) + 1
        if entry.synthetic:
            synthetic_lists.add(entry.list_name)
    return {
        "directory": str(IOC_LIST_DIR),
        "indicator_count": len(known),
        "by_type": dict(sorted(by_type.items())),
        "synthetic_lists": sorted(synthetic_lists),
        "note": (
            "Bundled lists are synthetic demonstration data. Replace them with your own "
            "threat-intelligence feed before operational use."
        ),
    }


def suspicious_ioc_patterns(iocs: Sequence[ExtractedIOC]) -> List[Dict[str, Any]]:
    """Heuristics over the indicator set as a whole (no external lookups).

    These are observations about the shape of the data, reported at low
    confidence so they prompt review rather than conclusions.
    """
    observations: List[Dict[str, Any]] = []
    public_ips = [i for i in iocs if i.ioc_type == IOCType.IPV4 and i.is_public]
    domains = [i for i in iocs if i.ioc_type == IOCType.DOMAIN]
    urls = [i for i in iocs if i.ioc_type == IOCType.URL]

    suspicious_tlds = (".top", ".xyz", ".tk", ".pw", ".cc", ".su", ".click", ".work")
    flagged = [d for d in domains if d.value.endswith(suspicious_tlds)]
    if flagged:
        observations.append({
            "title": f"{len(flagged)} domain(s) using low-reputation top-level domains",
            "description": "Domains: " + ", ".join(d.value for d in flagged[:10]),
            "detection_reason": (
                "These top-level domains are disproportionately represented in abuse "
                "reporting because they are cheap to register. That alone does not make a "
                "domain malicious, so verify before acting."
            ),
            "severity": Severity.LOW,
            "confidence": Confidence.LOW,
            "indicator_category": "reconnaissance",
            "extra": {"domains": [d.value for d in flagged[:30]]},
        })

    if len(public_ips) >= 10:
        observations.append({
            "title": f"{len(public_ips)} distinct public IP addresses observed",
            "description": (
                "A large number of external addresses appears in this evidence, which can "
                "indicate scanning, a proxy or simply a busy internet-facing service."
            ),
            "detection_reason": (
                "Counted distinct public IPv4 addresses after excluding private, loopback, "
                "reserved and documentation ranges."
            ),
            "severity": Severity.INFORMATIONAL,
            "confidence": Confidence.CONFIRMED,
            "indicator_category": "reconnaissance",
            "extra": {"sample": [i.value for i in public_ips[:20]]},
        })

    ip_urls = [u for u in urls if any(c.isdigit() for c in u.value.split("/")[2][:4])
               if len(u.value.split("/")) > 2]
    if ip_urls:
        observations.append({
            "title": f"{len(ip_urls)} URL(s) pointing directly at an IP address",
            "description": "URLs: " + ", ".join(u.value[:60] for u in ip_urls[:5]),
            "detection_reason": (
                "URLs that use a bare IP address instead of a hostname avoid domain "
                "registration and DNS-based blocking; they are common in payload "
                "retrieval but also appear in internal tooling."
            ),
            "severity": Severity.LOW,
            "confidence": Confidence.MEDIUM,
            "indicator_category": "execution",
            "extra": {"urls": [u.value for u in ip_urls[:20]]},
        })

    return observations
