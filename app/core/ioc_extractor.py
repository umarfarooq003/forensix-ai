"""Indicator-of-compromise extraction from text artefacts.

Design rules
------------
* Private / loopback / reserved IPs are flagged ``is_public=False`` so they are
  never sent to an external reputation service by accident.
* Defanged indicators (``1.2.3[.]4``, ``hxxp://``) are refanged before matching.
* Confidence reflects how reliably the pattern identifies a real indicator, not
  whether the indicator is malicious.
"""
from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set

from app.database.models import Confidence, IOCType
from app.utils.logging import get_logger
from app.utils.timestamps import parse_timestamp

logger = get_logger(__name__)

MAX_TEXT_BYTES = 40 * 1024 * 1024  # do not load unbounded files into memory

# --------------------------------------------------------------------------
# Patterns
# --------------------------------------------------------------------------
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6_RE = re.compile(r"\b(?:[A-Fa-f0-9]{1,4}:){2,7}[A-Fa-f0-9]{1,4}\b")
URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'\\|)\]}]+", re.IGNORECASE)
DOMAIN_RE = re.compile(
    r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"(?:com|net|org|io|ru|cn|info|biz|top|xyz|tk|pw|cc|co|uk|de|fr|br|in|pk|ir|su|onion"
    r"|dev|site|online|shop|club|live|me|example|test|invalid)\b",
    re.IGNORECASE,
)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b")
MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
WIN_PATH_RE = re.compile(r"\b[A-Za-z]:\\\\?(?:[^\\\s\"'<>|]+\\\\?)+[^\\\s\"'<>|]*")
UNIX_PATH_RE = re.compile(r"(?:^|[\s\"'=])(/(?:etc|tmp|var|usr|home|opt|root|dev/shm)/[^\s\"'<>|,;)]+)")
REGISTRY_RE = re.compile(
    r"\b(?:HKLM|HKCU|HKCR|HKU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_USERS|HKEY_CLASSES_ROOT)"
    r"\\[^\s\"'<>|,;]+",
    re.IGNORECASE,
)
PROCESS_RE = re.compile(r"\b[\w.-]{2,40}\.(?:exe|dll|ps1|bat|cmd|vbs|scr|jar|sh|py|elf)\b",
                        re.IGNORECASE)
LINUX_USER_RE = re.compile(
    r"(?:for(?: invalid user)?|user|USER=|by user)\s+([A-Za-z_][\w.-]{0,31})", re.IGNORECASE
)

# Domains that generate noise in nearly every log file.
DOMAIN_ALLOWLIST: Set[str] = {
    "microsoft.com", "windows.com", "windowsupdate.com", "ubuntu.com",
    "debian.org", "kali.org", "archive.ubuntu.com", "security.ubuntu.com",
    "localhost.localdomain", "schemas.microsoft.com", "w3.org", "example.com",
}

# Process names that are legitimate on nearly every host.
PROCESS_ALLOWLIST: Set[str] = {
    "svchost.exe", "explorer.exe", "services.exe", "lsass.exe", "winlogon.exe",
    "csrss.exe", "smss.exe", "wininit.exe", "spoolsv.exe", "dwm.exe", "taskhostw.exe",
}


@dataclass
class ExtractedIOC:
    """One indicator observed in a source artefact."""

    ioc_type: IOCType
    value: str
    occurrences: int = 1
    is_public: bool = True
    confidence: Confidence = Confidence.MEDIUM
    context: str = ""
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    source_evidence: Optional[str] = None
    associated_lines: List[int] = field(default_factory=list)

    def as_dict(self) -> Dict[str, object]:
        return {
            "ioc_type": self.ioc_type.value,
            "value": self.value,
            "occurrences": self.occurrences,
            "is_public": self.is_public,
            "confidence": self.confidence.value,
            "context": self.context,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "source_evidence": self.source_evidence,
        }


# Ranges reserved for documentation (RFC 5737 / RFC 3849).  They are valid in
# synthetic evidence but must never be submitted to a reputation service.
_DOCUMENTATION_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
)


def refang(text: str) -> str:
    """Convert defanged indicators back to their real form for matching."""
    replacements = (
        ("[.]", "."), ("(.)", "."), ("{.}", "."), (" dot ", "."),
        ("[:]", ":"), ("hxxp", "http"), ("hXXp", "http"), ("[@]", "@"), ("(@)", "@"),
    )
    for needle, replacement in replacements:
        text = text.replace(needle, replacement)
    return text


def classify_ip(value: str) -> Optional[Dict[str, object]]:
    """Validate an IP string and describe its address scope."""
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    non_public = (
        address.is_private or address.is_loopback or address.is_link_local
        or address.is_multicast or address.is_reserved or address.is_unspecified
    )
    # Most specific classification first: Python treats documentation and
    # link-local ranges as "private", which would otherwise hide what they are.
    if address.is_loopback:
        scope = "loopback"
    elif any(address in net for net in _DOCUMENTATION_NETWORKS):
        # RFC 5737 / RFC 3849 ranges reserved for documentation and examples.
        scope = "documentation"
    elif address.is_link_local:
        scope = "link-local"
    elif address.is_multicast:
        scope = "multicast"
    elif address.is_unspecified:
        scope = "unspecified"
    elif address.is_private:
        scope = "private"
    elif address.is_reserved:
        scope = "reserved"
    else:
        scope = "public"
    return {
        "address": address,
        "is_public": not non_public,
        "scope": scope,
        "version": address.version,
    }


def read_text_safely(path: Path, max_bytes: int = MAX_TEXT_BYTES) -> str:
    """Read a text artefact with a hard size ceiling and tolerant decoding."""
    file_path = Path(path)
    size = file_path.stat().st_size
    with open(file_path, "rb") as handle:
        raw = handle.read(min(size, max_bytes))
    if size > max_bytes:
        logger.warning("Truncated %s at %d bytes for IOC extraction", file_path.name, max_bytes)
    return raw.decode("utf-8", errors="replace")


def extract_iocs(
    text: str,
    source_evidence: Optional[str] = None,
    include_non_public: bool = True,
) -> List[ExtractedIOC]:
    """Extract all supported indicator types from a block of text."""
    if not text:
        return []

    buckets: Dict[tuple, ExtractedIOC] = {}
    lines = text.splitlines()

    def _record(
        ioc_type: IOCType,
        value: str,
        line_no: int,
        line: str,
        confidence: Confidence,
        is_public: bool = True,
        context: str = "",
    ) -> None:
        key = (ioc_type, value)
        timestamp, _ = parse_timestamp(line[:40])
        existing = buckets.get(key)
        if existing is None:
            buckets[key] = ExtractedIOC(
                ioc_type=ioc_type, value=value, occurrences=1, is_public=is_public,
                confidence=confidence, context=context or line.strip()[:200],
                first_seen=timestamp, last_seen=timestamp,
                source_evidence=source_evidence, associated_lines=[line_no],
            )
            return
        existing.occurrences += 1
        if len(existing.associated_lines) < 25:
            existing.associated_lines.append(line_no)
        if timestamp:
            if existing.first_seen is None or timestamp < existing.first_seen:
                existing.first_seen = timestamp
            if existing.last_seen is None or timestamp > existing.last_seen:
                existing.last_seen = timestamp

    for line_no, raw_line in enumerate(lines, start=1):
        line = refang(raw_line)

        for match in URL_RE.findall(line):
            _record(IOCType.URL, match.rstrip(".,;"), line_no, line, Confidence.HIGH)

        for match in IPV4_RE.findall(line):
            info = classify_ip(match)
            if info is None:
                continue
            if not info["is_public"] and not include_non_public:
                continue
            _record(
                IOCType.IPV4, match, line_no, line, Confidence.HIGH,
                is_public=bool(info["is_public"]),
                context=f"{info['scope']} address observed: {line.strip()[:160]}",
            )

        for match in IPV6_RE.findall(line):
            info = classify_ip(match)
            if info is None or info["version"] != 6:
                continue
            if not info["is_public"] and not include_non_public:
                continue
            _record(IOCType.IPV6, match, line_no, line, Confidence.MEDIUM,
                    is_public=bool(info["is_public"]))

        for match in EMAIL_RE.findall(line):
            _record(IOCType.EMAIL, match.lower(), line_no, line, Confidence.HIGH)

        for match in SHA256_RE.findall(line):
            _record(IOCType.SHA256, match.lower(), line_no, line, Confidence.HIGH)
        for match in SHA1_RE.findall(line):
            _record(IOCType.SHA1, match.lower(), line_no, line, Confidence.MEDIUM)
        for match in MD5_RE.findall(line):
            _record(IOCType.MD5, match.lower(), line_no, line, Confidence.MEDIUM)

        for match in DOMAIN_RE.findall(line):
            domain = match.lower().strip(".")
            if domain in DOMAIN_ALLOWLIST or classify_ip(domain) is not None:
                continue
            if any(domain.endswith("." + allowed) for allowed in DOMAIN_ALLOWLIST):
                continue
            _record(IOCType.DOMAIN, domain, line_no, line, Confidence.MEDIUM)

        for match in REGISTRY_RE.findall(line):
            _record(IOCType.REGISTRY_PATH, match.rstrip(",;"), line_no, line, Confidence.HIGH)

        for match in WIN_PATH_RE.findall(line):
            _record(IOCType.FILE_PATH, match.rstrip(",;\""), line_no, line, Confidence.MEDIUM)
        for match in UNIX_PATH_RE.findall(line):
            _record(IOCType.FILE_PATH, match.rstrip(",;\""), line_no, line, Confidence.MEDIUM)

        for match in PROCESS_RE.findall(line):
            process = match.lower()
            if process in PROCESS_ALLOWLIST:
                continue
            _record(IOCType.PROCESS_NAME, process, line_no, line, Confidence.LOW)

        for match in LINUX_USER_RE.findall(line):
            username = match.strip()
            if username.lower() in {"invalid", "unknown", "none"}:
                continue
            _record(IOCType.USERNAME, username, line_no, line, Confidence.MEDIUM)

    results = sorted(
        buckets.values(), key=lambda i: (-i.occurrences, i.ioc_type.value, i.value)
    )
    logger.debug("Extracted %d unique IOCs from %s", len(results), source_evidence or "text")
    return results


def extract_from_file(path: Path, source_evidence: Optional[str] = None) -> List[ExtractedIOC]:
    """Extract IOCs from a text-like evidence file."""
    text = read_text_safely(Path(path))
    return extract_iocs(text, source_evidence=source_evidence or Path(path).name)


def summarise(iocs: Iterable[ExtractedIOC]) -> Dict[str, int]:
    """Count indicators per type for dashboard display."""
    counts: Dict[str, int] = defaultdict(int)
    for ioc in iocs:
        counts[ioc.ioc_type.value] += 1
    return dict(counts)


def public_only(iocs: Iterable[ExtractedIOC]) -> List[ExtractedIOC]:
    """Filter to indicators that are safe to submit for external reputation checks."""
    return [i for i in iocs if i.is_public]
