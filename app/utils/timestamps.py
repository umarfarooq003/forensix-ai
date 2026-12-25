"""Timestamp normalisation helpers.

Every timestamp stored by ForensiX AI is UTC and timezone-aware.  The original
string is always preserved alongside the normalised value so an investigator can
see exactly what the source said.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple

# Formats tried in order when parsing free-form log timestamps.
_KNOWN_FORMATS: Tuple[str, ...] = (
    "%Y-%m-%dT%H:%M:%S.%f%z",
    "%Y-%m-%dT%H:%M:%S%z",
    "%Y-%m-%dT%H:%M:%S.%f",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y-%m-%d %H:%M:%S",
    "%Y/%m/%d %H:%M:%S",
    "%d/%m/%Y %H:%M:%S",
    "%m/%d/%Y %I:%M:%S %p",
    "%b %d %H:%M:%S",      # syslog, no year
    "%b  %d %H:%M:%S",     # syslog, single-digit day
)

_SYSLOG_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})"
)


def utc_now() -> datetime:
    """Current time as a timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)


def to_utc(value: datetime) -> datetime:
    """Convert any datetime to timezone-aware UTC (naive input assumed UTC)."""
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def parse_timestamp(
    raw: Optional[str], assumed_year: Optional[int] = None
) -> Tuple[Optional[datetime], bool]:
    """Parse a timestamp string.

    Returns ``(utc_datetime, year_was_assumed)``.  ``(None, False)`` is returned
    when the string cannot be parsed - the caller must then mark the event as
    having an uncertain timestamp instead of inventing one.
    """
    if not raw:
        return None, False
    text = raw.strip()
    if not text:
        return None, False

    # ISO 8601 with a trailing Z
    iso_candidate = text.replace("Z", "+00:00") if text.endswith("Z") else text
    try:
        return to_utc(datetime.fromisoformat(iso_candidate)), False
    except ValueError:
        pass

    for fmt in _KNOWN_FORMATS:
        try:
            parsed = datetime.strptime(text, fmt)
        except ValueError:
            continue
        if parsed.year == 1900 and "%Y" not in fmt and "%y" not in fmt:
            year = assumed_year or utc_now().year
            parsed = parsed.replace(year=year)
            return to_utc(parsed), True
        return to_utc(parsed), False

    # Syslog prefix embedded in a longer line
    match = _SYSLOG_RE.match(text)
    if match:
        year = assumed_year or utc_now().year
        rebuilt = f"{match.group('month')} {match.group('day')} {match.group('time')}"
        try:
            parsed = datetime.strptime(rebuilt, "%b %d %H:%M:%S").replace(year=year)
            return to_utc(parsed), True
        except ValueError:
            return None, False
    return None, False


def iso(value: Optional[datetime]) -> Optional[str]:
    """Render a datetime as an ISO-8601 UTC string, or ``None``."""
    if value is None:
        return None
    return to_utc(value).isoformat()


def within_window(first: datetime, second: datetime, minutes: int) -> bool:
    """True when two timestamps are within ``minutes`` of each other."""
    return abs(to_utc(second) - to_utc(first)) <= timedelta(minutes=minutes)
