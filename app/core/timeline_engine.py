"""Incident timeline reconstruction and event correlation.

Timestamps are normalised to UTC while the original string and timezone are
preserved.  Events whose timestamps cannot be parsed are kept and flagged as
uncertain - they are never dropped and never given an invented time.
"""
from __future__ import annotations

import csv
import io
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from typing import Any, Dict, Iterable, List, Optional, Sequence

from app.database.models import Severity
from app.utils.logging import get_logger
from app.utils.timestamps import iso, to_utc

logger = get_logger(__name__)


@dataclass
class TimelineEntry:
    """A normalised timeline event produced by an analysis module."""

    occurred_at: Optional[datetime]
    event_type: str
    source: str
    description: str
    severity: Severity = Severity.INFORMATIONAL
    original_timestamp: Optional[str] = None
    original_timezone: Optional[str] = None
    timestamp_uncertain: bool = False
    username: Optional[str] = None
    hostname: Optional[str] = None
    source_ip: Optional[str] = None
    evidence_id: Optional[str] = None
    raw_reference: Optional[str] = None
    extra: Dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> Dict[str, Any]:
        payload = asdict(self)
        payload["occurred_at"] = iso(self.occurred_at)
        payload["severity"] = self.severity.value
        return payload


# Sequences that are meaningful when they occur close together, in order.
CORRELATION_PATTERNS: List[Dict[str, Any]] = [
    {
        "name": "Brute force followed by successful authentication",
        "sequence": ["failed_authentication", "successful_authentication"],
        "window_minutes": 15,
        "indicators": ["brute_force", "suspicious_authentication"],
        "explanation": (
            "Repeated failed logins immediately followed by a success is the classic "
            "signature of a password-guessing attack that eventually worked."
        ),
    },
    {
        "name": "Authentication followed by privilege escalation",
        "sequence": ["successful_authentication", "privilege_escalation"],
        "window_minutes": 20,
        "indicators": ["privilege_escalation"],
        "explanation": (
            "A login followed quickly by a privilege-escalation action suggests the "
            "account was used to gain higher rights."
        ),
    },
    {
        "name": "Privilege escalation followed by persistence",
        "sequence": ["privilege_escalation", "persistence"],
        "window_minutes": 60,
        "indicators": ["privilege_escalation", "persistence"],
        "explanation": (
            "Establishing persistence straight after gaining elevated rights is a "
            "standard attacker workflow for keeping access."
        ),
    },
    {
        "name": "Suspicious execution followed by outbound network activity",
        "sequence": ["process_execution", "network_activity"],
        "window_minutes": 30,
        "indicators": ["execution", "exfiltration"],
        "explanation": (
            "A suspicious process followed by outbound traffic may indicate command "
            "and control or data egress."
        ),
    },
    {
        "name": "Account creation followed by privileged use",
        "sequence": ["account_created", "privilege_escalation"],
        "window_minutes": 120,
        "indicators": ["persistence", "privilege_escalation"],
        "explanation": (
            "A newly created account used for privileged actions shortly afterwards "
            "is a common backdoor-account pattern."
        ),
    },
]

# Kill-chain stage each event type belongs to, for attack-progression scoring.
STAGE_MAP: Dict[str, str] = {
    "failed_authentication": "initial_access",
    "successful_authentication": "initial_access",
    "account_created": "persistence",
    "persistence": "persistence",
    "privilege_escalation": "privilege_escalation",
    "process_execution": "execution",
    "credential_access": "credential_access",
    "network_activity": "command_and_control",
    "file_created": "execution",
    "yara_match": "execution",
    "service_installed": "persistence",
    "scheduled_task": "persistence",
}


def sort_entries(entries: Sequence[TimelineEntry]) -> List[TimelineEntry]:
    """Chronological sort; entries without a timestamp are placed last."""
    return sorted(
        entries,
        key=lambda e: (
            e.occurred_at is None,
            to_utc(e.occurred_at) if e.occurred_at else datetime.max.replace(tzinfo=None),
        ),
    )


def build_timeline(entry_groups: Iterable[Sequence[TimelineEntry]]) -> List[TimelineEntry]:
    """Merge entries from several analysis modules into one ordered timeline."""
    merged: List[TimelineEntry] = []
    for group in entry_groups:
        merged.extend(group)
    ordered = sort_entries(merged)
    logger.info("Timeline built with %d event(s)", len(ordered))
    return ordered


def find_correlations(entries: Sequence[TimelineEntry]) -> List[Dict[str, Any]]:
    """Detect known suspicious sequences across the timeline.

    Only events with parsed timestamps take part in ordering comparisons, since
    an unknown time cannot establish that one event followed another.
    """
    # Sequence detection needs real entries; serialised dictionaries carry no
    # comparable datetime, so they are skipped rather than mis-ordered.
    entries = [e for e in entries if not isinstance(e, dict)]
    timed = [e for e in sort_entries(entries) if e.occurred_at is not None]
    results: List[Dict[str, Any]] = []

    for pattern in CORRELATION_PATTERNS:
        first_type, second_type = pattern["sequence"]
        window = timedelta(minutes=pattern["window_minutes"])
        for i, first in enumerate(timed):
            if first.event_type != first_type:
                continue
            for second in timed[i + 1:]:
                delta = to_utc(second.occurred_at) - to_utc(first.occurred_at)
                if delta > window:
                    break
                if second.event_type != second_type:
                    continue
                if (
                    first.username and second.username
                    and first.username.lower() != second.username.lower()
                    and not (first.source_ip and first.source_ip == second.source_ip)
                ):
                    # Different user and different source - weak linkage, skip.
                    continue
                results.append({
                    "pattern": pattern["name"],
                    "explanation": pattern["explanation"],
                    "indicators": pattern["indicators"],
                    "window_minutes": pattern["window_minutes"],
                    "gap_seconds": int(delta.total_seconds()),
                    "first_event": first.as_dict(),
                    "second_event": second.as_dict(),
                })
                break

    # De-duplicate on the outcome event: many failures can precede one success, and
    # reporting that sequence once is what an analyst needs.  The earliest matching
    # first event is kept because it marks the start of the activity.
    unique: Dict[str, Dict[str, Any]] = {}
    for item in sorted(results, key=lambda r: r["gap_seconds"]):
        key = (
            f"{item['pattern']}|{item['second_event']['occurred_at']}|"
            f"{item['second_event']['description'][:80]}"
        )
        unique[key] = item
    correlations = list(unique.values())
    logger.info("Identified %d correlated sequence(s)", len(correlations))
    return correlations


def _event_type_of(entry: Any) -> Optional[str]:
    """Read ``event_type`` from a TimelineEntry or an equivalent dictionary."""
    if isinstance(entry, dict):
        value = entry.get("event_type")
    else:
        value = getattr(entry, "event_type", None)
    return str(value) if value else None


def attack_stages(entries: Sequence[Any]) -> List[str]:
    """Distinct kill-chain stages represented on the timeline.

    Accepts :class:`TimelineEntry` objects or their dictionary form, so the AI
    agents can pass serialised state straight through.
    """
    stages = {
        STAGE_MAP[event_type]
        for event_type in (_event_type_of(e) for e in entries)
        if event_type in STAGE_MAP
    }
    order = [
        "initial_access", "execution", "persistence", "privilege_escalation",
        "credential_access", "command_and_control", "exfiltration",
    ]
    return [stage for stage in order if stage in stages]


def timeline_gaps(entries: Sequence[TimelineEntry], gap_minutes: int = 60) -> List[Dict[str, Any]]:
    """Report quiet periods between consecutive events (evidence gaps)."""
    timed = [e for e in sort_entries(entries) if e.occurred_at is not None]
    gaps: List[Dict[str, Any]] = []
    for first, second in zip(timed, timed[1:]):
        delta = to_utc(second.occurred_at) - to_utc(first.occurred_at)
        if delta >= timedelta(minutes=gap_minutes):
            gaps.append({
                "from": iso(first.occurred_at),
                "to": iso(second.occurred_at),
                "gap_minutes": int(delta.total_seconds() // 60),
                "note": "No events recorded in this period; evidence coverage may be incomplete",
            })
    return gaps


def summarise_timeline(entries: Sequence[TimelineEntry]) -> Dict[str, Any]:
    """Headline statistics used by the dashboard and reports."""
    timed = [e for e in entries if e.occurred_at is not None]
    uncertain = [e for e in entries if e.occurred_at is None or e.timestamp_uncertain]
    by_severity: Dict[str, int] = {level.value: 0 for level in Severity}
    by_type: Dict[str, int] = {}
    by_source: Dict[str, int] = {}
    for entry in entries:
        by_severity[entry.severity.value] += 1
        by_type[entry.event_type] = by_type.get(entry.event_type, 0) + 1
        by_source[entry.source] = by_source.get(entry.source, 0) + 1
    return {
        "total_events": len(entries),
        "events_with_timestamp": len(timed),
        "events_with_uncertain_timestamp": len(uncertain),
        "first_event": iso(min((e.occurred_at for e in timed), default=None)),
        "last_event": iso(max((e.occurred_at for e in timed), default=None)),
        "by_severity": by_severity,
        "by_event_type": dict(sorted(by_type.items(), key=lambda kv: -kv[1])),
        "by_source": dict(sorted(by_source.items(), key=lambda kv: -kv[1])),
        "attack_stages": attack_stages(entries),
    }


def to_csv(entries: Sequence[TimelineEntry]) -> str:
    """Render the timeline as CSV text."""
    buffer = io.StringIO()
    fieldnames = [
        "occurred_at", "original_timestamp", "timestamp_uncertain", "event_type",
        "severity", "source", "evidence_id", "username", "hostname", "source_ip",
        "description", "raw_reference",
    ]
    writer = csv.DictWriter(buffer, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    for entry in sort_entries(entries):
        row = entry.as_dict()
        writer.writerow({key: row.get(key, "") for key in fieldnames})
    return buffer.getvalue()


def to_json(entries: Sequence[TimelineEntry]) -> str:
    """Render the timeline as a JSON document with a summary header."""
    return json.dumps(
        {
            "summary": summarise_timeline(entries),
            "events": [entry.as_dict() for entry in sort_entries(entries)],
        },
        indent=2,
        default=str,
    )
