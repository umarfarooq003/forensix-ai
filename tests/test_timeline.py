"""Tests for timeline reconstruction, correlation and export."""
from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timedelta, timezone

from app.core.analysis_service import analyze_case, case_timeline_entries
from app.core.timeline_engine import (
    TimelineEntry, attack_stages, build_timeline, find_correlations, sort_entries,
    summarise_timeline, timeline_gaps, to_csv, to_json,
)
from app.database import repository as repo
from app.database.models import Severity
from app.utils.timestamps import parse_timestamp, to_utc, utc_now

BASE = datetime(2026, 12, 24, 9, 0, tzinfo=timezone.utc)


def _entry(offset_minutes: int, event_type: str, description: str,
           severity: Severity = Severity.LOW, **kwargs) -> TimelineEntry:
    return TimelineEntry(
        occurred_at=BASE + timedelta(minutes=offset_minutes),
        event_type=event_type, source="auth.log", description=description,
        severity=severity, **kwargs,
    )


# --------------------------------------------------------------- timestamps
def test_parse_timestamp_handles_iso_and_syslog():
    """ISO and syslog formats both parse; syslog has an inferred year."""
    parsed, assumed = parse_timestamp("2026-12-24T09:15:00Z")
    assert parsed == datetime(2026, 12, 24, 9, 15, tzinfo=timezone.utc)
    assert assumed is False

    parsed, assumed = parse_timestamp("Dec 24 09:15:00", assumed_year=2026)
    assert parsed is not None and parsed.year == 2026
    assert assumed is True


def test_parse_timestamp_returns_none_for_garbage():
    """An unparsable timestamp is never guessed."""
    parsed, assumed = parse_timestamp("not a timestamp")
    assert parsed is None and assumed is False


def test_to_utc_normalises_naive_and_aware():
    """Naive datetimes are treated as UTC; aware ones are converted."""
    naive = datetime(2026, 12, 24, 9, 0)
    assert to_utc(naive).tzinfo == timezone.utc
    other = datetime(2026, 12, 24, 14, 0, tzinfo=timezone(timedelta(hours=5)))
    assert to_utc(other).hour == 9


# ------------------------------------------------------------------ ordering
def test_entries_sort_chronologically_with_unknowns_last():
    """Events without a timestamp go to the end, never to an invented position."""
    entries = [
        _entry(5, "generic", "second"),
        TimelineEntry(None, "generic", "auth.log", "unknown time",
                      timestamp_uncertain=True),
        _entry(0, "generic", "first"),
    ]
    ordered = sort_entries(entries)
    assert ordered[0].description == "first"
    assert ordered[1].description == "second"
    assert ordered[-1].occurred_at is None


def test_build_timeline_merges_sources():
    """Entries from several modules merge into one ordered timeline."""
    group_a = [_entry(0, "failed_authentication", "a")]
    group_b = [_entry(2, "successful_authentication", "b")]
    merged = build_timeline([group_a, group_b])
    assert [e.description for e in merged] == ["a", "b"]


# --------------------------------------------------------------- correlation
def test_find_correlations_detects_brute_force_then_success():
    """The brute-force-then-success sequence is recognised once."""
    entries = [
        _entry(index, "failed_authentication", f"fail {index}",
               username="admin", source_ip="203.0.113.45")
        for index in range(5)
    ] + [
        _entry(6, "successful_authentication", "accepted password",
               Severity.HIGH, username="admin", source_ip="203.0.113.45")
    ]
    correlations = find_correlations(entries)
    patterns = [c["pattern"] for c in correlations]
    assert patterns.count("Brute force followed by successful authentication") == 1
    assert correlations[0]["explanation"]


def test_find_correlations_detects_escalation_chain():
    """Login, escalation and persistence are each linked in order."""
    entries = [
        _entry(0, "successful_authentication", "login", username="admin"),
        _entry(3, "privilege_escalation", "sudo bash", username="admin"),
        _entry(10, "persistence", "cron replaced", username="admin"),
    ]
    patterns = {c["pattern"] for c in find_correlations(entries)}
    assert "Authentication followed by privilege escalation" in patterns
    assert "Privilege escalation followed by persistence" in patterns


def test_correlation_ignores_events_outside_the_window():
    """Events too far apart are not linked."""
    entries = [
        _entry(0, "failed_authentication", "fail", username="a", source_ip="1.2.3.4"),
        _entry(600, "successful_authentication", "success", username="a",
               source_ip="1.2.3.4"),
    ]
    assert find_correlations(entries) == []


def test_attack_stages_accepts_entries_and_dicts():
    """Stage detection works on objects and on serialised state."""
    entries = [
        _entry(0, "failed_authentication", "a"),
        _entry(1, "persistence", "b"),
    ]
    assert attack_stages(entries) == ["initial_access", "persistence"]
    assert attack_stages([e.as_dict() for e in entries]) == ["initial_access",
                                                             "persistence"]


# ------------------------------------------------------------------- summary
def test_summarise_timeline_counts_uncertainty():
    """Uncertain and missing timestamps are counted separately."""
    entries = [
        _entry(0, "failed_authentication", "a"),
        TimelineEntry(None, "generic", "auth.log", "no time",
                      timestamp_uncertain=True),
        _entry(2, "persistence", "b", timestamp_uncertain=True),
    ]
    summary = summarise_timeline(entries)
    assert summary["total_events"] == 3
    assert summary["events_with_timestamp"] == 2
    assert summary["events_with_uncertain_timestamp"] == 2


def test_timeline_gaps_reports_quiet_periods():
    """A long quiet period between events is reported as a coverage gap."""
    entries = [_entry(0, "generic", "a"), _entry(180, "generic", "b")]
    gaps = timeline_gaps(entries, gap_minutes=60)
    assert len(gaps) == 1
    assert gaps[0]["gap_minutes"] == 180


# -------------------------------------------------------------------- export
def test_timeline_csv_export_has_expected_columns():
    """CSV export preserves the original timestamp and the uncertainty flag."""
    entries = [_entry(0, "failed_authentication", "a", original_timestamp="Dec 24 09:00:00")]
    rows = list(csv.DictReader(io.StringIO(to_csv(entries))))
    assert rows[0]["event_type"] == "failed_authentication"
    assert rows[0]["original_timestamp"] == "Dec 24 09:00:00"
    assert "timestamp_uncertain" in rows[0]


def test_timeline_json_export_includes_summary():
    """JSON export carries both the summary and the events."""
    payload = json.loads(to_json([_entry(0, "generic", "a")]))
    assert "summary" in payload and "events" in payload
    assert payload["summary"]["total_events"] == 1


# ------------------------------------------------------------------ pipeline
def test_pipeline_builds_timeline_from_evidence(session, investigation, linux_evidence):
    """Analysis writes timeline events that can be read back in order."""
    analyze_case(session, investigation, actor="pytest")
    session.commit()

    events = repo.list_timeline(session, investigation.id)
    assert len(events) > 5
    timed = [e.occurred_at for e in events if e.occurred_at]
    assert timed == sorted(timed), "stored timeline must read back in order"

    entries = case_timeline_entries(session, investigation)
    assert attack_stages(entries)


def test_rebuilding_timeline_does_not_duplicate(session, investigation, linux_evidence):
    """Re-analysing a case replaces the timeline instead of appending to it."""
    analyze_case(session, investigation, actor="pytest")
    session.commit()
    first = len(repo.list_timeline(session, investigation.id))

    analyze_case(session, investigation, actor="pytest", rebuild_timeline=True)
    session.commit()
    assert len(repo.list_timeline(session, investigation.id)) == first
