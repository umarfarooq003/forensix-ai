"""Windows event-log parsing.

Three input shapes are supported:

* native ``.evtx`` binary logs via ``python-evtx`` (optional dependency);
* CSV exports from Event Viewer / wevtutil / PowerShell ``Get-WinEvent``;
* JSON / JSONL exports.

When ``python-evtx`` is missing the module reports the limitation instead of
failing, and the rest of the application keeps working.
"""
from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from app.utils.logging import get_logger
from app.utils.timestamps import parse_timestamp

logger = get_logger(__name__)

MAX_RECORDS = 50_000

# XML field extraction for evtx records.
_SYSTEM_EVENTID_RE = re.compile(r"<EventID[^>]*>(\d+)</EventID>")
_SYSTEM_TIME_RE = re.compile(r"<TimeCreated[^>]*SystemTime=['\"]([^'\"]+)['\"]")
_COMPUTER_RE = re.compile(r"<Computer>([^<]*)</Computer>")
_CHANNEL_RE = re.compile(r"<Channel>([^<]*)</Channel>")
_PROVIDER_RE = re.compile(r"<Provider[^>]*Name=['\"]([^'\"]+)['\"]")
_LEVEL_RE = re.compile(r"<Level>(\d+)</Level>")
_DATA_RE = re.compile(r"<Data\s+Name=['\"]([^'\"]+)['\"]>(.*?)</Data>", re.DOTALL)
_DATA_PLAIN_RE = re.compile(r"<Data>(.*?)</Data>", re.DOTALL)


def evtx_available() -> bool:
    """True when ``python-evtx`` can be imported."""
    try:
        import Evtx.Evtx  # type: ignore  # noqa: F401

        return True
    except Exception:  # pragma: no cover - optional dependency
        return False


@dataclass
class WindowsEventRecord:
    """A normalised Windows event-log record."""

    event_id: str
    occurred_at: Optional[datetime]
    original_timestamp: Optional[str]
    timestamp_uncertain: bool
    channel: Optional[str] = None
    provider: Optional[str] = None
    computer: Optional[str] = None
    level: Optional[str] = None
    username: Optional[str] = None
    target_user: Optional[str] = None
    source_ip: Optional[str] = None
    process_name: Optional[str] = None
    command_line: Optional[str] = None
    logon_type: Optional[str] = None
    service_name: Optional[str] = None
    task_name: Optional[str] = None
    record_number: Optional[int] = None
    data: Dict[str, str] = field(default_factory=dict)
    raw_excerpt: str = ""

    def as_dict(self) -> Dict[str, Any]:
        return {
            "event_id": self.event_id,
            "occurred_at": self.occurred_at.isoformat() if self.occurred_at else None,
            "original_timestamp": self.original_timestamp,
            "timestamp_uncertain": self.timestamp_uncertain,
            "channel": self.channel,
            "provider": self.provider,
            "computer": self.computer,
            "level": self.level,
            "username": self.username,
            "target_user": self.target_user,
            "source_ip": self.source_ip,
            "process_name": self.process_name,
            "command_line": self.command_line,
            "logon_type": self.logon_type,
            "service_name": self.service_name,
            "task_name": self.task_name,
            "record_number": self.record_number,
            "data": self.data,
        }


@dataclass
class EventLogParseResult:
    """Parsed records plus any limitation encountered."""

    source: str
    parser: str
    records: List[WindowsEventRecord] = field(default_factory=list)
    total_records: int = 0
    errors: List[str] = field(default_factory=list)
    limitations: List[str] = field(default_factory=list)

    @property
    def parsed(self) -> bool:
        return bool(self.records)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "parser": self.parser,
            "total_records": self.total_records,
            "record_count": len(self.records),
            "errors": self.errors,
            "limitations": self.limitations,
            "records": [r.as_dict() for r in self.records[:500]],
        }


def _map_fields(data: Dict[str, str]) -> Dict[str, Optional[str]]:
    """Map common EventData field names onto normalised attributes."""
    lowered = {k.lower(): (v or "").strip() for k, v in data.items()}

    def pick(*names: str) -> Optional[str]:
        for name in names:
            value = lowered.get(name.lower())
            if value and value not in {"-", "N/A", "NULL"}:
                return value
        return None

    return {
        "username": pick("SubjectUserName", "AccountName", "User", "TargetUserName"),
        "target_user": pick("TargetUserName", "MemberName", "NewTargetUserName"),
        "source_ip": pick("IpAddress", "SourceNetworkAddress", "ClientAddress",
                          "SourceAddress", "WorkstationName"),
        "process_name": pick("NewProcessName", "ProcessName", "Image", "ServiceFileName"),
        "command_line": pick("CommandLine", "ProcessCommandLine", "ScriptBlockText"),
        "logon_type": pick("LogonType"),
        "service_name": pick("ServiceName", "ServiceFileName"),
        "task_name": pick("TaskName"),
    }


def parse_evtx(path: Path, max_records: int = MAX_RECORDS) -> EventLogParseResult:
    """Parse a native ``.evtx`` file using python-evtx."""
    file_path = Path(path)
    result = EventLogParseResult(source=file_path.name, parser="python-evtx")
    if not evtx_available():
        result.limitations.append(
            "python-evtx is not installed, so native .evtx files cannot be parsed. "
            "Install it with 'pip install python-evtx', or export the log to CSV/JSON "
            "from Event Viewer and upload that instead."
        )
        logger.warning("python-evtx unavailable; skipping %s", file_path.name)
        return result

    import Evtx.Evtx as evtx  # type: ignore

    try:
        with evtx.Evtx(str(file_path)) as log:
            for index, record in enumerate(log.records()):
                if index >= max_records:
                    result.limitations.append(
                        f"Stopped after {max_records} records to protect memory"
                    )
                    break
                try:
                    xml = record.xml()
                except Exception as exc:  # pragma: no cover - corrupt record
                    result.errors.append(f"record {index}: {exc}")
                    continue
                parsed = _record_from_xml(xml, record_number=getattr(record, "record_num",
                                                                    lambda: index)())
                if parsed is not None:
                    result.records.append(parsed)
                result.total_records = index + 1
    except Exception as exc:
        result.errors.append(f"evtx parsing failed: {exc}")
        logger.warning("Failed to parse %s: %s", file_path.name, exc)
        return result

    logger.info("Parsed %d record(s) from %s", len(result.records), file_path.name)
    return result


def _record_from_xml(xml: str, record_number: Optional[int] = None
                     ) -> Optional[WindowsEventRecord]:
    """Build a record from an evtx XML string."""
    event_id_match = _SYSTEM_EVENTID_RE.search(xml)
    if not event_id_match:
        return None
    raw_time = _SYSTEM_TIME_RE.search(xml)
    occurred_at, assumed = parse_timestamp(raw_time.group(1) if raw_time else None)

    data: Dict[str, str] = {name: value.strip() for name, value in _DATA_RE.findall(xml)}
    if not data:
        plain = [v.strip() for v in _DATA_PLAIN_RE.findall(xml)]
        data = {f"Data{i}": v for i, v in enumerate(plain) if v}

    mapped = _map_fields(data)
    level_match = _LEVEL_RE.search(xml)
    computer_match = _COMPUTER_RE.search(xml)
    channel_match = _CHANNEL_RE.search(xml)
    provider_match = _PROVIDER_RE.search(xml)

    return WindowsEventRecord(
        event_id=event_id_match.group(1),
        occurred_at=occurred_at,
        original_timestamp=raw_time.group(1) if raw_time else None,
        timestamp_uncertain=assumed or occurred_at is None,
        channel=channel_match.group(1) if channel_match else None,
        provider=provider_match.group(1) if provider_match else None,
        computer=computer_match.group(1) if computer_match else None,
        level=level_match.group(1) if level_match else None,
        record_number=record_number,
        data=data,
        raw_excerpt=xml[:800],
        **mapped,
    )


def parse_csv(path: Path, max_records: int = MAX_RECORDS) -> EventLogParseResult:
    """Parse a CSV export of a Windows event log."""
    file_path = Path(path)
    result = EventLogParseResult(source=file_path.name, parser="csv")
    try:
        text = file_path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError as exc:
        result.errors.append(f"could not read file: {exc}")
        return result

    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        result.errors.append("CSV file has no header row")
        return result

    header_map = {(name or "").strip().lower(): name for name in reader.fieldnames}

    def column(row: Dict[str, str], *candidates: str) -> Optional[str]:
        for candidate in candidates:
            key = header_map.get(candidate.lower())
            if key and row.get(key):
                value = str(row[key]).strip()
                if value and value not in {"-", "N/A"}:
                    return value
        return None

    for index, row in enumerate(reader):
        if index >= max_records:
            result.limitations.append(f"Stopped after {max_records} rows")
            break
        result.total_records = index + 1
        event_id = column(row, "EventID", "Event ID", "Id", "event_id")
        if not event_id:
            continue
        raw_ts = column(row, "TimeCreated", "Date and Time", "TimeGenerated",
                        "Timestamp", "time", "timestamp")
        occurred_at, assumed = parse_timestamp(raw_ts)
        data = {k: str(v) for k, v in row.items() if k and v}
        mapped = _map_fields(data)
        # Explicit columns win over EventData heuristics.
        explicit = {
            "username": column(row, "Account Name", "User", "SubjectUserName", "username"),
            "source_ip": column(row, "Source Network Address", "IpAddress",
                                "Source IP", "source_ip"),
            "process_name": column(row, "Process Name", "NewProcessName", "process_name"),
            "command_line": column(row, "CommandLine", "Command Line", "command_line"),
            "logon_type": column(row, "Logon Type", "LogonType", "logon_type"),
            "task_name": column(row, "TaskName", "Task Name"),
            "service_name": column(row, "ServiceName", "Service Name"),
        }
        for key, value in explicit.items():
            if value:
                mapped[key] = value

        result.records.append(WindowsEventRecord(
            event_id=re.sub(r"\D", "", event_id) or event_id,
            occurred_at=occurred_at,
            original_timestamp=raw_ts,
            timestamp_uncertain=assumed or occurred_at is None,
            channel=column(row, "LogName", "Channel", "Log Name"),
            provider=column(row, "ProviderName", "Source", "Provider"),
            computer=column(row, "MachineName", "Computer", "Hostname"),
            level=column(row, "LevelDisplayName", "Level"),
            target_user=column(row, "TargetUserName", "Target Account Name") or mapped.get("target_user"),
            record_number=index + 1,
            data=data,
            raw_excerpt=json.dumps(data)[:800],
            **{k: v for k, v in mapped.items() if k != "target_user"},
        ))

    logger.info("Parsed %d CSV event row(s) from %s", len(result.records), file_path.name)
    return result


def parse_json(path: Path, max_records: int = MAX_RECORDS) -> EventLogParseResult:
    """Parse a JSON or JSONL export of a Windows event log."""
    file_path = Path(path)
    result = EventLogParseResult(source=file_path.name, parser="json")
    try:
        text = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        result.errors.append(f"could not read file: {exc}")
        return result

    rows: List[Dict[str, Any]] = []
    try:
        payload = json.loads(text)
        if isinstance(payload, list):
            rows = [r for r in payload if isinstance(r, dict)]
        elif isinstance(payload, dict):
            for key in ("records", "events", "Events", "data"):
                if isinstance(payload.get(key), list):
                    rows = [r for r in payload[key] if isinstance(r, dict)]
                    break
            else:
                rows = [payload]
    except json.JSONDecodeError:
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
                if isinstance(item, dict):
                    rows.append(item)
            except json.JSONDecodeError:
                continue
        if not rows:
            result.errors.append("file is neither valid JSON nor JSONL")
            return result

    for index, row in enumerate(rows[:max_records]):
        result.total_records = index + 1
        flat = {str(k): str(v) for k, v in row.items() if not isinstance(v, (dict, list))}
        for key, value in row.items():
            if isinstance(value, dict):
                flat.update({f"{key}.{k}": str(v) for k, v in value.items()})
        event_id = flat.get("EventID") or flat.get("event_id") or flat.get("Id") or \
            flat.get("EventData.EventID")
        if not event_id:
            continue
        raw_ts = (flat.get("TimeCreated") or flat.get("timestamp") or flat.get("Timestamp")
                  or flat.get("@timestamp") or flat.get("TimeGenerated"))
        occurred_at, assumed = parse_timestamp(raw_ts)
        mapped = _map_fields(flat)
        result.records.append(WindowsEventRecord(
            event_id=re.sub(r"\D", "", str(event_id)) or str(event_id),
            occurred_at=occurred_at,
            original_timestamp=raw_ts,
            timestamp_uncertain=assumed or occurred_at is None,
            channel=flat.get("Channel") or flat.get("LogName"),
            provider=flat.get("ProviderName") or flat.get("Provider") or flat.get("Source"),
            computer=flat.get("Computer") or flat.get("MachineName") or flat.get("Hostname"),
            level=flat.get("Level") or flat.get("LevelDisplayName"),
            target_user=flat.get("TargetUserName") or mapped.get("target_user"),
            record_number=index + 1,
            data=flat,
            raw_excerpt=json.dumps(flat)[:800],
            **{k: v for k, v in mapped.items() if k != "target_user"},
        ))

    logger.info("Parsed %d JSON event record(s) from %s", len(result.records), file_path.name)
    return result


def parse_event_log(path: Path) -> EventLogParseResult:
    """Dispatch to the right parser based on the file extension."""
    file_path = Path(path)
    suffix = file_path.suffix.lower()
    if suffix == ".evtx":
        return parse_evtx(file_path)
    if suffix == ".csv":
        return parse_csv(file_path)
    if suffix in {".json", ".jsonl"}:
        return parse_json(file_path)
    result = EventLogParseResult(source=file_path.name, parser="none")
    result.limitations.append(
        f"'{suffix}' is not a recognised Windows event-log export format "
        "(expected .evtx, .csv, .json or .jsonl)"
    )
    return result
