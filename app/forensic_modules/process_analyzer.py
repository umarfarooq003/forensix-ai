"""Process analysis.

Two sources are supported:

1. process listings supplied as evidence (CSV / JSON exports from ``ps``,
   ``tasklist``, Sysinternals, EDR or Volatility ``pslist``);
2. an authorised read-only snapshot of the local host via ``psutil``.

This module never terminates, suspends or otherwise modifies a process.  It
only reads and reports.
"""
from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.core.timeline_engine import TimelineEntry
from app.database.models import Confidence, Severity
from app.utils.logging import get_logger
from app.utils.timestamps import parse_timestamp

logger = get_logger(__name__)

# Parent -> child relationships that are unusual on a healthy host.
SUSPICIOUS_PARENT_CHILD: Dict[str, List[str]] = {
    "winword.exe": ["cmd.exe", "powershell.exe", "wscript.exe", "mshta.exe", "rundll32.exe"],
    "excel.exe": ["cmd.exe", "powershell.exe", "wscript.exe", "mshta.exe"],
    "outlook.exe": ["cmd.exe", "powershell.exe", "wscript.exe"],
    "w3wp.exe": ["cmd.exe", "powershell.exe", "net.exe", "whoami.exe"],
    "httpd": ["sh", "bash", "nc", "python"],
    "nginx": ["sh", "bash", "nc", "python"],
    "sqlservr.exe": ["cmd.exe", "powershell.exe"],
    "services.exe": ["cmd.exe"],
    "apache2": ["sh", "bash", "nc"],
}

# Directories from which a running executable is suspicious.
UNUSUAL_EXECUTION_PATHS = (
    "\\temp\\", "\\tmp\\", "\\appdata\\local\\temp", "\\users\\public",
    "\\programdata\\", "\\downloads\\", "\\$recycle.bin",
    "/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/",
)

# Process names that masquerade as system binaries.
SYSTEM_PROCESS_EXPECTED_PATHS: Dict[str, str] = {
    "svchost.exe": "c:\\windows\\system32",
    "lsass.exe": "c:\\windows\\system32",
    "services.exe": "c:\\windows\\system32",
    "winlogon.exe": "c:\\windows\\system32",
    "csrss.exe": "c:\\windows\\system32",
    "explorer.exe": "c:\\windows",
    "smss.exe": "c:\\windows\\system32",
    "wininit.exe": "c:\\windows\\system32",
    "spoolsv.exe": "c:\\windows\\system32",
}

SUSPICIOUS_ARGUMENTS = {
    "-enc": "encoded PowerShell command",
    "-encodedcommand": "encoded PowerShell command",
    "-nop": "PowerShell profile skipped",
    "-w hidden": "hidden window",
    "/c ": "command shell one-liner",
    "-e ": "netcat execute flag (reverse shell)",
    "/dev/tcp/": "bash network redirection (reverse shell)",
    "base64 -d": "base64 decoding",
    "curl ": "remote download",
    "wget ": "remote download",
    "chmod 777": "permissive file mode",
    "nohup ": "detached background execution",
}


@dataclass
class ProcessRecord:
    """One process observed in evidence or on the local host."""

    name: str
    pid: Optional[int] = None
    ppid: Optional[int] = None
    parent_name: Optional[str] = None
    executable_path: Optional[str] = None
    username: Optional[str] = None
    command_line: Optional[str] = None
    start_time: Optional[datetime] = None
    status: Optional[str] = None
    source: str = "evidence"

    def as_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "pid": self.pid,
            "ppid": self.ppid,
            "parent_name": self.parent_name,
            "executable_path": self.executable_path,
            "username": self.username,
            "command_line": self.command_line,
            "start_time": self.start_time.isoformat() if self.start_time else None,
            "status": self.status,
            "source": self.source,
        }


@dataclass
class ProcessFinding:
    """A detection about a process."""

    title: str
    description: str
    detection_reason: str
    severity: Severity
    confidence: Confidence
    indicator_category: str
    process_name: Optional[str] = None
    username: Optional[str] = None
    file_path: Optional[str] = None
    occurred_at: Optional[datetime] = None
    raw_reference: Optional[str] = None
    extra: Dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "title": self.title,
            "description": self.description,
            "detection_reason": self.detection_reason,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "indicator_category": self.indicator_category,
            "process_name": self.process_name,
            "username": self.username,
            "file_path": self.file_path,
            "occurred_at": self.occurred_at.isoformat() if self.occurred_at else None,
            "raw_reference": self.raw_reference,
            "extra": self.extra,
        }


@dataclass
class ProcessAnalysisResult:
    """Processes plus findings from one source."""

    source: str
    processes: List[ProcessRecord] = field(default_factory=list)
    findings: List[ProcessFinding] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    limitations: List[str] = field(default_factory=list)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "process_count": len(self.processes),
            "processes": [p.as_dict() for p in self.processes[:500]],
            "findings": [f.as_dict() for f in self.findings],
            "errors": self.errors,
            "limitations": self.limitations,
        }


def _basename(path: Optional[str]) -> Optional[str]:
    if not path:
        return None
    return path.replace("/", "\\").rsplit("\\", 1)[-1].lower()


def _pick(row: Dict[str, Any], *names: str) -> Optional[str]:
    lowered = {str(k).strip().lower(): v for k, v in row.items()}
    for name in names:
        value = lowered.get(name.lower())
        if value not in (None, "", "-", "N/A"):
            return str(value).strip()
    return None


def _record_from_row(row: Dict[str, Any], source: str) -> Optional[ProcessRecord]:
    """Build a :class:`ProcessRecord` from a CSV/JSON row."""
    name = _pick(row, "Name", "ImageName", "Image Name", "process", "process_name",
                 "COMMAND", "Comm", "pslist_name")
    path = _pick(row, "ExecutablePath", "Path", "Image", "exe", "executable_path")
    if not name and path:
        name = _basename(path)
    if not name:
        return None

    def _int(value: Optional[str]) -> Optional[int]:
        if value is None:
            return None
        digits = re.sub(r"\D", "", str(value))
        return int(digits) if digits else None

    start_raw = _pick(row, "StartTime", "Start Time", "CreateTime", "START", "created",
                      "start_time")
    start_time, _ = parse_timestamp(start_raw)

    return ProcessRecord(
        name=name.strip(),
        pid=_int(_pick(row, "PID", "ProcessId", "Process Id", "pid")),
        ppid=_int(_pick(row, "PPID", "ParentProcessId", "Parent PID", "ppid")),
        parent_name=_basename(_pick(row, "ParentProcessName", "Parent", "parent_name",
                                    "PPID Name")),
        executable_path=path,
        username=_pick(row, "UserName", "User Name", "User", "Owner", "username"),
        command_line=_pick(row, "CommandLine", "Command Line", "cmdline", "Args",
                           "command_line"),
        start_time=start_time,
        status=_pick(row, "Status", "State", "status"),
        source=source,
    )


def parse_process_listing(path: Path) -> ProcessAnalysisResult:
    """Parse a CSV or JSON process listing supplied as evidence."""
    file_path = Path(path)
    result = ProcessAnalysisResult(source=file_path.name)
    suffix = file_path.suffix.lower()
    try:
        text = file_path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError as exc:
        result.errors.append(f"could not read file: {exc}")
        return result

    rows: List[Dict[str, Any]] = []
    if suffix == ".csv":
        reader = csv.DictReader(io.StringIO(text))
        rows = [dict(row) for row in reader]
    elif suffix in {".json", ".jsonl"}:
        try:
            payload = json.loads(text)
            if isinstance(payload, list):
                rows = [r for r in payload if isinstance(r, dict)]
            elif isinstance(payload, dict):
                for key in ("processes", "data", "rows"):
                    if isinstance(payload.get(key), list):
                        rows = [r for r in payload[key] if isinstance(r, dict)]
                        break
        except json.JSONDecodeError:
            for line in text.splitlines():
                line = line.strip()
                if line:
                    try:
                        item = json.loads(line)
                        if isinstance(item, dict):
                            rows.append(item)
                    except json.JSONDecodeError:
                        continue
    else:
        result.limitations.append(
            f"'{suffix}' is not a supported process-listing format (expected .csv or .json)"
        )
        return result

    for row in rows:
        record = _record_from_row(row, file_path.name)
        if record is not None:
            result.processes.append(record)

    if not result.processes and rows:
        result.limitations.append(
            "No process rows could be recognised; expected columns such as "
            "Name/ImageName, PID, PPID, ExecutablePath, CommandLine"
        )

    result.findings = detect_suspicious_processes(result.processes)
    logger.info("Parsed %d process record(s) from %s", len(result.processes), file_path.name)
    return result


def snapshot_local_processes(authorized: bool = False, limit: int = 1000
                             ) -> ProcessAnalysisResult:
    """Read-only snapshot of local processes.

    ``authorized`` must be set explicitly by the investigator - the application
    will not inspect the host it runs on by default.
    """
    result = ProcessAnalysisResult(source="local_host_snapshot")
    if not authorized:
        result.limitations.append(
            "Local process inspection was not authorised. Set authorized=True only on a "
            "system you are permitted to examine."
        )
        return result
    try:
        import psutil  # type: ignore
    except ImportError:  # pragma: no cover - psutil is in requirements
        result.limitations.append("psutil is not installed; local snapshot unavailable")
        return result

    by_pid: Dict[int, str] = {}
    raw: List[Any] = []
    for proc in psutil.process_iter(["pid", "ppid", "name", "username", "exe",
                                    "cmdline", "create_time", "status"]):
        raw.append(proc.info)
        by_pid[proc.info.get("pid")] = (proc.info.get("name") or "").lower()
        if len(raw) >= limit:
            result.limitations.append(f"Snapshot truncated at {limit} processes")
            break

    for info in raw:
        cmdline = info.get("cmdline")
        created = info.get("create_time")
        result.processes.append(ProcessRecord(
            name=info.get("name") or "unknown",
            pid=info.get("pid"),
            ppid=info.get("ppid"),
            parent_name=by_pid.get(info.get("ppid")),
            executable_path=info.get("exe"),
            username=info.get("username"),
            command_line=" ".join(cmdline) if isinstance(cmdline, list) else cmdline,
            start_time=(datetime.fromtimestamp(created, tz=timezone.utc)
                        if created else None),
            status=info.get("status"),
            source="local_host_snapshot",
        ))

    result.findings = detect_suspicious_processes(result.processes)
    logger.info("Local snapshot captured %d process(es)", len(result.processes))
    return result


def detect_suspicious_processes(processes: List[ProcessRecord]) -> List[ProcessFinding]:
    """Apply evidence-based rules to a set of process records."""
    findings: List[ProcessFinding] = []
    by_pid = {p.pid: p for p in processes if p.pid is not None}

    for proc in processes:
        name = proc.name.lower()
        path = (proc.executable_path or "").lower()
        parent = proc.parent_name or (
            _basename(by_pid[proc.ppid].name) if proc.ppid in by_pid else None
        )
        command = (proc.command_line or "")
        reference = f"PID {proc.pid}" if proc.pid else f"process '{proc.name}'"

        # 1. Unusual parent/child relationship
        if parent and parent in SUSPICIOUS_PARENT_CHILD:
            children = SUSPICIOUS_PARENT_CHILD[parent]
            if any(name == child or name.startswith(child.split(".")[0]) for child in children):
                findings.append(ProcessFinding(
                    title=f"Unusual parent-child process relationship: {parent} -> {proc.name}",
                    description=(
                        f"'{parent}' spawned '{proc.name}'"
                        + (f" (path {proc.executable_path})" if proc.executable_path else "")
                    ),
                    detection_reason=(
                        f"'{parent}' does not normally launch '{proc.name}'. This pairing is a "
                        "well-known signal of document-macro or web-application exploitation. "
                        "Confirm whether an administrator or installer caused it before "
                        "treating it as an intrusion."
                    ),
                    severity=Severity.HIGH, confidence=Confidence.HIGH,
                    indicator_category="execution",
                    process_name=proc.name, username=proc.username,
                    file_path=proc.executable_path, occurred_at=proc.start_time,
                    raw_reference=reference,
                    extra={"parent": parent, "child": proc.name, "pid": proc.pid,
                           "ppid": proc.ppid},
                ))

        # 2. Execution from an unusual directory
        if path and any(marker in path for marker in UNUSUAL_EXECUTION_PATHS):
            findings.append(ProcessFinding(
                title=f"Process running from an unusual location: {proc.name}",
                description=f"Executable path: {proc.executable_path}",
                detection_reason=(
                    "Temporary, public and user-download directories are writable by "
                    "unprivileged users, so malware frequently runs from them. Installed "
                    "software normally lives under Program Files, /usr or /opt."
                ),
                severity=Severity.HIGH, confidence=Confidence.HIGH,
                indicator_category="defense_evasion",
                process_name=proc.name, username=proc.username,
                file_path=proc.executable_path, occurred_at=proc.start_time,
                raw_reference=reference,
                extra={"path": proc.executable_path},
            ))

        # 3. System process running from the wrong path (masquerading)
        expected = SYSTEM_PROCESS_EXPECTED_PATHS.get(name)
        if expected and path and expected not in path:
            findings.append(ProcessFinding(
                title=f"Possible process masquerading: {proc.name}",
                description=(
                    f"'{proc.name}' is running from '{proc.executable_path}' "
                    f"instead of the expected '{expected}'."
                ),
                detection_reason=(
                    f"Windows loads '{proc.name}' from {expected}. A copy running elsewhere "
                    "is either a renamed binary or a deliberate impersonation of a system "
                    "process (MITRE T1036). Verify the file's signature and hash."
                ),
                severity=Severity.CRITICAL, confidence=Confidence.HIGH,
                indicator_category="defense_evasion",
                process_name=proc.name, username=proc.username,
                file_path=proc.executable_path, occurred_at=proc.start_time,
                raw_reference=reference,
                extra={"expected_path": expected, "observed_path": proc.executable_path},
            ))

        # 4. Suspicious command-line arguments
        if command:
            lowered = command.lower()
            matched = [(flag, why) for flag, why in SUSPICIOUS_ARGUMENTS.items()
                       if flag in lowered]
            if matched:
                findings.append(ProcessFinding(
                    title=f"Suspicious command line for {proc.name}",
                    description=f"Command line: {command[:300]}",
                    detection_reason=(
                        "The command line contains: "
                        + "; ".join(f"'{flag.strip()}' ({why})" for flag, why in matched[:5])
                        + ". These flags are used by legitimate scripts too, so review the "
                          "full command before concluding."
                    ),
                    severity=Severity.MEDIUM, confidence=Confidence.HIGH,
                    indicator_category="execution",
                    process_name=proc.name, username=proc.username,
                    file_path=proc.executable_path, occurred_at=proc.start_time,
                    raw_reference=reference,
                    extra={"command_line": command[:500],
                           "matched_flags": [f for f, _ in matched]},
                ))

        # 5. Orphaned process (parent no longer present)
        if proc.ppid and proc.ppid not in by_pid and proc.ppid != 0 and by_pid:
            findings.append(ProcessFinding(
                title=f"Process with a missing parent: {proc.name} (PPID {proc.ppid})",
                description=(
                    f"'{proc.name}' reports parent PID {proc.ppid}, which is not present in "
                    "this listing."
                ),
                detection_reason=(
                    "A missing parent can simply mean the parent exited normally, or that "
                    "the parent was deliberately terminated to break the process tree. "
                    "This is recorded as context, not as a standalone detection."
                ),
                severity=Severity.INFORMATIONAL, confidence=Confidence.LOW,
                indicator_category="informational",
                process_name=proc.name, username=proc.username,
                file_path=proc.executable_path, occurred_at=proc.start_time,
                raw_reference=reference,
                extra={"ppid": proc.ppid},
            ))

    return findings


def to_timeline_entries(
    result: ProcessAnalysisResult, evidence_id: Optional[str] = None
) -> List[TimelineEntry]:
    """Timeline entries for processes that have a start time."""
    entries: List[TimelineEntry] = []
    flagged = {f.process_name for f in result.findings
               if f.severity in {Severity.HIGH, Severity.CRITICAL, Severity.MEDIUM}}
    for proc in result.processes:
        if proc.start_time is None:
            continue
        if proc.name not in flagged:
            continue
        entries.append(TimelineEntry(
            occurred_at=proc.start_time,
            event_type="process_execution",
            source=result.source,
            description=(
                f"Process started: {proc.name}"
                + (f" ({proc.executable_path})" if proc.executable_path else "")
                + (f" as {proc.username}" if proc.username else "")
            ),
            severity=Severity.MEDIUM,
            timestamp_uncertain=False,
            username=proc.username,
            evidence_id=evidence_id,
            raw_reference=f"PID {proc.pid}" if proc.pid else None,
        ))
    return entries
