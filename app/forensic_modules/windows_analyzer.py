"""Windows forensic analysis.

Interprets parsed event-log records: authentication activity, account and
privilege changes, process execution, service installation, scheduled tasks,
PowerShell and RDP events.

An event ID on its own is never treated as proof of malicious activity.  Every
finding states which event IDs were observed and why they matter.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.config import settings
from app.core.ioc_extractor import classify_ip
from app.core.timeline_engine import TimelineEntry
from app.database.models import Confidence, Severity
from app.forensic_modules.eventlog_analyzer import (
    EventLogParseResult, WindowsEventRecord, parse_event_log,
)
from app.utils.logging import get_logger

logger = get_logger(__name__)

# --------------------------------------------------------------------------
# Event ID knowledge base
# --------------------------------------------------------------------------
EVENT_CATALOG: Dict[str, Dict[str, Any]] = {
    "4624": {
        "name": "Successful logon",
        "channel": "Security",
        "significance": "Records a successful account logon and the logon type used.",
        "event_type": "successful_authentication",
        "severity": Severity.INFORMATIONAL,
        "category": "informational",
    },
    "4625": {
        "name": "Failed logon",
        "channel": "Security",
        "significance": "Records a failed logon attempt; repeated failures suggest guessing.",
        "event_type": "failed_authentication",
        "severity": Severity.LOW,
        "category": "suspicious_authentication",
    },
    "4634": {
        "name": "Account logoff",
        "channel": "Security",
        "significance": "Session end; useful for bounding session duration.",
        "event_type": "generic",
        "severity": Severity.INFORMATIONAL,
        "category": "informational",
    },
    "4648": {
        "name": "Logon using explicit credentials",
        "channel": "Security",
        "significance": (
            "An account was used to authenticate as a different user - common during "
            "lateral movement and 'runas' activity."
        ),
        "event_type": "successful_authentication",
        "severity": Severity.MEDIUM,
        "category": "lateral_movement",
    },
    "4672": {
        "name": "Special privileges assigned to new logon",
        "channel": "Security",
        "significance": "The logon session received administrator-equivalent privileges.",
        "event_type": "privilege_escalation",
        "severity": Severity.LOW,
        "category": "privilege_escalation",
    },
    "4720": {
        "name": "User account created",
        "channel": "Security",
        "significance": "New account creation; a classic persistence technique.",
        "event_type": "account_created",
        "severity": Severity.MEDIUM,
        "category": "persistence",
    },
    "4722": {
        "name": "User account enabled",
        "channel": "Security",
        "significance": "A disabled account was re-enabled, restoring access.",
        "event_type": "account_created",
        "severity": Severity.MEDIUM,
        "category": "persistence",
    },
    "4724": {
        "name": "Password reset attempt",
        "channel": "Security",
        "significance": "An administrator reset another account's password.",
        "event_type": "credential_access",
        "severity": Severity.MEDIUM,
        "category": "credential_access",
    },
    "4728": {
        "name": "Member added to a security-enabled global group",
        "channel": "Security",
        "significance": "Group membership change; may grant elevated rights.",
        "event_type": "privilege_escalation",
        "severity": Severity.MEDIUM,
        "category": "privilege_escalation",
    },
    "4732": {
        "name": "Member added to a security-enabled local group",
        "channel": "Security",
        "significance": (
            "Local group change - adding a user to Administrators grants full control "
            "of the host."
        ),
        "event_type": "privilege_escalation",
        "severity": Severity.HIGH,
        "category": "privilege_escalation",
    },
    "4738": {
        "name": "User account changed",
        "channel": "Security",
        "significance": "Account attributes were modified.",
        "event_type": "generic",
        "severity": Severity.LOW,
        "category": "policy_violation",
    },
    "4688": {
        "name": "Process creation",
        "channel": "Security",
        "significance": (
            "Records a new process with its parent and (when audited) the command line."
        ),
        "event_type": "process_execution",
        "severity": Severity.INFORMATIONAL,
        "category": "execution",
    },
    "4697": {
        "name": "Service installed",
        "channel": "Security",
        "significance": "A new service was installed - a persistence and SYSTEM-level vector.",
        "event_type": "service_installed",
        "severity": Severity.HIGH,
        "category": "persistence",
    },
    "7045": {
        "name": "New service installed",
        "channel": "System",
        "significance": (
            "Service installation recorded by the Service Control Manager; widely used by "
            "remote-execution tools."
        ),
        "event_type": "service_installed",
        "severity": Severity.HIGH,
        "category": "persistence",
    },
    "4698": {
        "name": "Scheduled task created",
        "channel": "Security",
        "significance": "Scheduled tasks run code on a trigger and survive reboots.",
        "event_type": "scheduled_task",
        "severity": Severity.MEDIUM,
        "category": "persistence",
    },
    "4699": {
        "name": "Scheduled task deleted",
        "channel": "Security",
        "significance": "Task removal can be clean-up after execution (anti-forensics).",
        "event_type": "scheduled_task",
        "severity": Severity.MEDIUM,
        "category": "defense_evasion",
    },
    "4702": {
        "name": "Scheduled task updated",
        "channel": "Security",
        "significance": "An existing task was modified, possibly to run attacker code.",
        "event_type": "scheduled_task",
        "severity": Severity.MEDIUM,
        "category": "persistence",
    },
    "1102": {
        "name": "Audit log cleared",
        "channel": "Security",
        "significance": (
            "The security log was cleared - a strong anti-forensic signal that destroys "
            "evidence."
        ),
        "event_type": "generic",
        "severity": Severity.HIGH,
        "category": "defense_evasion",
    },
    "104": {
        "name": "Event log cleared",
        "channel": "System",
        "significance": "A log file was cleared, removing earlier records.",
        "event_type": "generic",
        "severity": Severity.HIGH,
        "category": "defense_evasion",
    },
    "4103": {
        "name": "PowerShell module logging",
        "channel": "Microsoft-Windows-PowerShell/Operational",
        "significance": "Records pipeline execution details for PowerShell commands.",
        "event_type": "process_execution",
        "severity": Severity.LOW,
        "category": "execution",
    },
    "4104": {
        "name": "PowerShell script block logging",
        "channel": "Microsoft-Windows-PowerShell/Operational",
        "significance": (
            "Captures the script block that was executed, including de-obfuscated content."
        ),
        "event_type": "process_execution",
        "severity": Severity.MEDIUM,
        "category": "execution",
    },
    "400": {
        "name": "PowerShell engine started",
        "channel": "Windows PowerShell",
        "significance": "A PowerShell host started; the version can reveal downgrade attacks.",
        "event_type": "process_execution",
        "severity": Severity.INFORMATIONAL,
        "category": "execution",
    },
    "4776": {
        "name": "Credential validation (NTLM)",
        "channel": "Security",
        "significance": "Domain controller validated credentials; failures indicate guessing.",
        "event_type": "failed_authentication",
        "severity": Severity.LOW,
        "category": "suspicious_authentication",
    },
    "4768": {
        "name": "Kerberos TGT requested",
        "channel": "Security",
        "significance": "Kerberos authentication request; bulk requests may be enumeration.",
        "event_type": "successful_authentication",
        "severity": Severity.INFORMATIONAL,
        "category": "informational",
    },
    "4769": {
        "name": "Kerberos service ticket requested",
        "channel": "Security",
        "significance": (
            "Service-ticket requests with weak encryption can indicate Kerberoasting."
        ),
        "event_type": "credential_access",
        "severity": Severity.LOW,
        "category": "credential_access",
    },
    "1149": {
        "name": "RDP user authentication succeeded",
        "channel": "Microsoft-Windows-TerminalServices-RemoteConnectionManager",
        "significance": "A remote desktop session was authenticated.",
        "event_type": "successful_authentication",
        "severity": Severity.LOW,
        "category": "lateral_movement",
    },
    "21": {
        "name": "RDP session logon succeeded",
        "channel": "Microsoft-Windows-TerminalServices-LocalSessionManager",
        "significance": "An interactive remote desktop session began.",
        "event_type": "successful_authentication",
        "severity": Severity.LOW,
        "category": "lateral_movement",
    },
}

LOGON_TYPES: Dict[str, str] = {
    "2": "Interactive (console)",
    "3": "Network (file share, SMB)",
    "4": "Batch (scheduled task)",
    "5": "Service",
    "7": "Unlock",
    "8": "NetworkCleartext",
    "9": "NewCredentials (runas /netonly)",
    "10": "RemoteInteractive (RDP)",
    "11": "CachedInteractive",
}

SUSPICIOUS_PARENTS = {
    "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "w3wp.exe",
    "httpd.exe", "nginx.exe", "sqlservr.exe", "mshta.exe", "wscript.exe",
}
LOLBIN_PROCESSES = {
    "powershell.exe": "PowerShell is the default scripting host used by most intrusions",
    "cmd.exe": "Command shell execution",
    "wmic.exe": "WMI command-line tool, used for remote execution",
    "mshta.exe": "Executes HTML applications, frequently abused to run script payloads",
    "rundll32.exe": "Runs exported DLL functions, used to launch payloads",
    "regsvr32.exe": "Can execute remote scriptlets (Squiblydoo technique)",
    "certutil.exe": "Can download and decode files",
    "bitsadmin.exe": "Can download files in the background",
    "psexec.exe": "Remote execution utility used for lateral movement",
    "at.exe": "Legacy scheduled-task utility",
    "schtasks.exe": "Creates scheduled tasks",
    "net.exe": "Account and share enumeration/modification",
    "net1.exe": "Account and share enumeration/modification",
    "whoami.exe": "Identity enumeration, common immediately after access",
    "vssadmin.exe": "Shadow-copy management, deleted by ransomware",
    "wevtutil.exe": "Event log management, used to clear logs",
    "procdump.exe": "Can dump LSASS memory for credential theft",
}
SUSPICIOUS_PATHS = ("\\temp\\", "\\tmp\\", "\\appdata\\local\\temp", "\\users\\public",
                    "\\programdata\\", "\\downloads\\", "\\recycle")

POWERSHELL_RED_FLAGS = {
    "-encodedcommand": "Base64-encoded command hides the real script",
    "frombase64string": "Decodes an embedded payload at runtime",
    "downloadstring": "Fetches remote code directly into memory",
    "downloadfile": "Downloads a remote file to disk",
    "invoke-expression": "Executes a string as code",
    "iex ": "Alias for Invoke-Expression",
    "-nop": "Skips the user profile, typical of one-liner payloads",
    "-w hidden": "Hides the PowerShell window from the user",
    "bypass": "Bypasses the execution policy",
    "invoke-mimikatz": "Credential-dumping toolkit",
    "net.webclient": "Network download object",
    "start-process": "Launches another process",
    "add-mppreference": "Adds a Defender exclusion",
    "set-mppreference": "Changes Defender settings",
}


@dataclass
class WindowsFinding:
    """A detection produced from Windows event analysis."""

    title: str
    description: str
    detection_reason: str
    severity: Severity
    confidence: Confidence
    indicator_category: str
    event_id: Optional[str] = None
    username: Optional[str] = None
    hostname: Optional[str] = None
    source_ip: Optional[str] = None
    process_name: Optional[str] = None
    occurred_at: Optional[datetime] = None
    timestamp_uncertain: bool = False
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
            "event_id": self.event_id,
            "username": self.username,
            "hostname": self.hostname,
            "source_ip": self.source_ip,
            "process_name": self.process_name,
            "occurred_at": self.occurred_at.isoformat() if self.occurred_at else None,
            "timestamp_uncertain": self.timestamp_uncertain,
            "raw_reference": self.raw_reference,
            "extra": self.extra,
        }


@dataclass
class WindowsAnalysisResult:
    """Outcome of analysing one Windows event-log artefact."""

    source: str
    parse_result: EventLogParseResult
    findings: List[WindowsFinding] = field(default_factory=list)
    statistics: Dict[str, Any] = field(default_factory=dict)

    @property
    def errors(self) -> List[str]:
        return self.parse_result.errors

    @property
    def limitations(self) -> List[str]:
        return self.parse_result.limitations

    def as_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "parser": self.parse_result.parser,
            "record_count": len(self.parse_result.records),
            "findings": [f.as_dict() for f in self.findings],
            "statistics": self.statistics,
            "errors": self.errors,
            "limitations": self.limitations,
        }


def describe_event(event_id: str) -> Dict[str, Any]:
    """Return catalog information for an event ID."""
    return EVENT_CATALOG.get(str(event_id), {
        "name": f"Event ID {event_id}",
        "channel": "unknown",
        "significance": "This event ID is not in the local reference catalog.",
        "event_type": "generic",
        "severity": Severity.INFORMATIONAL,
        "category": "informational",
    })


def _basename(path: Optional[str]) -> Optional[str]:
    if not path:
        return None
    return path.replace("/", "\\").rsplit("\\", 1)[-1].lower()


def _detect_failed_logons(records: List[WindowsEventRecord]) -> List[WindowsFinding]:
    """Group 4625/4776 failures by source and account."""
    threshold = settings.brute_force_threshold
    window = timedelta(minutes=settings.brute_force_window_minutes)
    findings: List[WindowsFinding] = []
    groups: Dict[str, List[WindowsEventRecord]] = defaultdict(list)

    for record in records:
        if record.event_id in {"4625", "4776"}:
            key = record.source_ip or record.username or "unknown-source"
            groups[key].append(record)

    for key, group in groups.items():
        if len(group) < threshold:
            continue
        timed = sorted([r for r in group if r.occurred_at], key=lambda r: r.occurred_at)
        in_window = len(group)
        anchor = group[0]
        if timed:
            best = 0
            for index, candidate in enumerate(timed):
                count = sum(1 for other in timed[index:]
                            if other.occurred_at - candidate.occurred_at <= window)
                if count > best:
                    best, anchor = count, candidate
            in_window = best
            if in_window < threshold:
                continue

        accounts = sorted({r.username or r.target_user for r in group if r.username or r.target_user})
        scope = classify_ip(key) if key else None
        findings.append(WindowsFinding(
            title=f"Repeated failed Windows logons associated with {key}",
            description=(
                f"{len(group)} failed logon events (ID 4625/4776); {in_window} fell within "
                f"{settings.brute_force_window_minutes} minutes. "
                f"Account(s): {', '.join(accounts[:8]) or 'not recorded'}."
            ),
            detection_reason=(
                f"Event ID 4625 records a failed logon. The configured threshold is "
                f"{threshold} failures per {settings.brute_force_window_minutes}-minute "
                "window. Failed logons alone can also result from an expired password or a "
                "misconfigured service, so confirm with the account owner."
            ),
            severity=Severity.MEDIUM if in_window < threshold * 3 else Severity.HIGH,
            confidence=Confidence.CONFIRMED,
            indicator_category="brute_force",
            event_id="4625",
            username=accounts[0] if len(accounts) == 1 else None,
            hostname=next((r.computer for r in group if r.computer), None),
            source_ip=key if scope else None,
            occurred_at=anchor.occurred_at,
            timestamp_uncertain=any(r.timestamp_uncertain for r in group),
            raw_reference=f"records {', '.join(str(r.record_number) for r in group[:12])}",
            extra={
                "total_failures": len(group),
                "failures_in_window": in_window,
                "targeted_accounts": accounts[:20],
                "address_scope": scope["scope"] if scope else "not an IP address",
            },
        ))
    return findings


def _detect_successful_after_failures(records: List[WindowsEventRecord]) -> List[WindowsFinding]:
    """4625 storm followed by 4624 from the same source."""
    findings: List[WindowsFinding] = []
    failures: Dict[str, int] = defaultdict(int)
    ordered = sorted(records, key=lambda r: (r.occurred_at is None, r.occurred_at or datetime.max))
    for record in ordered:
        key = record.source_ip or record.username
        if not key:
            continue
        if record.event_id in {"4625", "4776"}:
            failures[key] += 1
        elif record.event_id == "4624" and failures.get(key, 0) >= 3:
            logon_type = LOGON_TYPES.get(record.logon_type or "", record.logon_type or "unknown")
            findings.append(WindowsFinding(
                title=f"Successful Windows logon after {failures[key]} failures ({key})",
                description=(
                    f"Account '{record.username or record.target_user}' logged on "
                    f"successfully (type {logon_type}) after repeated failures from {key}."
                ),
                detection_reason=(
                    f"{failures[key]} failed logon events preceded event ID 4624 for the same "
                    "source in this log. That ordering is what a successful password-guessing "
                    "attack looks like."
                ),
                severity=Severity.HIGH, confidence=Confidence.HIGH,
                indicator_category="suspicious_authentication",
                event_id="4624",
                username=record.username or record.target_user,
                hostname=record.computer, source_ip=record.source_ip,
                occurred_at=record.occurred_at,
                timestamp_uncertain=record.timestamp_uncertain,
                raw_reference=f"record {record.record_number}",
                extra={"prior_failures": failures[key], "logon_type": logon_type},
            ))
            failures[key] = 0
    return findings


def _detect_process_execution(records: List[WindowsEventRecord]) -> List[WindowsFinding]:
    """Inspect 4688 process-creation events."""
    findings: List[WindowsFinding] = []
    for record in records:
        if record.event_id != "4688":
            continue
        image = _basename(record.process_name)
        parent = _basename(record.data.get("ParentProcessName") or
                           record.data.get("Creator Process Name"))
        path = (record.process_name or "").lower()
        command = (record.command_line or "")
        reasons: List[str] = []
        category = "execution"
        severity = Severity.INFORMATIONAL

        if image in LOLBIN_PROCESSES:
            reasons.append(f"'{image}' is a living-off-the-land binary: "
                           f"{LOLBIN_PROCESSES[image]}")
            severity = Severity.MEDIUM
        if parent and parent in SUSPICIOUS_PARENTS:
            reasons.append(
                f"parent process '{parent}' spawning '{image}' is an unusual "
                "relationship often seen after document or web-server exploitation"
            )
            severity = Severity.HIGH
            category = "execution"
        if any(marker in path for marker in SUSPICIOUS_PATHS):
            reasons.append(
                f"the executable runs from an unusual location ({record.process_name}); "
                "legitimate software normally lives under Program Files or System32"
            )
            severity = Severity.HIGH
            category = "defense_evasion"
        if command:
            lowered = command.lower()
            flags = [f"'{flag.strip()}' - {why}" for flag, why in POWERSHELL_RED_FLAGS.items()
                     if flag in lowered]
            if flags:
                reasons.extend(flags)
                severity = Severity.HIGH
                category = "defense_evasion" if "encoded" in lowered else "execution"

        if not reasons:
            continue
        findings.append(WindowsFinding(
            title=f"Suspicious process creation: {image or 'unknown process'}",
            description=(
                f"Process: {record.process_name or 'unknown'}"
                + (f"\nParent: {parent}" if parent else "")
                + (f"\nCommand line: {command[:300]}" if command else "")
            ),
            detection_reason=(
                "Event ID 4688 records process creation. "
                + " | ".join(reasons)
                + ". Any of these can occur during legitimate administration, so correlate "
                  "with the account's expected activity."
            ),
            severity=severity, confidence=Confidence.HIGH,
            indicator_category=category,
            event_id="4688", username=record.username, hostname=record.computer,
            process_name=record.process_name, occurred_at=record.occurred_at,
            timestamp_uncertain=record.timestamp_uncertain,
            raw_reference=f"record {record.record_number}",
            extra={"parent_process": parent, "command_line": command[:500],
                   "reasons": reasons},
        ))
    return findings


def _detect_powershell(records: List[WindowsEventRecord]) -> List[WindowsFinding]:
    """Inspect PowerShell script-block and module logging events."""
    findings: List[WindowsFinding] = []
    for record in records:
        if record.event_id not in {"4103", "4104", "400"}:
            continue
        script = (record.command_line or record.data.get("ScriptBlockText")
                  or record.data.get("Payload") or "")
        if not script:
            continue
        lowered = script.lower()
        flags = [f"'{flag.strip()}' - {why}" for flag, why in POWERSHELL_RED_FLAGS.items()
                 if flag in lowered]
        if not flags:
            continue
        findings.append(WindowsFinding(
            title="Suspicious PowerShell script block recorded",
            description=f"Script excerpt: {script[:300]}",
            detection_reason=(
                f"Event ID {record.event_id} captures PowerShell activity. "
                + " | ".join(flags)
                + ". Script-block logging records the de-obfuscated content, so the excerpt "
                  "above is what actually ran."
            ),
            severity=Severity.HIGH, confidence=Confidence.HIGH,
            indicator_category="execution",
            event_id=record.event_id, username=record.username, hostname=record.computer,
            process_name="powershell.exe", occurred_at=record.occurred_at,
            timestamp_uncertain=record.timestamp_uncertain,
            raw_reference=f"record {record.record_number}",
            extra={"script_excerpt": script[:800], "matched_flags": flags},
        ))
    return findings


def _detect_catalog_events(records: List[WindowsEventRecord]) -> List[WindowsFinding]:
    """Raise findings for catalogued events that matter on their own."""
    notable = {"4720", "4722", "4724", "4728", "4732", "4697", "7045", "4698", "4699",
               "4702", "1102", "104", "4648", "4672"}
    findings: List[WindowsFinding] = []
    privilege_seen: Dict[str, int] = defaultdict(int)

    for record in records:
        if record.event_id not in notable:
            continue
        info = describe_event(record.event_id)
        if record.event_id == "4672":
            # Very common on servers - summarise instead of one finding per event.
            privilege_seen[record.username or record.target_user or "unknown"] += 1
            continue

        target = record.target_user or record.username or "unknown account"
        detail = ""
        if record.event_id in {"4697", "7045"}:
            detail = f" Service: {record.service_name or record.process_name or 'unknown'}."
        elif record.event_id in {"4698", "4699", "4702"}:
            detail = f" Task: {record.task_name or 'unknown'}."
        elif record.event_id in {"4728", "4732"}:
            detail = f" Group: {record.data.get('TargetUserName') or record.data.get('GroupName') or 'unknown'}."

        severity = info["severity"]
        if record.event_id in {"4697", "7045"} and record.service_name:
            if any(marker in (record.service_name or "").lower() for marker in SUSPICIOUS_PATHS):
                severity = Severity.CRITICAL

        findings.append(WindowsFinding(
            title=f"{info['name']} (Event ID {record.event_id}) - {target}",
            description=f"{info['significance']}{detail}",
            detection_reason=(
                f"Event ID {record.event_id} on channel '{info['channel']}' was found in "
                f"the log. {info['significance']} This event can be produced by legitimate "
                "administration, so verify it against change records."
            ),
            severity=severity,
            confidence=Confidence.CONFIRMED,
            indicator_category=info["category"],
            event_id=record.event_id,
            username=record.username, hostname=record.computer,
            source_ip=record.source_ip, process_name=record.process_name,
            occurred_at=record.occurred_at,
            timestamp_uncertain=record.timestamp_uncertain,
            raw_reference=f"record {record.record_number}",
            extra={"target_account": record.target_user,
                   "service_name": record.service_name,
                   "task_name": record.task_name},
        ))

    for account, count in privilege_seen.items():
        if count >= 3:
            findings.append(WindowsFinding(
                title=f"Administrator-level privileges assigned {count} times to '{account}'",
                description=(
                    f"Event ID 4672 was recorded {count} times for '{account}', meaning the "
                    "logon session held administrator-equivalent rights."
                ),
                detection_reason=(
                    "Event ID 4672 is expected for service and admin accounts. It is "
                    "reported here for completeness and correlation, not as a detection "
                    "on its own."
                ),
                severity=Severity.INFORMATIONAL, confidence=Confidence.CONFIRMED,
                indicator_category="informational",
                event_id="4672", username=account,
                extra={"occurrences": count},
            ))
    return findings


def _detect_rdp(records: List[WindowsEventRecord]) -> List[WindowsFinding]:
    """RDP logons from external or unusual addresses."""
    findings: List[WindowsFinding] = []
    for record in records:
        is_rdp = record.event_id in {"1149", "21"} or (
            record.event_id == "4624" and record.logon_type == "10"
        )
        if not is_rdp:
            continue
        scope = classify_ip(record.source_ip or "") if record.source_ip else None
        external = bool(scope and scope["is_public"])
        findings.append(WindowsFinding(
            title=(
                f"Remote desktop logon for '{record.username or record.target_user}'"
                + (f" from {record.source_ip}" if record.source_ip else "")
            ),
            description=(
                "An interactive RDP session was authenticated"
                + (f" from a {scope['scope']} address." if scope else ".")
            ),
            detection_reason=(
                "Logon type 10 (RemoteInteractive) and Terminal Services events 1149/21 "
                "record remote desktop access. "
                + ("The source address is publicly routable, which is unusual for internal "
                   "administration and should be matched against approved remote access."
                   if external else
                   "The source address is internal; confirm the session was expected.")
            ),
            severity=Severity.HIGH if external else Severity.LOW,
            confidence=Confidence.CONFIRMED,
            indicator_category="lateral_movement",
            event_id=record.event_id,
            username=record.username or record.target_user,
            hostname=record.computer, source_ip=record.source_ip,
            occurred_at=record.occurred_at,
            timestamp_uncertain=record.timestamp_uncertain,
            raw_reference=f"record {record.record_number}",
            extra={"address_scope": scope["scope"] if scope else "unknown",
                   "external_source": external},
        ))
    return findings


def analyze_records(
    parse_result: EventLogParseResult, source: Optional[str] = None
) -> WindowsAnalysisResult:
    """Run every Windows detector over a set of parsed records."""
    records = parse_result.records
    findings: List[WindowsFinding] = []
    findings.extend(_detect_failed_logons(records))
    findings.extend(_detect_successful_after_failures(records))
    findings.extend(_detect_process_execution(records))
    findings.extend(_detect_powershell(records))
    findings.extend(_detect_catalog_events(records))
    findings.extend(_detect_rdp(records))

    by_event: Dict[str, int] = defaultdict(int)
    for record in records:
        by_event[record.event_id] += 1

    statistics = {
        "records_parsed": len(records),
        "distinct_event_ids": len(by_event),
        "event_id_counts": dict(sorted(by_event.items(), key=lambda kv: -kv[1])[:40]),
        "event_id_catalog": {
            eid: EVENT_CATALOG[eid]["name"] for eid in by_event if eid in EVENT_CATALOG
        },
        "uncatalogued_event_ids": sorted(e for e in by_event if e not in EVENT_CATALOG)[:40],
        "computers": sorted({r.computer for r in records if r.computer})[:20],
        "accounts": sorted({r.username for r in records if r.username})[:40],
    }

    logger.info("Windows analysis of %s: %d records, %d findings",
                source or parse_result.source, len(records), len(findings))
    return WindowsAnalysisResult(
        source=source or parse_result.source, parse_result=parse_result,
        findings=findings, statistics=statistics,
    )


def analyze_file(path: Path) -> WindowsAnalysisResult:
    """Parse and analyse a Windows event-log artefact."""
    return analyze_records(parse_event_log(Path(path)))


def to_timeline_entries(
    result: WindowsAnalysisResult, evidence_id: Optional[str] = None
) -> List[TimelineEntry]:
    """Convert Windows records into timeline entries."""
    entries: List[TimelineEntry] = []
    for record in result.parse_result.records:
        info = describe_event(record.event_id)
        if info["event_type"] == "generic" and record.event_id not in {"1102", "104"}:
            continue
        description = f"{info['name']} (ID {record.event_id})"
        if record.username or record.target_user:
            description += f" - account '{record.username or record.target_user}'"
        if record.source_ip:
            description += f" from {record.source_ip}"
        if record.logon_type:
            description += f" [logon type {record.logon_type}: " \
                           f"{LOGON_TYPES.get(record.logon_type, 'unknown')}]"
        if record.process_name:
            description += f" - {record.process_name}"

        entries.append(TimelineEntry(
            occurred_at=record.occurred_at,
            event_type=info["event_type"] if info["event_type"] != "generic" else "generic",
            source=result.source,
            description=description,
            severity=info["severity"],
            original_timestamp=record.original_timestamp,
            original_timezone="UTC (Windows event logs record UTC)",
            timestamp_uncertain=record.timestamp_uncertain,
            username=record.username or record.target_user,
            hostname=record.computer,
            source_ip=record.source_ip,
            evidence_id=evidence_id,
            raw_reference=f"record {record.record_number}",
            extra={"event_id": record.event_id},
        ))
    return entries
