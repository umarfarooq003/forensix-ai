"""Linux log forensics (auth.log, syslog, kern.log, secure).

Parses SSH authentication, sudo usage, account management, cron changes and
service activity.  Normal administrative activity is reported at informational
severity - it is not treated as malicious on its own.
"""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from app.config import settings
from app.core.ioc_extractor import classify_ip, read_text_safely
from app.core.timeline_engine import TimelineEntry
from app.database.models import Confidence, Severity
from app.utils.logging import get_logger
from app.utils.timestamps import parse_timestamp, utc_now

logger = get_logger(__name__)

# --------------------------------------------------------------------------
# Line patterns
# --------------------------------------------------------------------------
PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("ssh_failed_password", re.compile(
        r"Failed password for (?:invalid user )?(?P<user>[\w.\-$]+) from (?P<ip>[\da-fA-F.:]+)"
        r"(?: port (?P<port>\d+))?", re.IGNORECASE)),
    ("ssh_invalid_user", re.compile(
        r"Invalid user (?P<user>[\w.\-$]+) from (?P<ip>[\da-fA-F.:]+)", re.IGNORECASE)),
    ("ssh_accepted", re.compile(
        r"Accepted (?P<method>password|publickey|keyboard-interactive(?:/pam)?) for "
        r"(?P<user>[\w.\-$]+) from (?P<ip>[\da-fA-F.:]+)(?: port (?P<port>\d+))?",
        re.IGNORECASE)),
    ("ssh_connection_closed", re.compile(
        r"Connection closed by (?:authenticating |invalid )?user (?P<user>[\w.\-$]+) "
        r"(?P<ip>[\da-fA-F.:]+)", re.IGNORECASE)),
    ("ssh_max_auth", re.compile(
        r"(?:error: )?maximum authentication attempts exceeded for (?:invalid user )?"
        r"(?P<user>[\w.\-$]+) from (?P<ip>[\da-fA-F.:]+)", re.IGNORECASE)),
    ("sudo_command", re.compile(
        r"sudo:\s+(?P<user>[\w.\-$]+)\s*:.*?(?:USER=(?P<target>[\w.\-$]+))?\s*;?\s*"
        r"COMMAND=(?P<command>.+)$", re.IGNORECASE)),
    ("sudo_auth_failure", re.compile(
        r"sudo:\s+(?P<user>[\w.\-$]+)\s*:\s*(?P<reason>\d+ incorrect password attempts?|"
        r"authentication failure|user NOT in sudoers)", re.IGNORECASE)),
    ("su_session", re.compile(
        r"su(?:\[\d+\])?:\s*(?:\(to (?P<target>[\w.\-$]+)\)\s*)?(?P<user>[\w.\-$]+)"
        r"(?: on | )", re.IGNORECASE)),
    ("user_added", re.compile(
        r"(?:useradd|new user)(?:\[\d+\])?:.*?name=(?P<user>[\w.\-$]+)", re.IGNORECASE)),
    ("group_added", re.compile(
        r"(?:groupadd|new group)(?:\[\d+\])?:.*?name=(?P<group>[\w.\-$]+)", re.IGNORECASE)),
    ("user_to_group", re.compile(
        r"add '(?P<user>[\w.\-$]+)' to group '(?P<group>[\w.\-$]+)'", re.IGNORECASE)),
    ("password_changed", re.compile(
        r"passwd(?:\[\d+\])?:.*?password (?:changed|updated) for (?P<user>[\w.\-$]+)",
        re.IGNORECASE)),
    ("cron_edit", re.compile(
        r"crontab(?:\[\d+\])?:\s*\((?P<user>[\w.\-$]+)\)\s*(?P<action>BEGIN EDIT|END EDIT|"
        r"REPLACE|DELETE|LIST)(?:\s*\((?P<target>[\w.\-$]+)\))?", re.IGNORECASE)),
    ("cron_run", re.compile(
        r"CRON(?:\[\d+\])?:\s*\((?P<user>[\w.\-$]+)\)\s*CMD\s*\((?P<command>.+)\)",
        re.IGNORECASE)),
    ("systemd_service", re.compile(
        r"systemd(?:\[\d+\])?:\s*(?:Started|Starting|Reloading|Created slice)\s+"
        r"(?P<service>.+?)(?:\.$|$)", re.IGNORECASE)),
    ("ssh_key_added", re.compile(
        r"(?P<path>[\w/.\-]*authorized_keys[\w/.\-]*)", re.IGNORECASE)),
    ("session_opened", re.compile(
        r"session opened for user (?P<user>[\w.\-$]+)", re.IGNORECASE)),
    ("pam_failure", re.compile(
        r"pam_unix\((?P<service>[\w\-]+):auth\): authentication failure;.*?"
        r"(?:rhost=(?P<ip>[\da-fA-F.:]*))?\s*(?:user=(?P<user>[\w.\-$]+))?", re.IGNORECASE)),
]

HOST_RE = re.compile(r"^\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+(?P<host>[\w.\-]+)\s")

# Commands that deserve attention when run through sudo.
HIGH_RISK_COMMANDS: Dict[str, str] = {
    "/bin/bash": "interactive root shell",
    "/bin/sh": "interactive root shell",
    "/bin/zsh": "interactive root shell",
    "su ": "switching to another account",
    "useradd": "account creation",
    "usermod": "account modification",
    "visudo": "sudoers modification",
    "crontab": "scheduled-task modification",
    "systemctl": "service management",
    "chmod 777": "overly permissive file mode",
    "chmod +s": "SetUID bit assignment",
    "nc ": "netcat (possible reverse shell)",
    "ncat": "netcat (possible reverse shell)",
    "curl": "remote download",
    "wget": "remote download",
    "base64": "encoding/decoding (possible obfuscation)",
    "iptables": "firewall modification",
    "ufw disable": "firewall disabled",
    "history -c": "shell history cleared",
    "shred": "secure deletion (anti-forensics)",
    "/etc/shadow": "password hash access",
    "tcpdump": "network capture",
    "docker run": "container execution",
}

# Read-only invocations of otherwise notable binaries.  Matching one of these
# suppresses the high-risk classification, because inspecting state is routine
# administration and flagging it produces noise that buries real findings.
BENIGN_COMMAND_PATTERNS = (
    "systemctl status", "systemctl list", "systemctl show", "systemctl is-active",
    "systemctl is-enabled", "systemctl cat", "crontab -l", "iptables -l",
    "iptables -s", "iptables --list", "tcpdump --version", "docker ps",
    "docker images", "usermod --help", "useradd --help",
)

SENSITIVE_ACCOUNTS = {"root", "admin", "administrator", "oracle", "postgres", "mysql",
                      "ubuntu", "ec2-user", "test", "guest", "user", "pi"}


@dataclass
class LinuxEvent:
    """One parsed line from a Linux log."""

    line_number: int
    raw_line: str
    event_kind: str
    occurred_at: Optional[datetime]
    original_timestamp: Optional[str]
    timestamp_uncertain: bool
    hostname: Optional[str] = None
    username: Optional[str] = None
    source_ip: Optional[str] = None
    command: Optional[str] = None
    service: Optional[str] = None
    detail: Dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "line_number": self.line_number,
            "event_kind": self.event_kind,
            "occurred_at": self.occurred_at.isoformat() if self.occurred_at else None,
            "original_timestamp": self.original_timestamp,
            "timestamp_uncertain": self.timestamp_uncertain,
            "hostname": self.hostname,
            "username": self.username,
            "source_ip": self.source_ip,
            "command": self.command,
            "service": self.service,
            "detail": self.detail,
            "raw_line": self.raw_line[:400],
        }


@dataclass
class LinuxFinding:
    """A detection produced from Linux log analysis."""

    title: str
    description: str
    detection_reason: str
    severity: Severity
    confidence: Confidence
    indicator_category: str
    username: Optional[str] = None
    source_ip: Optional[str] = None
    hostname: Optional[str] = None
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
            "username": self.username,
            "source_ip": self.source_ip,
            "hostname": self.hostname,
            "occurred_at": self.occurred_at.isoformat() if self.occurred_at else None,
            "timestamp_uncertain": self.timestamp_uncertain,
            "raw_reference": self.raw_reference,
            "extra": self.extra,
        }


@dataclass
class LinuxAnalysisResult:
    """Everything produced from one Linux log file."""

    source: str
    total_lines: int
    parsed_events: List[LinuxEvent] = field(default_factory=list)
    findings: List[LinuxFinding] = field(default_factory=list)
    unparsed_lines: int = 0
    statistics: Dict[str, Any] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "total_lines": self.total_lines,
            "parsed_event_count": len(self.parsed_events),
            "unparsed_lines": self.unparsed_lines,
            "findings": [f.as_dict() for f in self.findings],
            "statistics": self.statistics,
            "errors": self.errors,
            "events": [e.as_dict() for e in self.parsed_events[:500]],
        }


def _classify_event(kind: str) -> str:
    """Map a parsed line kind to a timeline event type."""
    mapping = {
        "ssh_failed_password": "failed_authentication",
        "ssh_invalid_user": "failed_authentication",
        "ssh_max_auth": "failed_authentication",
        "pam_failure": "failed_authentication",
        "sudo_auth_failure": "failed_authentication",
        "ssh_accepted": "successful_authentication",
        "session_opened": "successful_authentication",
        "sudo_command": "privilege_escalation",
        "su_session": "privilege_escalation",
        "user_added": "account_created",
        "group_added": "account_created",
        "user_to_group": "privilege_escalation",
        "password_changed": "account_created",
        "cron_edit": "persistence",
        "cron_run": "process_execution",
        "systemd_service": "service_installed",
        "ssh_key_added": "persistence",
    }
    return mapping.get(kind, "generic")


def parse_line(line: str, line_number: int, assumed_year: Optional[int] = None
               ) -> Optional[LinuxEvent]:
    """Parse one log line, returning ``None`` when nothing matches."""
    if not line.strip():
        return None

    occurred_at, assumed = parse_timestamp(line[:20], assumed_year=assumed_year)
    original_ts = line[:15].strip() if occurred_at else None
    host_match = HOST_RE.match(line)
    hostname = host_match.group("host") if host_match else None

    for kind, pattern in PATTERNS:
        match = pattern.search(line)
        if not match:
            continue
        groups = match.groupdict()
        if kind == "ssh_key_added" and "authorized_keys" not in line.lower():
            continue
        return LinuxEvent(
            line_number=line_number,
            raw_line=line.rstrip(),
            event_kind=kind,
            occurred_at=occurred_at,
            original_timestamp=original_ts,
            timestamp_uncertain=assumed or occurred_at is None,
            hostname=hostname,
            username=groups.get("user") or groups.get("target"),
            source_ip=groups.get("ip"),
            command=groups.get("command"),
            service=groups.get("service") or groups.get("group"),
            detail={k: v for k, v in groups.items() if v},
        )
    return None


def _detect_brute_force(
    events: List[LinuxEvent], threshold: int, window_minutes: int
) -> List[LinuxFinding]:
    """Group failed authentications per source IP inside a sliding window."""
    findings: List[LinuxFinding] = []
    by_ip: Dict[str, List[LinuxEvent]] = defaultdict(list)
    for event in events:
        if _classify_event(event.event_kind) == "failed_authentication" and event.source_ip:
            by_ip[event.source_ip].append(event)

    for ip, group in by_ip.items():
        timed = sorted([e for e in group if e.occurred_at], key=lambda e: e.occurred_at)
        untimed = [e for e in group if not e.occurred_at]
        hit: Optional[List[LinuxEvent]] = None

        for index, anchor in enumerate(timed):
            window: List[LinuxEvent] = [anchor]
            for candidate in timed[index + 1:]:
                if (candidate.occurred_at - anchor.occurred_at).total_seconds() \
                        <= window_minutes * 60:
                    window.append(candidate)
                else:
                    break
            if len(window) >= threshold:
                hit = window
                break

        if hit is None and len(group) >= threshold and not timed:
            hit = group  # all timestamps unparsed - still report, flagged uncertain

        if hit is None:
            continue

        users = sorted({e.username for e in group if e.username})
        scope = classify_ip(ip) or {"scope": "unknown", "is_public": False}
        findings.append(LinuxFinding(
            title=f"Possible SSH brute-force from {ip}",
            description=(
                f"{len(hit)} failed authentication attempts from {ip} "
                f"within {window_minutes} minutes"
                + (f", targeting account(s): {', '.join(users[:10])}" if users else "")
                + f". Source address scope: {scope['scope']}."
            ),
            detection_reason=(
                f"The configured threshold is {threshold} failed attempts per "
                f"{window_minutes}-minute window; {len(hit)} were observed from this address. "
                "Each attempt was read directly from the log file."
            ),
            severity=Severity.MEDIUM if len(hit) < threshold * 3 else Severity.HIGH,
            confidence=Confidence.CONFIRMED,
            indicator_category="brute_force",
            source_ip=ip,
            username=users[0] if len(users) == 1 else None,
            hostname=next((e.hostname for e in group if e.hostname), None),
            occurred_at=hit[0].occurred_at,
            timestamp_uncertain=any(e.timestamp_uncertain for e in hit),
            raw_reference=f"lines {', '.join(str(e.line_number) for e in hit[:12])}",
            extra={
                "attempt_count": len(group),
                "window_attempts": len(hit),
                "targeted_users": users,
                "untimed_attempts": len(untimed),
                "address_scope": scope["scope"],
                "is_public_ip": scope["is_public"],
            },
        ))
    return findings


def _detect_successful_after_failures(events: List[LinuxEvent]) -> List[LinuxFinding]:
    """Flag a successful login from an address that had just been failing."""
    findings: List[LinuxFinding] = []
    failures_by_ip: Dict[str, int] = defaultdict(int)
    for event in sorted(events, key=lambda e: (e.occurred_at is None, e.occurred_at or utc_now())):
        kind = _classify_event(event.event_kind)
        if kind == "failed_authentication" and event.source_ip:
            failures_by_ip[event.source_ip] += 1
        elif kind == "successful_authentication" and event.source_ip:
            prior = failures_by_ip.get(event.source_ip, 0)
            if prior >= 3:
                scope = classify_ip(event.source_ip) or {"scope": "unknown"}
                findings.append(LinuxFinding(
                    title=(
                        f"Successful login for '{event.username}' from {event.source_ip} "
                        "after repeated failures"
                    ),
                    description=(
                        f"{prior} failed attempts from {event.source_ip} were followed by a "
                        f"successful authentication for '{event.username}'. This is the "
                        "pattern expected when password guessing succeeds."
                    ),
                    detection_reason=(
                        f"Counted {prior} earlier failures from the same source address in "
                        "this log before the accepted authentication on line "
                        f"{event.line_number}."
                    ),
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    indicator_category="suspicious_authentication",
                    username=event.username,
                    source_ip=event.source_ip,
                    hostname=event.hostname,
                    occurred_at=event.occurred_at,
                    timestamp_uncertain=event.timestamp_uncertain,
                    raw_reference=f"line {event.line_number}",
                    extra={"prior_failures": prior, "address_scope": scope["scope"]},
                ))
                failures_by_ip[event.source_ip] = 0
    return findings


def _detect_sudo_activity(events: List[LinuxEvent]) -> List[LinuxFinding]:
    """Report high-risk sudo commands; routine sudo stays informational."""
    findings: List[LinuxFinding] = []
    for event in events:
        if event.event_kind != "sudo_command" or not event.command:
            continue
        command = event.command.strip()
        lowered = command.lower()
        benign = any(pattern in lowered for pattern in BENIGN_COMMAND_PATTERNS)
        matched = [] if benign else [
            (needle, why) for needle, why in HIGH_RISK_COMMANDS.items()
            if needle in lowered
        ]
        if not matched:
            findings.append(LinuxFinding(
                title=f"Sudo command executed by '{event.username}'",
                description=f"Command: {command[:200]}",
                detection_reason=(
                    "Recorded for the timeline. Routine administrative use of sudo is "
                    "expected on a managed host and is not treated as malicious."
                    + (" The command only inspects system state, so it is not treated "
                       "as a high-risk action." if benign else "")
                ),
                severity=Severity.INFORMATIONAL,
                confidence=Confidence.CONFIRMED,
                indicator_category="informational",
                username=event.username, hostname=event.hostname,
                occurred_at=event.occurred_at,
                timestamp_uncertain=event.timestamp_uncertain,
                raw_reference=f"line {event.line_number}",
                extra={"command": command[:400]},
            ))
            continue
        reasons = "; ".join(f"'{needle.strip()}' - {why}" for needle, why in matched[:4])
        findings.append(LinuxFinding(
            title=f"High-risk sudo command by '{event.username}'",
            description=f"Command: {command[:200]}",
            detection_reason=(
                f"The command matched the high-risk list: {reasons}. A legitimate "
                "administrator may run these, so confirm the change request before "
                "treating it as an incident."
            ),
            severity=Severity.MEDIUM,
            confidence=Confidence.CONFIRMED,
            indicator_category=(
                "privilege_escalation" if any(n in lowered for n in
                                              ("/bin/bash", "/bin/sh", "su ", "chmod +s",
                                               "visudo", "/etc/shadow"))
                else "defense_evasion" if any(n in lowered for n in
                                              ("history -c", "shred", "ufw disable", "iptables"))
                else "execution"
            ),
            username=event.username, hostname=event.hostname,
            occurred_at=event.occurred_at,
            timestamp_uncertain=event.timestamp_uncertain,
            raw_reference=f"line {event.line_number}",
            extra={"command": command[:400], "matched_patterns": [n for n, _ in matched]},
        ))
    return findings


def _detect_account_and_persistence(events: List[LinuxEvent]) -> List[LinuxFinding]:
    """Account creation, group changes, cron edits, services, SSH keys."""
    findings: List[LinuxFinding] = []
    for event in events:
        kind = event.event_kind
        if kind == "user_added":
            findings.append(LinuxFinding(
                title=f"New Linux account created: '{event.username}'",
                description=f"Account '{event.username}' was added on this host.",
                detection_reason=(
                    "A useradd/new-user entry was found in the log. Account creation is "
                    "normal during provisioning but is also a common persistence method, "
                    "so correlate it with a change ticket."
                ),
                severity=Severity.MEDIUM, confidence=Confidence.CONFIRMED,
                indicator_category="persistence",
                username=event.username, hostname=event.hostname,
                occurred_at=event.occurred_at,
                timestamp_uncertain=event.timestamp_uncertain,
                raw_reference=f"line {event.line_number}",
            ))
        elif kind == "user_to_group":
            group = event.detail.get("group", "")
            privileged = group.lower() in {"sudo", "wheel", "admin", "root", "adm", "docker"}
            findings.append(LinuxFinding(
                title=f"User '{event.username}' added to group '{group}'",
                description=f"Group membership change recorded for '{event.username}'.",
                detection_reason=(
                    f"Group '{group}' "
                    + ("grants elevated privileges, so this change expands the account's "
                       "rights." if privileged else
                       "is not a known privileged group; recorded for completeness.")
                ),
                severity=Severity.HIGH if privileged else Severity.LOW,
                confidence=Confidence.CONFIRMED,
                indicator_category="privilege_escalation" if privileged else "policy_violation",
                username=event.username, hostname=event.hostname,
                occurred_at=event.occurred_at,
                timestamp_uncertain=event.timestamp_uncertain,
                raw_reference=f"line {event.line_number}",
                extra={"group": group, "privileged_group": privileged},
            ))
        elif kind == "cron_edit" and event.detail.get("action", "").upper() in \
                {"REPLACE", "DELETE", "BEGIN EDIT"}:
            findings.append(LinuxFinding(
                title=f"Cron table modified by '{event.username}'",
                description=(
                    f"crontab action '{event.detail.get('action')}' for user "
                    f"'{event.detail.get('target', event.username)}'."
                ),
                detection_reason=(
                    "Cron is a standard Linux persistence mechanism (MITRE T1053.003). "
                    "Compare the new crontab content against the approved baseline."
                ),
                severity=Severity.MEDIUM, confidence=Confidence.CONFIRMED,
                indicator_category="persistence",
                username=event.username, hostname=event.hostname,
                occurred_at=event.occurred_at,
                timestamp_uncertain=event.timestamp_uncertain,
                raw_reference=f"line {event.line_number}",
                extra=event.detail,
            ))
        elif kind == "cron_run" and event.command:
            lowered = event.command.lower()
            risky = [n for n in ("curl", "wget", "nc ", "base64", "/tmp/", "/dev/shm",
                                 "python -c", "bash -i", "chmod") if n in lowered]
            if risky:
                findings.append(LinuxFinding(
                    title=f"Cron job running a suspicious command as '{event.username}'",
                    description=f"Command: {event.command[:200]}",
                    detection_reason=(
                        f"The scheduled command contains {', '.join(risky)}, which are "
                        "frequently used by implants to fetch or execute payloads on a timer."
                    ),
                    severity=Severity.HIGH, confidence=Confidence.HIGH,
                    indicator_category="persistence",
                    username=event.username, hostname=event.hostname,
                    occurred_at=event.occurred_at,
                    timestamp_uncertain=event.timestamp_uncertain,
                    raw_reference=f"line {event.line_number}",
                    extra={"command": event.command[:400], "matched": risky},
                ))
        elif kind == "systemd_service" and event.service:
            service = event.service.strip()
            suspicious_paths = any(p in event.raw_line.lower()
                                   for p in ("/tmp/", "/dev/shm", "/var/tmp"))
            if suspicious_paths:
                findings.append(LinuxFinding(
                    title=f"systemd service referencing a temporary path: {service[:80]}",
                    description=f"Service entry: {service[:200]}",
                    detection_reason=(
                        "Services that execute binaries from /tmp, /var/tmp or /dev/shm are "
                        "unusual; legitimate packages install into /usr or /opt."
                    ),
                    severity=Severity.HIGH, confidence=Confidence.HIGH,
                    indicator_category="persistence",
                    hostname=event.hostname, occurred_at=event.occurred_at,
                    timestamp_uncertain=event.timestamp_uncertain,
                    raw_reference=f"line {event.line_number}",
                    extra={"service": service[:200]},
                ))
        elif kind == "ssh_key_added":
            findings.append(LinuxFinding(
                title="Reference to SSH authorized_keys in log",
                description=f"Log line references {event.detail.get('path', 'authorized_keys')}.",
                detection_reason=(
                    "Adding a public key to authorized_keys grants passwordless access and "
                    "is a well-known persistence technique (MITRE T1098.004). Verify the key "
                    "fingerprint against the approved list."
                ),
                severity=Severity.MEDIUM, confidence=Confidence.MEDIUM,
                indicator_category="persistence",
                hostname=event.hostname, occurred_at=event.occurred_at,
                timestamp_uncertain=event.timestamp_uncertain,
                raw_reference=f"line {event.line_number}",
            ))
        elif kind == "sudo_auth_failure":
            findings.append(LinuxFinding(
                title=f"Sudo authentication failure for '{event.username}'",
                description=f"Reason: {event.detail.get('reason', 'authentication failure')}",
                detection_reason=(
                    "Failed sudo attempts can be a mistyped password or an attacker probing "
                    "for privilege escalation; check how many occurred and from which session."
                ),
                severity=Severity.LOW, confidence=Confidence.CONFIRMED,
                indicator_category="suspicious_authentication",
                username=event.username, hostname=event.hostname,
                occurred_at=event.occurred_at,
                timestamp_uncertain=event.timestamp_uncertain,
                raw_reference=f"line {event.line_number}",
            ))
    return findings


def _detect_sensitive_account_targeting(events: List[LinuxEvent]) -> List[LinuxFinding]:
    """Flag failed logins aimed at well-known privileged accounts."""
    targeted: Dict[str, List[LinuxEvent]] = defaultdict(list)
    for event in events:
        if (_classify_event(event.event_kind) == "failed_authentication"
                and event.username and event.username.lower() in SENSITIVE_ACCOUNTS):
            targeted[event.username.lower()].append(event)

    findings: List[LinuxFinding] = []
    for username, group in targeted.items():
        if len(group) < 3:
            continue
        ips = sorted({e.source_ip for e in group if e.source_ip})
        findings.append(LinuxFinding(
            title=f"Repeated failed logins against privileged account '{username}'",
            description=(
                f"{len(group)} failed attempts targeted '{username}' "
                f"from {len(ips)} source address(es)."
            ),
            detection_reason=(
                f"'{username}' is a commonly targeted default account. Direct remote login "
                "for such accounts is usually disabled by policy, so repeated attempts are "
                "worth investigating."
            ),
            severity=Severity.MEDIUM, confidence=Confidence.CONFIRMED,
            indicator_category="brute_force",
            username=username,
            source_ip=ips[0] if len(ips) == 1 else None,
            occurred_at=next((e.occurred_at for e in group if e.occurred_at), None),
            timestamp_uncertain=any(e.timestamp_uncertain for e in group),
            raw_reference=f"lines {', '.join(str(e.line_number) for e in group[:12])}",
            extra={"attempts": len(group), "source_ips": ips[:20]},
        ))
    return findings


def analyze_text(
    text: str,
    source: str = "linux_log",
    threshold: Optional[int] = None,
    window_minutes: Optional[int] = None,
) -> LinuxAnalysisResult:
    """Analyse Linux log text and return parsed events plus findings."""
    threshold = threshold or settings.brute_force_threshold
    window_minutes = window_minutes or settings.brute_force_window_minutes

    lines = text.splitlines()
    events: List[LinuxEvent] = []
    unparsed = 0
    for number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        event = parse_line(line, number)
        if event is None:
            unparsed += 1
        else:
            events.append(event)

    findings: List[LinuxFinding] = []
    findings.extend(_detect_brute_force(events, threshold, window_minutes))
    findings.extend(_detect_successful_after_failures(events))
    findings.extend(_detect_sudo_activity(events))
    findings.extend(_detect_account_and_persistence(events))
    findings.extend(_detect_sensitive_account_targeting(events))

    kinds: Dict[str, int] = defaultdict(int)
    for event in events:
        kinds[event.event_kind] += 1
    statistics = {
        "event_kinds": dict(sorted(kinds.items(), key=lambda kv: -kv[1])),
        "unique_source_ips": len({e.source_ip for e in events if e.source_ip}),
        "unique_usernames": len({e.username for e in events if e.username}),
        "failed_authentications": sum(
            1 for e in events if _classify_event(e.event_kind) == "failed_authentication"),
        "successful_authentications": sum(
            1 for e in events if _classify_event(e.event_kind) == "successful_authentication"),
        "brute_force_threshold": threshold,
        "brute_force_window_minutes": window_minutes,
    }

    logger.info("Linux analysis of %s: %d events, %d findings", source, len(events), len(findings))
    return LinuxAnalysisResult(
        source=source, total_lines=len(lines), parsed_events=events,
        findings=findings, unparsed_lines=unparsed, statistics=statistics,
    )


def analyze_file(path: Path, source: Optional[str] = None) -> LinuxAnalysisResult:
    """Analyse a Linux log file on disk."""
    file_path = Path(path)
    try:
        text = read_text_safely(file_path)
    except OSError as exc:
        return LinuxAnalysisResult(
            source=source or file_path.name, total_lines=0,
            errors=[f"could not read file: {exc}"],
        )
    return analyze_text(text, source=source or file_path.name)


def to_timeline_entries(
    result: LinuxAnalysisResult, evidence_id: Optional[str] = None
) -> List[TimelineEntry]:
    """Convert parsed Linux events into timeline entries."""
    entries: List[TimelineEntry] = []
    for event in result.parsed_events:
        event_type = _classify_event(event.event_kind)
        if event_type == "generic":
            continue
        severity = Severity.INFORMATIONAL
        if event_type == "failed_authentication":
            severity = Severity.LOW
        elif event_type in {"privilege_escalation", "persistence", "account_created"}:
            severity = Severity.MEDIUM
        elif event_type == "successful_authentication":
            severity = Severity.INFORMATIONAL

        description = {
            "failed_authentication": f"Failed authentication for '{event.username}'",
            "successful_authentication": f"Successful authentication for '{event.username}'",
            "privilege_escalation": f"Privilege operation by '{event.username}'",
            "account_created": f"Account/credential change for '{event.username}'",
            "persistence": "Persistence-related change recorded",
            "process_execution": f"Scheduled command executed as '{event.username}'",
            "service_installed": f"Service activity: {(event.service or '')[:60]}",
        }.get(event_type, event.event_kind)
        if event.source_ip:
            description += f" from {event.source_ip}"
        if event.command:
            description += f" ({event.command[:80]})"

        entries.append(TimelineEntry(
            occurred_at=event.occurred_at,
            event_type=event_type,
            source=result.source,
            description=description,
            severity=severity,
            original_timestamp=event.original_timestamp,
            original_timezone="unknown (syslog timestamps carry no timezone)",
            timestamp_uncertain=event.timestamp_uncertain,
            username=event.username,
            hostname=event.hostname,
            source_ip=event.source_ip,
            evidence_id=evidence_id,
            raw_reference=f"line {event.line_number}",
        ))
    return entries
