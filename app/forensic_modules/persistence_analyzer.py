"""Persistence artefact analysis.

Parses persistence-related artefacts supplied as evidence:

* Windows: Run/RunOnce registry exports, Startup folder listings, scheduled
  task exports, service listings;
* Linux: crontab files, /etc/cron.d entries, systemd unit files,
  ``authorized_keys`` files, ``/etc/passwd`` additions.

Nothing on the investigated system is modified or removed.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.core.ioc_extractor import read_text_safely
from app.core.timeline_engine import TimelineEntry
from app.database.models import Confidence, Severity
from app.utils.logging import get_logger

logger = get_logger(__name__)

# --------------------------------------------------------------------------
# Patterns
# --------------------------------------------------------------------------
RUN_KEY_RE = re.compile(
    r"\[?(?P<hive>HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKLM|HKCU)\\"
    r"(?P<path>[^\]\r\n]*?(?:Run|RunOnce|RunServices|Winlogon|Image File Execution Options)"
    r"[^\]\r\n]*)\]?", re.IGNORECASE)
REG_VALUE_RE = re.compile(r'^\s*"?(?P<name>[^"=\r\n]+)"?\s*=\s*"?(?P<value>[^"\r\n]+)"?\s*$')
CRON_ENTRY_RE = re.compile(
    r"^\s*(?P<schedule>(?:@(?:reboot|yearly|annually|monthly|weekly|daily|hourly))|"
    r"(?:[\d*/,\-]+\s+){4}[\d*/,\-]+)\s+(?P<rest>.+)$", re.MULTILINE)
SYSTEMD_EXEC_RE = re.compile(r"^\s*ExecStart(?:Pre|Post)?\s*=\s*(?P<command>.+)$",
                             re.IGNORECASE | re.MULTILINE)
SYSTEMD_UNIT_RE = re.compile(r"^\s*\[Unit\]", re.IGNORECASE | re.MULTILINE)
AUTHORIZED_KEY_RE = re.compile(
    r"^(?P<options>[^\s]*\s+)?(?P<type>ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-[\w-]+)\s+"
    r"(?P<key>[A-Za-z0-9+/=]{40,})\s*(?P<comment>.*)$")
PASSWD_RE = re.compile(
    r"^(?P<user>[\w.\-$]+):(?P<pw>[^:]*):(?P<uid>\d+):(?P<gid>\d+):(?P<gecos>[^:]*):"
    r"(?P<home>[^:]*):(?P<shell>.*)$", re.MULTILINE)

SUSPICIOUS_COMMAND_MARKERS: Dict[str, str] = {
    "/tmp/": "runs from a world-writable temporary directory",
    "/var/tmp/": "runs from a world-writable temporary directory",
    "/dev/shm": "runs from shared memory, a fileless-staging location",
    "\\temp\\": "runs from a temporary directory",
    "\\appdata\\": "runs from a per-user AppData path",
    "\\users\\public": "runs from the world-writable Public directory",
    "\\programdata\\": "runs from ProgramData, writable by standard users",
    "curl ": "downloads remote content",
    "wget ": "downloads remote content",
    "powershell": "invokes PowerShell",
    "-enc": "uses an encoded PowerShell command",
    "base64": "encodes or decodes data (possible obfuscation)",
    "nc ": "invokes netcat",
    "/dev/tcp/": "uses bash network redirection (reverse shell)",
    "bash -i": "spawns an interactive shell",
    "python -c": "executes inline Python",
    "mshta": "executes an HTML application",
    "rundll32": "loads a DLL export",
    "regsvr32": "registers a scriptlet or DLL",
    "certutil": "can download or decode files",
    "chmod +x": "makes a file executable",
    "| sh": "pipes downloaded content into a shell",
    "|bash": "pipes downloaded content into a shell",
    "| bash": "pipes downloaded content into a shell",
}

PRIVILEGED_SHELLS = {"/bin/bash", "/bin/sh", "/bin/zsh", "/bin/ksh"}


@dataclass
class PersistenceArtifact:
    """One persistence mechanism found in evidence."""

    mechanism: str
    identifier: str
    command: Optional[str]
    scope: str = "unknown"
    user: Optional[str] = None
    raw_line: Optional[str] = None
    line_number: Optional[int] = None

    def as_dict(self) -> Dict[str, Any]:
        return {
            "mechanism": self.mechanism,
            "identifier": self.identifier,
            "command": self.command,
            "scope": self.scope,
            "user": self.user,
            "line_number": self.line_number,
            "raw_line": (self.raw_line or "")[:300],
        }


@dataclass
class PersistenceFinding:
    """A detection about a persistence mechanism."""

    title: str
    description: str
    detection_reason: str
    severity: Severity
    confidence: Confidence
    indicator_category: str
    mechanism: str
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
            "mechanism": self.mechanism,
            "username": self.username,
            "file_path": self.file_path,
            "raw_reference": self.raw_reference,
            "extra": self.extra,
        }


@dataclass
class PersistenceAnalysisResult:
    """Artefacts and findings from one persistence source."""

    source: str
    artifacts: List[PersistenceArtifact] = field(default_factory=list)
    findings: List[PersistenceFinding] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    limitations: List[str] = field(default_factory=list)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "artifact_count": len(self.artifacts),
            "artifacts": [a.as_dict() for a in self.artifacts[:300]],
            "findings": [f.as_dict() for f in self.findings],
            "errors": self.errors,
            "limitations": self.limitations,
        }


def _suspicious_markers(command: Optional[str]) -> List[str]:
    """Return explanations for every suspicious marker in a command."""
    if not command:
        return []
    lowered = command.lower()
    return [f"'{marker.strip()}' - {why}"
            for marker, why in SUSPICIOUS_COMMAND_MARKERS.items() if marker in lowered]


def parse_registry_export(text: str, source: str) -> List[PersistenceArtifact]:
    """Parse a ``.reg`` export, keeping only autorun-relevant keys."""
    artifacts: List[PersistenceArtifact] = []
    current_key: Optional[str] = None
    tracking = False
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("["):
            match = RUN_KEY_RE.search(stripped)
            tracking = bool(match)
            current_key = match.group(0).strip("[]") if match else stripped.strip("[]")
            continue
        if not tracking or not stripped or stripped.startswith(";"):
            continue
        value_match = REG_VALUE_RE.match(stripped)
        if value_match:
            artifacts.append(PersistenceArtifact(
                mechanism="windows_run_key",
                identifier=f"{current_key}\\{value_match.group('name').strip()}",
                command=value_match.group("value").strip().replace("\\\\", "\\"),
                scope="machine" if "LOCAL_MACHINE" in (current_key or "").upper()
                      or (current_key or "").upper().startswith("HKLM") else "user",
                raw_line=line, line_number=number,
            ))
    return artifacts


def parse_crontab(text: str, source: str, user: Optional[str] = None
                  ) -> List[PersistenceArtifact]:
    """Parse crontab / cron.d content."""
    artifacts: List[PersistenceArtifact] = []
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = CRON_ENTRY_RE.match(stripped)
        if not match:
            continue
        rest = match.group("rest").strip()
        entry_user = user
        # /etc/crontab and /etc/cron.d include a user field before the command.
        parts = rest.split(None, 1)
        if len(parts) == 2 and re.fullmatch(r"[\w.\-$]+", parts[0]) and "/" not in parts[0]:
            entry_user, command = parts[0], parts[1]
        else:
            command = rest
        artifacts.append(PersistenceArtifact(
            mechanism="linux_cron",
            identifier=f"{match.group('schedule')} ({source})",
            command=command,
            scope="system" if entry_user in {"root", None} else "user",
            user=entry_user, raw_line=line, line_number=number,
        ))
    return artifacts


def parse_systemd_unit(text: str, source: str) -> List[PersistenceArtifact]:
    """Parse a systemd unit file for its ExecStart directives."""
    artifacts: List[PersistenceArtifact] = []
    for match in SYSTEMD_EXEC_RE.finditer(text):
        artifacts.append(PersistenceArtifact(
            mechanism="systemd_service",
            identifier=source,
            command=match.group("command").strip(),
            scope="system",
            raw_line=match.group(0).strip(),
        ))
    return artifacts


def parse_authorized_keys(text: str, source: str) -> List[PersistenceArtifact]:
    """Parse an ``authorized_keys`` file."""
    artifacts: List[PersistenceArtifact] = []
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = AUTHORIZED_KEY_RE.match(stripped)
        if not match:
            continue
        key = match.group("key")
        artifacts.append(PersistenceArtifact(
            mechanism="ssh_authorized_key",
            identifier=(match.group("comment") or "").strip() or f"{match.group('type')} key",
            command=f"{match.group('type')} ...{key[-16:]}",
            scope="user",
            raw_line=line, line_number=number,
        ))
    return artifacts


def parse_scheduled_tasks(text: str, source: str) -> List[PersistenceArtifact]:
    """Parse schtasks CSV output or Task Scheduler XML."""
    artifacts: List[PersistenceArtifact] = []
    if "<Task" in text or "<Actions" in text:
        for match in re.finditer(r"<Command>([^<]+)</Command>", text, re.IGNORECASE):
            arguments = ""
            tail = text[match.end(): match.end() + 400]
            arg_match = re.search(r"<Arguments>([^<]*)</Arguments>", tail, re.IGNORECASE)
            if arg_match:
                arguments = " " + arg_match.group(1)
            artifacts.append(PersistenceArtifact(
                mechanism="windows_scheduled_task",
                identifier=source,
                command=(match.group(1) + arguments).strip(),
                scope="system",
            ))
        return artifacts

    import csv
    import io

    reader = csv.DictReader(io.StringIO(text))
    for number, row in enumerate(reader, start=2):
        lowered = {str(k).strip().lower(): v for k, v in row.items() if k}
        name = lowered.get("taskname") or lowered.get("task name")
        action = (lowered.get("task to run") or lowered.get("actions")
                  or lowered.get("command"))
        if not name and not action:
            continue
        artifacts.append(PersistenceArtifact(
            mechanism="windows_scheduled_task",
            identifier=(name or "unnamed task").strip(),
            command=(action or "").strip(),
            scope="system",
            user=(lowered.get("run as user") or "").strip() or None,
            line_number=number,
        ))
    return artifacts


def parse_passwd(text: str, source: str) -> List[PersistenceArtifact]:
    """Parse /etc/passwd for interactive accounts."""
    artifacts: List[PersistenceArtifact] = []
    for number, line in enumerate(text.splitlines(), start=1):
        match = PASSWD_RE.match(line.strip())
        if not match:
            continue
        artifacts.append(PersistenceArtifact(
            mechanism="linux_account",
            identifier=match.group("user"),
            command=match.group("shell"),
            scope="system" if match.group("uid") == "0" else "user",
            user=match.group("user"),
            raw_line=line, line_number=number,
            ))
    return artifacts


def _detect(artifacts: List[PersistenceArtifact], source: str) -> List[PersistenceFinding]:
    """Turn persistence artefacts into explained findings."""
    findings: List[PersistenceFinding] = []
    mechanism_titles = {
        "windows_run_key": ("Windows Run key autorun entry", "T1547.001"),
        "windows_scheduled_task": ("Windows scheduled task", "T1053.005"),
        "windows_startup_folder": ("Windows Startup folder entry", "T1547.001"),
        "windows_service": ("Windows service", "T1543.003"),
        "linux_cron": ("Linux cron entry", "T1053.003"),
        "systemd_service": ("systemd service unit", "T1543.002"),
        "ssh_authorized_key": ("SSH authorized key", "T1098.004"),
        "linux_account": ("Linux local account", "T1136.001"),
    }

    for artifact in artifacts:
        label, technique = mechanism_titles.get(
            artifact.mechanism, (artifact.mechanism.replace("_", " "), "")
        )
        markers = _suspicious_markers(artifact.command)

        if artifact.mechanism == "linux_account":
            shell = (artifact.command or "").strip()
            uid_zero = artifact.scope == "system" and artifact.identifier != "root"
            if uid_zero:
                findings.append(PersistenceFinding(
                    title=f"Non-root account with UID 0: '{artifact.identifier}'",
                    description=f"Account '{artifact.identifier}' has UID 0 (full root rights).",
                    detection_reason=(
                        "Only 'root' should have UID 0. A second UID-0 account is a classic "
                        "backdoor and grants complete control of the host."
                    ),
                    severity=Severity.CRITICAL, confidence=Confidence.CONFIRMED,
                    indicator_category="privilege_escalation",
                    mechanism=artifact.mechanism, username=artifact.identifier,
                    raw_reference=f"{source} line {artifact.line_number}",
                    extra={"shell": shell, "mitre": "T1136.001"},
                ))
            elif shell in PRIVILEGED_SHELLS and artifact.identifier not in {
                "root", "sync", "halt", "shutdown"
            }:
                findings.append(PersistenceFinding(
                    title=f"Interactive shell account present: '{artifact.identifier}'",
                    description=f"Account '{artifact.identifier}' has login shell {shell}.",
                    detection_reason=(
                        "Service accounts normally use /usr/sbin/nologin or /bin/false. An "
                        "interactive shell allows direct login, so confirm this account is "
                        "expected on the host."
                    ),
                    severity=Severity.LOW, confidence=Confidence.CONFIRMED,
                    indicator_category="persistence",
                    mechanism=artifact.mechanism, username=artifact.identifier,
                    raw_reference=f"{source} line {artifact.line_number}",
                    extra={"shell": shell},
                ))
            continue

        if markers:
            findings.append(PersistenceFinding(
                title=f"Suspicious {label}: {artifact.identifier[:80]}",
                description=f"Command: {(artifact.command or '')[:250]}",
                detection_reason=(
                    f"{label} entries survive reboots and run automatically"
                    + (f" (MITRE {technique})" if technique else "")
                    + ". This entry is notable because the command "
                    + "; ".join(markers[:4])
                    + ". Compare it against the approved software baseline before acting."
                ),
                severity=Severity.HIGH, confidence=Confidence.HIGH,
                indicator_category="persistence",
                mechanism=artifact.mechanism, username=artifact.user,
                file_path=artifact.command,
                raw_reference=f"{source} line {artifact.line_number}"
                              if artifact.line_number else source,
                extra={"markers": markers, "mitre": technique, "scope": artifact.scope},
            ))
        else:
            findings.append(PersistenceFinding(
                title=f"{label} recorded: {artifact.identifier[:80]}",
                description=f"Command: {(artifact.command or 'not recorded')[:250]}",
                detection_reason=(
                    f"{label} entries start code automatically"
                    + (f" (MITRE {technique})" if technique else "")
                    + ". No suspicious markers were found in the command, so this is listed "
                      "for baseline comparison rather than as a detection."
                ),
                severity=Severity.INFORMATIONAL, confidence=Confidence.CONFIRMED,
                indicator_category="informational",
                mechanism=artifact.mechanism, username=artifact.user,
                file_path=artifact.command,
                raw_reference=f"{source} line {artifact.line_number}"
                              if artifact.line_number else source,
                extra={"mitre": technique, "scope": artifact.scope},
            ))
    return findings


def analyze_text(text: str, source: str, hint: Optional[str] = None
                 ) -> PersistenceAnalysisResult:
    """Detect the artefact format and analyse it."""
    result = PersistenceAnalysisResult(source=source)
    name = (hint or source).lower()
    artifacts: List[PersistenceArtifact] = []

    if "windows registry editor" in text[:200].lower() or RUN_KEY_RE.search(text[:4000]):
        artifacts = parse_registry_export(text, source)
    elif SYSTEMD_UNIT_RE.search(text) or name.endswith((".service", ".timer")):
        artifacts = parse_systemd_unit(text, source)
    elif "authorized_keys" in name or AUTHORIZED_KEY_RE.match(text.strip().splitlines()[0] if text.strip() else ""):
        artifacts = parse_authorized_keys(text, source)
    elif "passwd" in name and PASSWD_RE.search(text):
        artifacts = parse_passwd(text, source)
    elif "<Task" in text or "taskname" in text[:600].lower() or "schtasks" in name:
        artifacts = parse_scheduled_tasks(text, source)
    elif "cron" in name or CRON_ENTRY_RE.search(text):
        user = "root" if "root" in name else None
        artifacts = parse_crontab(text, source, user=user)
    else:
        result.limitations.append(
            "Artefact format was not recognised as a persistence export. Supported inputs: "
            ".reg Run-key exports, crontab files, systemd unit files, authorized_keys, "
            "schtasks CSV/XML and /etc/passwd."
        )
        return result

    if not artifacts:
        result.limitations.append("No persistence entries were found in this artefact")

    result.artifacts = artifacts
    result.findings = _detect(artifacts, source)
    logger.info("Persistence analysis of %s: %d artefact(s), %d finding(s)",
                source, len(artifacts), len(result.findings))
    return result


def analyze_file(path: Path) -> PersistenceAnalysisResult:
    """Analyse a persistence artefact stored on disk."""
    file_path = Path(path)
    try:
        text = read_text_safely(file_path)
    except OSError as exc:
        return PersistenceAnalysisResult(
            source=file_path.name, errors=[f"could not read file: {exc}"]
        )
    return analyze_text(text, source=file_path.name, hint=file_path.name)


def to_timeline_entries(
    result: PersistenceAnalysisResult, evidence_id: Optional[str] = None,
    occurred_at: Optional[datetime] = None,
) -> List[TimelineEntry]:
    """Timeline entries for notable persistence findings.

    Persistence artefacts usually carry no timestamp of their own; those entries
    are added with ``occurred_at=None`` and flagged uncertain so the timeline
    never implies a time that the evidence did not provide.
    """
    entries: List[TimelineEntry] = []
    for finding in result.findings:
        if finding.severity in {Severity.INFORMATIONAL}:
            continue
        entries.append(TimelineEntry(
            occurred_at=occurred_at,
            event_type="persistence",
            source=result.source,
            description=finding.title,
            severity=finding.severity,
            timestamp_uncertain=occurred_at is None,
            original_timestamp=None,
            username=finding.username,
            evidence_id=evidence_id,
            raw_reference=finding.raw_reference,
        ))
    return entries
