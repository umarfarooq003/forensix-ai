"""MITRE ATT&CK mapping.

Technique identifiers and names are resolved against the local reference
dataset (``datasets/mitre_attack.json``).  A mapping is only emitted when the
underlying finding actually supports it; unknown identifiers are rejected
rather than guessed, and nothing is forced when the evidence is thin.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from app.config import settings
from app.database.models import Confidence
from app.utils.logging import get_logger

logger = get_logger(__name__)

DATASET_PATH = settings.datasets_dir / "mitre_attack.json"


@dataclass
class TechniqueMapping:
    """A finding mapped to one ATT&CK technique."""

    technique_id: str
    technique_name: str
    tactics: List[str]
    rationale: str
    confidence: Confidence
    supporting_evidence: str = ""
    source_finding: Optional[str] = None

    @property
    def tactic(self) -> str:
        return ", ".join(self.tactics) if self.tactics else "unknown"

    def as_dict(self) -> Dict[str, Any]:
        return {
            "technique_id": self.technique_id,
            "technique_name": self.technique_name,
            "tactic": self.tactic,
            "tactics": self.tactics,
            "rationale": self.rationale,
            "confidence": self.confidence.value,
            "supporting_evidence": self.supporting_evidence,
            "source_finding": self.source_finding,
        }


@lru_cache(maxsize=1)
def load_dataset(path: Optional[str] = None) -> Dict[str, Dict[str, Any]]:
    """Load the technique reference dataset keyed by technique ID."""
    dataset_path = Path(path) if path else DATASET_PATH
    try:
        payload = json.loads(dataset_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        logger.warning("Could not load MITRE dataset at %s: %s", dataset_path, exc)
        return {}
    techniques = {}
    for entry in payload.get("techniques", []):
        technique_id = str(entry.get("id", "")).strip().upper()
        if technique_id:
            techniques[technique_id] = entry
    logger.info("Loaded %d ATT&CK technique(s) from local reference", len(techniques))
    return techniques


def dataset_info() -> Dict[str, Any]:
    """Metadata about the loaded reference dataset."""
    try:
        payload = json.loads(DATASET_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"available": False, "technique_count": 0, "path": str(DATASET_PATH)}
    return {
        "available": True,
        "path": str(DATASET_PATH),
        "dataset_version": payload.get("dataset_version"),
        "framework": payload.get("framework"),
        "technique_count": len(payload.get("techniques", [])),
        "note": payload.get("note"),
    }


def verify_technique(technique_id: str) -> Optional[Dict[str, Any]]:
    """Return the dataset entry for a technique ID, or ``None`` if unknown."""
    return load_dataset().get(str(technique_id).strip().upper())


# Indicator category -> candidate techniques.
# ``requires`` lists keywords that must appear in the finding text before the
# technique may be suggested.  Entries without ``requires`` are the generic
# technique for that category and are always eligible.
CATEGORY_TECHNIQUES: Dict[str, List[Dict[str, Any]]] = {
    "brute_force": [
        {"id": "T1110", "reason": "Repeated failed authentication attempts against one or "
                                  "more accounts match password-guessing behaviour."},
        {"id": "T1110.001", "reason": "Multiple passwords were tried against the same "
                                      "account from a single source.",
         "requires": ["failed password", "failed logon", "failed authentication",
                      "brute-force", "brute force"]},
        {"id": "T1110.003", "reason": "A small set of passwords was tried across several "
                                      "accounts, which is password spraying.",
         "requires": ["spray", "multiple accounts", "several accounts"]},
    ],
    "suspicious_authentication": [
        {"id": "T1078", "reason": "An existing account authenticated successfully in "
                                  "circumstances that do not match its normal pattern."},
        {"id": "T1078.003", "reason": "A local account was used for the authentication.",
         "requires": ["local account", "local user"]},
    ],
    "privilege_escalation": [
        {"id": "T1548.003", "reason": "Elevated rights were obtained through sudo, or the "
                                      "sudoers configuration was involved.",
         "requires": ["sudo", "sudoers", "su "]},
        {"id": "T1098", "reason": "Account or group membership was modified to increase "
                                  "privileges.",
         "requires": ["group", "member", "account changed", "privileges assigned",
                      "uid 0", "administrators"]},
        {"id": "T1068", "reason": "Privileges increased without an identified legitimate "
                                  "mechanism, which can indicate exploitation.",
         "requires": ["exploit", "vulnerab"]},
    ],
    "persistence": [
        {"id": "T1053", "reason": "A scheduled task or cron entry was created or modified "
                                  "so code runs automatically.",
         "requires": ["cron", "scheduled task", "schtasks", "timer", "at.exe"]},
        {"id": "T1543", "reason": "A system service was created or modified to run code "
                                  "repeatedly.",
         "requires": ["service", "systemd", "daemon"]},
        {"id": "T1547.001", "reason": "An autorun registry key or Startup entry was added.",
         "requires": ["run key", "runonce", "startup", "winlogon", "autorun",
                      "currentversion\\run"]},
        {"id": "T1136", "reason": "A new account was created, which maintains access "
                                  "independently of existing credentials.",
         "requires": ["account created", "new user", "useradd", "new account",
                      "new linux account", "uid 0"]},
        {"id": "T1098.004", "reason": "An SSH public key was added, granting passwordless "
                                      "access.",
         "requires": ["authorized_keys", "authorized key", "public key", "ssh key"]},
    ],
    "credential_access": [
        {"id": "T1003", "reason": "Activity targeted operating-system credential stores."},
        {"id": "T1003.001", "reason": "LSASS process memory was referenced or accessed.",
         "requires": ["lsass", "mimikatz", "minidump", "sekurlsa"]},
        {"id": "T1003.008", "reason": "Unix password or shadow files were accessed.",
         "requires": ["/etc/shadow", "/etc/passwd", "shadow file"]},
    ],
    "execution": [
        {"id": "T1059", "reason": "A command or script interpreter was used to run code."},
        {"id": "T1059.001", "reason": "PowerShell executed commands or script blocks.",
         "requires": ["powershell", "script block", "pwsh"]},
        {"id": "T1059.004", "reason": "A Unix shell executed commands.",
         "requires": ["bash", "/bin/sh", "shell script", "sh -c", "zsh"]},
        {"id": "T1105", "reason": "A remote file or tool was transferred onto the host.",
         "requires": ["download", "curl", "wget", "certutil", "bitsadmin", "transfer"]},
    ],
    "defense_evasion": [
        {"id": "T1027", "reason": "Commands or files were encoded or obfuscated to hinder "
                                  "inspection.",
         "requires": ["encoded", "base64", "obfuscat", "frombase64"]},
        {"id": "T1070", "reason": "Log or history artefacts were cleared or altered.",
         "requires": ["cleared", "history", "wevtutil", "shred", "deleted log"]},
        {"id": "T1036", "reason": "A file or process was named or located to appear "
                                  "legitimate.",
         "requires": ["masquerad", "unusual location", "does not match", "mismatch",
                      "temporary", "public", "renamed"]},
        {"id": "T1562.001", "reason": "Security tooling was disabled or reconfigured.",
         "requires": ["defender", "antivirus", "firewall", "ufw disable", "mppreference"]},
    ],
    "lateral_movement": [
        {"id": "T1021", "reason": "A remote service was used with valid credentials to "
                                  "reach another system."},
        {"id": "T1021.001", "reason": "A remote desktop (RDP) session was established.",
         "requires": ["remote desktop", "rdp", "terminal services", "logon type 10"]},
        {"id": "T1021.004", "reason": "An SSH session was established to a remote host.",
         "requires": ["ssh session", "sshd", "accepted password", "accepted publickey"]},
    ],
    "exfiltration": [
        {"id": "T1041", "reason": "Data appears to leave over an existing command and "
                                  "control channel."},
        {"id": "T1560", "reason": "Collected data was compressed or encrypted before "
                                  "transfer.",
         "requires": ["archive", "compress", "zip", "tar", "rar", "7z"]},
    ],
    "data_staging": [
        {"id": "T1560", "reason": "Data was archived in place, which usually precedes "
                                  "exfiltration."},
    ],
    "reconnaissance": [
        {"id": "T1082", "reason": "Host or operating-system details were enumerated."},
        {"id": "T1087", "reason": "Accounts were enumerated on the host or domain.",
         "requires": ["net user", "account discovery", "get-aduser", "enumerat"]},
    ],
    "suspicious_file": [
        {"id": "T1036", "reason": "File naming or placement is inconsistent with its "
                                  "content type."},
    ],
    "malicious_ioc_match": [
        {"id": "T1071", "reason": "An indicator associated with command and control "
                                  "infrastructure was observed."},
    ],
}

# Keyword hints refine the candidate list using the finding text itself.
# Each entry maps a keyword to a technique and, optionally, the indicator
# categories for which that keyword is meaningful.
KEYWORD_TECHNIQUES: Dict[str, Dict[str, Any]] = {
    "powershell": {"id": "T1059.001"},
    "script block": {"id": "T1059.001"},
    "cmd.exe": {"id": "T1059.003"},
    "encodedcommand": {"id": "T1027"},
    "frombase64string": {"id": "T1027"},
    "cron": {"id": "T1053.003"},
    "scheduled task": {"id": "T1053.005"},
    "schtasks": {"id": "T1053.005"},
    "systemd": {"id": "T1543.002"},
    "service installed": {"id": "T1543.003"},
    "new service": {"id": "T1543.003"},
    "run key": {"id": "T1547.001"},
    "runonce": {"id": "T1547.001"},
    "startup folder": {"id": "T1547.001"},
    "authorized_keys": {"id": "T1098.004"},
    "authorized key": {"id": "T1098.004"},
    "account created": {"id": "T1136.001"},
    "new linux account": {"id": "T1136.001"},
    "uid 0": {"id": "T1136.001"},
    "lsass": {"id": "T1003.001"},
    "mimikatz": {"id": "T1003.001"},
    "/etc/shadow": {"id": "T1003.008"},
    "audit log cleared": {"id": "T1070.001"},
    "event log cleared": {"id": "T1070.001"},
    "command history": {"id": "T1070.003"},
    "remote desktop": {"id": "T1021.001", "categories": ["lateral_movement",
                                                         "suspicious_authentication"]},
    "logon type 10": {"id": "T1021.001", "categories": ["lateral_movement",
                                                        "suspicious_authentication"]},
    "sudo": {"id": "T1548.003", "categories": ["privilege_escalation", "execution",
                                               "defense_evasion"]},
    "masquerad": {"id": "T1036.005"},
    "rundll32": {"id": "T1218.011"},
    "mshta": {"id": "T1218.005"},
    "process injection": {"id": "T1055"},
    "virtualalloc": {"id": "T1055"},
    "vssadmin": {"id": "T1490"},
    "shadow copies": {"id": "T1490"},
    "defender": {"id": "T1562.001"},
    "certutil": {"id": "T1105"},
    "kerberoast": {"id": "T1558.003"},
    "service ticket": {"id": "T1558.003"},
    "packed": {"id": "T1027.002", "categories": ["suspicious_file", "defense_evasion"]},
    "upx": {"id": "T1027.002", "categories": ["suspicious_file", "defense_evasion"]},
    "id_rsa": {"id": "T1552.004"},
    "private key": {"id": "T1552.004"},
}

# Confidence of a mapping derives from the confidence of the finding itself.
_CONFIDENCE_DOWNGRADE = {
    Confidence.CONFIRMED: Confidence.HIGH,
    Confidence.HIGH: Confidence.MEDIUM,
    Confidence.MEDIUM: Confidence.MEDIUM,
    Confidence.LOW: Confidence.LOW,
    Confidence.UNVERIFIED: Confidence.UNVERIFIED,
}


def map_finding(
    indicator_category: str,
    title: str = "",
    description: str = "",
    detection_reason: str = "",
    finding_confidence: Confidence = Confidence.MEDIUM,
    supporting_evidence: str = "",
    source_finding: Optional[str] = None,
    max_mappings: int = 3,
) -> List[TechniqueMapping]:
    """Map one finding to the ATT&CK techniques its evidence supports.

    A technique is suggested only when the finding text or the indicator
    category genuinely supports it.  Sub-techniques must have their own keyword
    evidence, so nothing is forced; an empty list is a valid, honest result.
    """
    dataset = load_dataset()
    if not dataset:
        return []

    text = " ".join([title, description, detection_reason]).lower()
    candidates: Dict[str, str] = {}

    # 1. Keyword hints - the strongest signal, because they come from the text.
    for keyword, entry in KEYWORD_TECHNIQUES.items():
        if keyword not in text:
            continue
        allowed = entry.get("categories")
        if allowed and indicator_category not in allowed:
            continue
        technique_id = entry["id"]
        if technique_id in dataset:
            candidates[technique_id] = (
                f"The finding text references '{keyword}', which maps to this technique."
            )

    # 2. Category techniques - generic ones always apply, specific ones need a keyword.
    for entry in CATEGORY_TECHNIQUES.get(indicator_category, []):
        technique_id = entry["id"]
        if technique_id not in dataset:
            logger.debug("Technique %s is not in the local dataset; skipped", technique_id)
            continue
        required = entry.get("requires")
        if required and not any(keyword in text for keyword in required):
            continue
        candidates.setdefault(technique_id, entry["reason"])

    if not candidates:
        logger.debug("No supportable ATT&CK mapping for category '%s'", indicator_category)
        return []

    # Prefer sub-techniques (more specific) over parents.
    ordered = sorted(
        candidates.items(),
        key=lambda item: (0 if "." in item[0] else 1, item[0]),
    )[:max_mappings]

    confidence = _CONFIDENCE_DOWNGRADE.get(finding_confidence, Confidence.LOW)
    mappings: List[TechniqueMapping] = []
    for technique_id, reason in ordered:
        entry = dataset[technique_id]
        mappings.append(TechniqueMapping(
            technique_id=technique_id,
            technique_name=entry["name"],
            tactics=list(entry.get("tactics", [])),
            rationale=(
                f"{reason} ATT&CK describes {technique_id} ({entry['name']}) as: "
                f"{entry.get('description', 'no description available')} "
                f"Mapping confidence is {confidence.value} because the supporting finding "
                f"has {finding_confidence.value} confidence."
            ),
            confidence=confidence,
            supporting_evidence=supporting_evidence,
            source_finding=source_finding,
        ))
    return mappings


def map_findings(findings: Sequence[Dict[str, Any]]) -> List[TechniqueMapping]:
    """Map a collection of finding dictionaries, de-duplicating by technique."""
    seen: Dict[str, TechniqueMapping] = {}
    for finding in findings:
        confidence = finding.get("confidence", Confidence.MEDIUM)
        if isinstance(confidence, str):
            try:
                confidence = Confidence(confidence)
            except ValueError:
                confidence = Confidence.MEDIUM
        for mapping in map_finding(
            indicator_category=finding.get("indicator_category", ""),
            title=finding.get("title", ""),
            description=finding.get("description", ""),
            detection_reason=finding.get("detection_reason", ""),
            finding_confidence=confidence,
            supporting_evidence=finding.get("raw_reference", "") or "",
            source_finding=finding.get("finding_id") or finding.get("title"),
        ):
            key = f"{mapping.technique_id}:{mapping.source_finding}"
            seen.setdefault(key, mapping)
    return list(seen.values())


def tactic_summary(mappings: Sequence[TechniqueMapping]) -> Dict[str, List[str]]:
    """Group mapped techniques by tactic for dashboard display."""
    summary: Dict[str, List[str]] = {}
    for mapping in mappings:
        for tactic in mapping.tactics or ["unknown"]:
            bucket = summary.setdefault(tactic, [])
            label = f"{mapping.technique_id} - {mapping.technique_name}"
            if label not in bucket:
                bucket.append(label)
    return dict(sorted(summary.items()))
