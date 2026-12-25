"""Cross-module correlation and alert generation.

Findings from the individual forensic modules are combined here into a smaller
set of analyst-facing alerts.  Duplicate alerts are suppressed with a
deterministic dedup key, and the severity of each alert comes from the
explainable scoring engine.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, Sequence

from app.core.severity_engine import SeverityAssessment, assess, case_severity
from app.core.timeline_engine import TimelineEntry, attack_stages, find_correlations
from app.database.models import Confidence, FindingClass, Severity
from app.utils.logging import get_logger

logger = get_logger(__name__)

# Indicator categories grouped into themes for alert consolidation.
THEMES: Dict[str, Dict[str, Any]] = {
    "credential_attack": {
        "categories": {"brute_force", "suspicious_authentication"},
        "title": "Credential attack activity",
        "summary": (
            "Authentication evidence shows repeated failures and/or logins that do not "
            "match the account's normal pattern."
        ),
    },
    "privilege_abuse": {
        "categories": {"privilege_escalation", "credential_access"},
        "title": "Privilege escalation or credential access",
        "summary": (
            "Evidence shows rights being elevated or credential material being targeted."
        ),
    },
    "persistence": {
        "categories": {"persistence"},
        "title": "Persistence mechanisms identified",
        "summary": (
            "Artefacts were found that would re-run code automatically after a reboot or "
            "on a schedule."
        ),
    },
    "malicious_execution": {
        "categories": {"execution", "defense_evasion"},
        "title": "Suspicious execution or defence evasion",
        "summary": (
            "Commands, scripts or binaries were executed in ways associated with intrusion "
            "activity, or defensive controls were tampered with."
        ),
    },
    "lateral_movement": {
        "categories": {"lateral_movement"},
        "title": "Lateral movement indicators",
        "summary": "Remote-access activity consistent with movement between systems.",
    },
    "data_movement": {
        "categories": {"exfiltration", "data_staging"},
        "title": "Data staging or exfiltration indicators",
        "summary": "Evidence suggests data was collected, archived or sent outside the host.",
    },
    "threat_intel_match": {
        "categories": {"malicious_ioc_match"},
        "title": "Known indicator match",
        "summary": "An observed indicator appears in the local threat-intelligence list.",
    },
}

_SEVERITY_RANK = {
    Severity.INFORMATIONAL: 0, Severity.LOW: 1, Severity.MEDIUM: 2,
    Severity.HIGH: 3, Severity.CRITICAL: 4,
}
_CONFIDENCE_RANK = {
    Confidence.UNVERIFIED: 0, Confidence.LOW: 1, Confidence.MEDIUM: 2,
    Confidence.HIGH: 3, Confidence.CONFIRMED: 4,
}


@dataclass
class CorrelatedAlert:
    """A consolidated alert built from one or more findings."""

    title: str
    description: str
    severity: Severity
    confidence: Confidence
    risk_score: float
    rationale: str
    dedup_key: str
    related_findings: List[str] = field(default_factory=list)
    indicator_categories: List[str] = field(default_factory=list)
    assessment: Optional[SeverityAssessment] = None

    def as_dict(self) -> Dict[str, Any]:
        return {
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "risk_score": round(self.risk_score, 2),
            "rationale": self.rationale,
            "dedup_key": self.dedup_key,
            "related_findings": self.related_findings,
            "indicator_categories": self.indicator_categories,
            "assessment": self.assessment.as_dict() if self.assessment else None,
        }


def _finding_value(finding: Any, key: str, default: Any = None) -> Any:
    """Read a key from either a dict or an object with attributes."""
    if isinstance(finding, dict):
        return finding.get(key, default)
    return getattr(finding, key, default)


def _as_severity(value: Any) -> Severity:
    if isinstance(value, Severity):
        return value
    try:
        return Severity(str(value).lower())
    except ValueError:
        return Severity.INFORMATIONAL


def _as_confidence(value: Any) -> Confidence:
    if isinstance(value, Confidence):
        return value
    try:
        return Confidence(str(value).lower())
    except ValueError:
        return Confidence.LOW


def correlate_findings(
    findings: Sequence[Any],
    timeline: Optional[Sequence[TimelineEntry]] = None,
    asset_importance: str = "unknown",
) -> List[CorrelatedAlert]:
    """Group findings into themed alerts with explainable severity."""
    if not findings:
        return []

    timeline = timeline or []
    stages = attack_stages(timeline)
    sequences = find_correlations(timeline)

    grouped: Dict[str, List[Any]] = defaultdict(list)
    for finding in findings:
        category = str(_finding_value(finding, "indicator_category", "informational"))
        if category == "informational":
            continue
        for theme, config in THEMES.items():
            if category in config["categories"]:
                grouped[theme].append(finding)
                break

    alerts: List[CorrelatedAlert] = []
    for theme, members in grouped.items():
        config = THEMES[theme]
        categories = sorted({str(_finding_value(f, "indicator_category", "")) for f in members})
        severities = [_as_severity(_finding_value(f, "severity")) for f in members]
        confidences = [_as_confidence(_finding_value(f, "confidence")) for f in members]
        best_confidence = max(confidences, key=lambda c: _CONFIDENCE_RANK[c])
        has_intel_match = "malicious_ioc_match" in categories

        assessment = assess(
            indicators=categories,
            confidence=best_confidence,
            asset_importance=asset_importance,
            correlated_count=len(members),
            known_malicious_ioc=has_intel_match,
            attack_progression_stages=len(stages),
            extra_reasons=[f"theme '{theme}' built from {len(members)} finding(s)"],
        )

        titles = [str(_finding_value(f, "title", "untitled finding")) for f in members]
        identifiers = [
            str(_finding_value(f, "finding_id", None) or _finding_value(f, "title", ""))
            for f in members
        ]
        top_severity = max(severities, key=lambda s: _SEVERITY_RANK[s])

        description_lines = [config["summary"], "", "Supporting findings:"]
        description_lines.extend(f"  - {title}" for title in titles[:12])
        if len(titles) > 12:
            description_lines.append(f"  - ... and {len(titles) - 12} more")
        if sequences:
            description_lines.append("")
            description_lines.append("Correlated sequences on the timeline:")
            description_lines.extend(
                f"  - {seq['pattern']} ({seq['gap_seconds']}s apart)"
                for seq in sequences[:5]
            )

        alerts.append(CorrelatedAlert(
            title=f"{config['title']} ({len(members)} finding(s))",
            description="\n".join(description_lines),
            severity=assessment.severity,
            confidence=best_confidence,
            risk_score=assessment.risk_score,
            rationale=(
                assessment.explanation
                + f" Highest single finding severity in this group: {top_severity.value}."
            ),
            dedup_key=f"{theme}:{'|'.join(sorted(categories))}",
            related_findings=identifiers[:50],
            indicator_categories=categories,
            assessment=assessment,
        ))

    alerts.sort(key=lambda a: (-a.risk_score, -_SEVERITY_RANK[a.severity]))
    logger.info("Correlated %d finding(s) into %d alert(s)", len(findings), len(alerts))
    return alerts


def build_hypotheses(
    findings: Sequence[Any], timeline: Optional[Sequence[TimelineEntry]] = None
) -> List[Dict[str, Any]]:
    """Generate investigation hypotheses, clearly labelled as unproven.

    Each hypothesis states what would confirm or refute it and which evidence is
    missing, so an analyst can direct the next step of the investigation.
    """
    timeline = timeline or []
    categories = {str(_finding_value(f, "indicator_category", "")) for f in findings}
    stages = set(attack_stages(timeline))
    hypotheses: List[Dict[str, Any]] = []

    if {"brute_force", "suspicious_authentication"} & categories:
        hypotheses.append({
            "hypothesis": (
                "An external actor obtained valid credentials through password guessing and "
                "used them to log in."
            ),
            "supporting_evidence": (
                "Repeated failed authentications followed by a success from the same source."
            ),
            "would_confirm": (
                "A password change or lockout history for the account, VPN/firewall logs "
                "showing the same source address, and session activity after the login."
            ),
            "would_refute": (
                "Evidence that the account owner was working from that address, or that an "
                "automated service repeatedly used a stale password."
            ),
            "evidence_gaps": [
                "no account lockout or password-change history supplied",
                "no network flow data to confirm the session length",
            ],
            "confidence": Confidence.UNVERIFIED.value,
            "finding_class": FindingClass.HYPOTHESIS.value,
        })

    if "persistence" in categories:
        hypotheses.append({
            "hypothesis": (
                "The actor established persistence so access survives a reboot or password "
                "reset."
            ),
            "supporting_evidence": (
                "Autorun, scheduled task, service, cron or SSH key artefacts were found."
            ),
            "would_confirm": (
                "The referenced binary or script still present on disk, its hash unknown to "
                "the software baseline, and a creation time close to the intrusion window."
            ),
            "would_refute": (
                "A change ticket or configuration-management record showing the same entry "
                "was deployed deliberately."
            ),
            "evidence_gaps": [
                "the referenced payload file was not supplied for hashing",
                "no software inventory baseline to compare against",
            ],
            "confidence": Confidence.UNVERIFIED.value,
            "finding_class": FindingClass.HYPOTHESIS.value,
        })

    if {"privilege_escalation", "credential_access"} & categories:
        hypotheses.append({
            "hypothesis": (
                "The actor escalated to administrative rights and may have harvested "
                "additional credentials."
            ),
            "supporting_evidence": (
                "Privilege changes, sudo use or references to credential stores appear in "
                "the evidence."
            ),
            "would_confirm": (
                "Memory capture showing credential-dumping tooling, access to "
                "LSASS/shadow files, or new privileged group members."
            ),
            "would_refute": (
                "The actions match an approved maintenance window performed by the named "
                "administrator."
            ),
            "evidence_gaps": [
                "no memory image supplied for credential-theft confirmation",
                "no directory audit export to confirm group membership changes",
            ],
            "confidence": Confidence.UNVERIFIED.value,
            "finding_class": FindingClass.HYPOTHESIS.value,
        })

    if {"exfiltration", "data_staging"} & categories or "command_and_control" in stages:
        hypotheses.append({
            "hypothesis": "Data was collected and sent to infrastructure the actor controls.",
            "supporting_evidence": (
                "Archiving commands, outbound connections or indicator matches were observed."
            ),
            "would_confirm": (
                "Proxy or firewall byte counts for the destination, and an archive file "
                "whose contents match the staged data."
            ),
            "would_refute": (
                "The destination is a known business service and the volume matches normal "
                "backup activity."
            ),
            "evidence_gaps": [
                "no network capture or proxy log supplied to measure data volume",
            ],
            "confidence": Confidence.UNVERIFIED.value,
            "finding_class": FindingClass.HYPOTHESIS.value,
        })

    if not hypotheses:
        hypotheses.append({
            "hypothesis": (
                "No intrusion pattern is supported by the evidence analysed so far."
            ),
            "supporting_evidence": "No findings above informational severity were produced.",
            "would_confirm": "Additional evidence sources covering the period of interest.",
            "would_refute": "Any confirmed suspicious finding from further evidence.",
            "evidence_gaps": [
                "evidence coverage may be incomplete; confirm which hosts and date ranges "
                "were collected",
            ],
            "confidence": Confidence.UNVERIFIED.value,
            "finding_class": FindingClass.HYPOTHESIS.value,
        })

    return hypotheses


def overall_assessment(
    alerts: Sequence[CorrelatedAlert], asset_importance: str = "unknown"
) -> SeverityAssessment:
    """Roll alert assessments up into one case-level severity."""
    assessments = [a.assessment for a in alerts if a.assessment is not None]
    return case_severity(assessments)


def recommendations(alerts: Sequence[CorrelatedAlert]) -> List[Dict[str, str]]:
    """Propose next steps.  Every action requires human approval before it runs."""
    categories = {category for alert in alerts for category in alert.indicator_categories}
    items: List[Dict[str, str]] = []

    def add(action: str, why: str, priority: str) -> None:
        items.append({"action": action, "rationale": why, "priority": priority,
                      "requires_approval": "yes"})

    if {"brute_force", "suspicious_authentication"} & categories:
        add("Reset the credentials of every account seen authenticating from the suspect "
            "source, and review MFA coverage for remote access.",
            "A successful login after repeated failures means the password may be known to "
            "a third party.", "high")
        add("Rate-limit or block the suspect source address at the perimeter after "
            "confirming it is not a business partner.",
            "Stops further guessing attempts while the investigation continues.", "medium")
    if "persistence" in categories:
        add("Collect and hash the binaries or scripts referenced by the persistence "
            "entries, then compare them with the software baseline.",
            "Confirms whether the autorun entry points at approved software.", "high")
        add("Keep the persistence artefacts in place until collection is complete, then "
            "remove them through the normal change process.",
            "Removing them early destroys evidence and alerts the actor.", "medium")
    if {"privilege_escalation", "credential_access"} & categories:
        add("Capture memory from the affected host before rebooting it.",
            "Credential-theft activity is often only provable from memory.", "high")
        add("Review privileged group membership and recent password resets across the "
            "affected domain or host.",
            "Identifies any further accounts the actor may control.", "high")
    if "malicious_ioc_match" in categories:
        add("Search other hosts and proxy logs for the matched indicators.",
            "Establishes whether the activity is isolated to one system.", "high")
    if {"exfiltration", "data_staging"} & categories:
        add("Retrieve proxy and firewall records for the destination to quantify the data "
            "transferred.",
            "Determines whether a notifiable data loss occurred.", "high")
    if {"execution", "defense_evasion"} & categories:
        add("Preserve the affected host (isolate from the network rather than shutting it "
            "down) pending full acquisition.",
            "Preserves volatile evidence while limiting further activity.", "high")

    add("Record every action taken in the case chain of custody and have a second analyst "
        "review the findings before the report is issued.",
        "Keeps the investigation defensible and catches single-analyst error.", "medium")
    return items
