"""Report data assembly.

One place builds the complete report payload from the database; the PDF, JSON
and CSV writers all render the same structure, so the three formats can never
disagree with each other.
"""
from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.config import settings
from app.core.analysis_service import case_timeline_entries, correlate_case
from app.core.timeline_engine import summarise_timeline
from app.database import repository as repo
from app.database.models import Investigation
from app.detection.mitre_mapper import dataset_info
from app.utils.logging import get_logger
from app.utils.timestamps import utc_now

logger = get_logger(__name__)

METHODOLOGY = [
    "Evidence was registered and stored read-only; a SHA-256 baseline was recorded at "
    "intake and re-verified before and after analysis.",
    "Analysis ran against the stored original or a working copy. No action was taken on "
    "any live system, and no file was executed.",
    "Windows event logs were parsed from .evtx, CSV or JSON exports; Linux logs were "
    "parsed line by line with documented regular expressions.",
    "Indicators of compromise were extracted by pattern matching and classified by "
    "address scope; non-public addresses were excluded from any external lookup.",
    "Files were scanned statically with YARA rules held in a controlled rules directory.",
    "Findings were scored by an explainable engine that keeps impact separate from "
    "evidential confidence, and mapped to MITRE ATT&CK only where the evidence supports "
    "the mapping.",
    "Timestamps were normalised to UTC while the original value was preserved; events "
    "whose time could not be established are marked as uncertain rather than estimated.",
]

CLASSIFICATION_NOTE = (
    "Findings in this report are classified as CONFIRMED EVIDENCE (directly observed in "
    "the evidence), SUSPICIOUS INDICATOR (consistent with malicious activity but with "
    "innocent explanations available) or HYPOTHESIS (a proposed explanation that the "
    "evidence does not yet establish). Severity describes potential impact; confidence "
    "describes how well the evidence supports the statement. The two are reported "
    "separately and must not be read as one number."
)


def build_report_payload(
    session: Session,
    investigation: Investigation,
    include_ai: bool = True,
    analyst: Optional[str] = None,
) -> Dict[str, Any]:
    """Assemble every section the report needs."""
    evidence_items = repo.list_evidence(session, investigation.id)
    findings = repo.list_findings(session, investigation.id)
    iocs = repo.list_iocs(session, investigation.id)
    mappings = repo.list_mitre_mappings(session, investigation.id)
    alerts = repo.list_alerts(session, investigation.id)
    notes = repo.list_notes(session, investigation.id)
    custody = repo.list_custody(session, investigation.id)
    timeline = case_timeline_entries(session, investigation)
    correlation = correlate_case(session, investigation)

    ai_runs = repo.list_ai_runs(session, investigation.id, limit=5) if include_ai else []
    latest_ai = next((r for r in ai_runs if r.question is None), None)

    def _category(finding) -> str:
        if not finding.extra_json:
            return "informational"
        try:
            return json.loads(finding.extra_json).get("indicator_category", "informational")
        except json.JSONDecodeError:
            return "informational"

    executive_summary = (
        latest_ai.executive_summary if latest_ai and latest_ai.executive_summary
        else _deterministic_summary(investigation, evidence_items, findings, correlation)
    )

    payload: Dict[str, Any] = {
        "report": {
            "title": f"Digital Forensics and Incident Response Report - {investigation.case_id}",
            "generated_at": utc_now().isoformat(),
            "generated_by": analyst or investigation.analyst or "ForensiX AI",
            "tool": f"{settings.app_name} {settings.version}",
            "contains_synthetic_evidence": any(e.is_synthetic for e in evidence_items)
                                           or investigation.is_synthetic,
        },
        "case": {
            "case_id": investigation.case_id,
            "title": investigation.title,
            "description": investigation.description,
            "category": investigation.category,
            "priority": investigation.priority.value,
            "status": investigation.status.value,
            "analyst": investigation.analyst,
            "created_at": investigation.created_at.isoformat(),
            "updated_at": investigation.updated_at.isoformat(),
            "closed_at": investigation.closed_at.isoformat() if investigation.closed_at else None,
            "is_synthetic": investigation.is_synthetic,
        },
        "executive_summary": executive_summary,
        "scope": {
            "in_scope": [
                f"{len(evidence_items)} evidence item(s) registered to this case",
                "static analysis of supplied files and parsing of supplied logs",
                "indicator extraction, timeline reconstruction and ATT&CK mapping",
            ],
            "out_of_scope": [
                "live response or acquisition from any system",
                "containment, eradication or any change to an affected host",
                "analysis of systems or evidence not supplied to this case",
                "external threat-intelligence enrichment unless explicitly enabled",
            ],
            "authorisation_note": (
                "This analysis covers only evidence the investigator stated they are "
                "authorised to examine."
            ),
        },
        "evidence_inventory": [
            {
                "evidence_id": e.evidence_id,
                "filename": e.original_filename,
                "stored_as": e.stored_filename,
                "type": e.evidence_type,
                "mime_type": e.mime_type,
                "size_bytes": e.file_size,
                "status": e.status.value,
                "parse_error": e.parse_error,
                "collected_by": e.collected_by,
                "source_description": e.source_description,
                "uploaded_at": e.uploaded_at.isoformat(),
                "analyzed_at": e.analyzed_at.isoformat() if e.analyzed_at else None,
                "is_synthetic": e.is_synthetic,
                "sha256": e.sha256,
                "md5": e.md5,
            }
            for e in evidence_items
        ],
        "integrity": {
            "note": (
                "SHA-256 is the integrity hash of record. MD5 is recorded only for "
                "compatibility with legacy tooling and indicator lookups; it is not used "
                "to prove integrity."
            ),
            "hashes": [
                {
                    "evidence_id": e.evidence_id,
                    "filename": e.original_filename,
                    "sha256": e.sha256,
                    "md5": e.md5,
                    "verifications": [
                        {
                            "stage": h.stage,
                            "algorithm": h.algorithm,
                            "value": h.hash_value,
                            "matches_baseline": h.matches_baseline,
                            "recorded_at": h.recorded_at.isoformat(),
                        }
                        for h in e.hashes
                    ],
                }
                for e in evidence_items
            ],
        },
        "chain_of_custody": [
            {
                "recorded_at": c.recorded_at.isoformat(),
                "action": c.action,
                "actor": c.actor,
                "evidence_id": (c.evidence.evidence_id if c.evidence else None),
                "details": c.details,
                "hash_at_action": c.hash_at_action,
            }
            for c in custody
        ],
        "methodology": METHODOLOGY,
        "classification_note": CLASSIFICATION_NOTE,
        "findings": [
            {
                "finding_id": f.finding_id,
                "module": f.module,
                "title": f.title,
                "description": f.description,
                "detection_reason": f.detection_reason,
                "classification": f.finding_class.value,
                "severity": f.severity.value,
                "confidence": f.confidence.value,
                "risk_score": round(f.risk_score, 2),
                "indicator_category": _category(f),
                "event_id": f.event_id,
                "username": f.username,
                "hostname": f.hostname,
                "source_ip": f.source_ip,
                "process_name": f.process_name,
                "file_path": f.file_path,
                "evidence_id": (f.evidence.evidence_id if f.evidence else None),
                "evidence_reference": f.raw_reference,
                "occurred_at": f.occurred_at.isoformat() if f.occurred_at else None,
                "timestamp_uncertain": f.timestamp_uncertain,
            }
            for f in findings
        ],
        "alerts": [
            {
                "alert_id": a.alert_id,
                "title": a.title,
                "description": a.description,
                "severity": a.severity.value,
                "confidence": a.confidence.value,
                "risk_score": round(a.risk_score, 2),
                "rationale": a.rationale,
                "created_at": a.created_at.isoformat(),
            }
            for a in alerts
        ],
        "iocs": [
            {
                "ioc_type": i.ioc_type.value,
                "value": i.value,
                "occurrences": i.occurrences,
                "confidence": i.confidence.value,
                "is_public": i.is_public,
                "source_evidence": i.source_evidence,
                "first_seen": i.first_seen.isoformat() if i.first_seen else None,
                "last_seen": i.last_seen.isoformat() if i.last_seen else None,
                "context": i.context,
                "enrichment": json.loads(i.enrichment_json) if i.enrichment_json else None,
            }
            for i in iocs
        ],
        "mitre_mappings": [
            {
                "technique_id": m.technique_id,
                "technique_name": m.technique_name,
                "tactic": m.tactic,
                "confidence": m.confidence.value,
                "rationale": m.rationale,
                "supporting_evidence": m.supporting_evidence,
            }
            for m in mappings
        ],
        "mitre_dataset": dataset_info(),
        "timeline": [entry.as_dict() for entry in timeline],
        "timeline_summary": summarise_timeline(timeline),
        "severity_assessment": correlation["case_severity"],
        "correlated_sequences": correlation["correlated_sequences"],
        "evidence_gaps": correlation["evidence_gaps"],
        "hypotheses": correlation["hypotheses"],
        "recommendations": correlation["recommendations"],
        "analyst_notes": [
            {"author": n.author, "created_at": n.created_at.isoformat(), "content": n.content}
            for n in notes
        ],
        "ai_investigation": (
            {
                "run_id": latest_ai.run_id,
                "engine": latest_ai.engine,
                "model": latest_ai.model_name,
                "created_at": latest_ai.created_at.isoformat(),
                "duration_seconds": latest_ai.duration_seconds,
                "status": latest_ai.status,
                "agent_results": (json.loads(latest_ai.agent_output_json)
                                  if latest_ai.agent_output_json else {}),
                "hypotheses": (json.loads(latest_ai.hypotheses_json)
                               if latest_ai.hypotheses_json else []),
                "recommendations": (json.loads(latest_ai.recommendations_json)
                                    if latest_ai.recommendations_json else []),
                "evidence_refs": (json.loads(latest_ai.evidence_refs)
                                  if latest_ai.evidence_refs else []),
            }
            if latest_ai else None
        ),
        "statistics": {
            "evidence_count": len(evidence_items),
            "finding_count": len(findings),
            "alert_count": len(alerts),
            "ioc_count": len(iocs),
            "technique_count": len({m.technique_id for m in mappings}),
            "timeline_event_count": len(timeline),
            "severity_breakdown": repo.severity_breakdown(session, investigation.id),
        },
    }

    payload["limitations"] = _limitations(payload)
    payload["conclusion"] = _conclusion(payload)
    return payload


def _deterministic_summary(investigation, evidence_items, findings, correlation) -> str:
    """Executive summary built without any AI involvement."""
    assessment = correlation["case_severity"]
    stages = correlation["timeline_summary"].get("attack_stages", [])
    confirmed = sum(1 for f in findings if f.finding_class.value == "confirmed_evidence")
    parts = [
        f"Case {investigation.case_id} ('{investigation.title}') was assessed at "
        f"{str(assessment['severity']).upper()} severity with "
        f"{assessment['confidence']} confidence.",
        f"{len(evidence_items)} evidence item(s) were analysed, producing "
        f"{len(findings)} finding(s), of which {confirmed} are supported directly by the "
        "evidence.",
    ]
    if stages:
        parts.append("Observed activity spans: " + ", ".join(stages).replace("_", " ") + ".")
    if investigation.is_synthetic or any(e.is_synthetic for e in evidence_items):
        parts.append(
            "This case contains synthetic demonstration evidence and does not describe a "
            "real incident."
        )
    return " ".join(parts)


def _limitations(payload: Dict[str, Any]) -> List[str]:
    """Collect the honest limitations of this report."""
    limitations: List[str] = list(payload["severity_assessment"].get("limitations", []))
    limitations.extend(gap["note"] for gap in payload["evidence_gaps"])

    unparsed = [e for e in payload["evidence_inventory"]
                if e["status"] in {"parse_failed", "unsupported"}]
    if unparsed:
        limitations.append(
            f"{len(unparsed)} evidence item(s) could not be parsed: "
            + ", ".join(f"{e['evidence_id']} ({e['parse_error'] or 'reason not recorded'})"
                        for e in unparsed[:5])
        )

    uncertain = payload["timeline_summary"].get("events_with_uncertain_timestamp", 0)
    if uncertain:
        limitations.append(
            f"{uncertain} timeline event(s) have an uncertain timestamp, usually because "
            "the source format omits the year or timezone. Their ordering relative to "
            "other events cannot be guaranteed."
        )
    if not any(e["type"] == "memory_image" for e in payload["evidence_inventory"]):
        limitations.append(
            "No memory image was supplied, so in-memory activity such as credential theft "
            "or injected code could not be assessed."
        )
    if not any(e["type"] == "network_capture" for e in payload["evidence_inventory"]):
        limitations.append(
            "No network capture was supplied, so data volumes and destinations could not "
            "be confirmed."
        )
    if payload["report"]["contains_synthetic_evidence"]:
        limitations.append(
            "This case contains synthetic demonstration evidence; its findings exist to "
            "demonstrate the platform and must not be used for operational decisions."
        )
    limitations.append(
        "Findings describe what the supplied evidence shows. Absence of evidence for an "
        "activity is not evidence that the activity did not occur."
    )
    if payload.get("ai_investigation"):
        limitations.append(
            f"The investigation narrative was produced by the "
            f"'{payload['ai_investigation']['engine']}' engine. Statements labelled "
            "HYPOTHESIS are proposed explanations, not established fact."
        )
    return list(dict.fromkeys(limitations))[:16]


def _conclusion(payload: Dict[str, Any]) -> str:
    """Closing paragraph summarising the assessment and next step."""
    assessment = payload["severity_assessment"]
    severity = str(assessment["severity"]).upper()
    confidence = assessment["confidence"]
    findings = payload["statistics"]["finding_count"]
    techniques = payload["statistics"]["technique_count"]

    if findings == 0:
        return (
            "No findings were produced from the evidence supplied. This does not establish "
            "that no incident occurred; it establishes only that the evidence analysed so "
            "far contains no indicators the configured detections recognise. Confirm which "
            "systems and date ranges the evidence covers before closing the case."
        )
    return (
        f"The evidence supports an overall assessment of {severity} severity with "
        f"{confidence} confidence, based on {findings} finding(s) and {techniques} mapped "
        f"ATT&CK technique(s). The recommended actions listed above require human approval "
        "before execution; no containment or remediation has been performed by this "
        "platform. The limitations section states what this report cannot establish, and "
        "the chain-of-custody record documents every action taken on the evidence."
    )
