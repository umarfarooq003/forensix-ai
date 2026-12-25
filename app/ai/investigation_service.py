"""AI investigation service.

Builds the agent state from stored case data, runs the agent graph and persists
the result.  The database is the single source of truth: agents only ever see
findings that a deterministic module produced.
"""
from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.ai.graph import answer_question as graph_answer_question
from app.ai.graph import run_investigation
from app.core.analysis_service import case_timeline_entries, correlate_case
from app.core.timeline_engine import summarise_timeline
from app.database import repository as repo
from app.database.models import AIInvestigation, Investigation
from app.utils.logging import get_logger

logger = get_logger(__name__)


def build_state(session: Session, investigation: Investigation) -> Dict[str, Any]:
    """Assemble everything the agents need from the database."""
    evidence_items = repo.list_evidence(session, investigation.id)
    findings = repo.list_findings(session, investigation.id)
    iocs = repo.list_iocs(session, investigation.id)
    mappings = repo.list_mitre_mappings(session, investigation.id)
    alerts = repo.list_alerts(session, investigation.id)
    timeline = case_timeline_entries(session, investigation)

    def _category(finding) -> str:
        if not finding.extra_json:
            return "informational"
        try:
            return json.loads(finding.extra_json).get("indicator_category", "informational")
        except json.JSONDecodeError:
            return "informational"

    state: Dict[str, Any] = {
        "case": {
            "case_id": investigation.case_id,
            "title": investigation.title,
            "description": investigation.description,
            "category": investigation.category,
            "priority": investigation.priority.value,
            "status": investigation.status.value,
            "analyst": investigation.analyst,
            "is_synthetic": investigation.is_synthetic,
        },
        "evidence_count": len(evidence_items),
        "evidence": [
            {
                "evidence_id": e.evidence_id,
                "original_filename": e.original_filename,
                "evidence_type": e.evidence_type,
                "file_size": e.file_size,
                "mime_type": e.mime_type,
                "status": e.status.value,
                "parse_error": e.parse_error,
                "is_synthetic": e.is_synthetic,
                "sha256": e.sha256,
            }
            for e in evidence_items
        ],
        "findings": [
            {
                "finding_id": f.finding_id,
                "module": f.module,
                "title": f.title,
                "description": f.description,
                "detection_reason": f.detection_reason,
                "severity": f.severity.value,
                "confidence": f.confidence.value,
                "finding_class": f.finding_class.value,
                "risk_score": f.risk_score,
                "indicator_category": _category(f),
                "event_id": f.event_id,
                "username": f.username,
                "hostname": f.hostname,
                "source_ip": f.source_ip,
                "process_name": f.process_name,
                "occurred_at": f.occurred_at.isoformat() if f.occurred_at else None,
            }
            for f in findings
        ],
        "iocs": [
            {
                "ioc_type": i.ioc_type.value,
                "value": i.value,
                "occurrences": i.occurrences,
                "is_public": i.is_public,
                "confidence": i.confidence.value,
                "source_evidence": i.source_evidence,
                "first_seen": i.first_seen.isoformat() if i.first_seen else None,
                "last_seen": i.last_seen.isoformat() if i.last_seen else None,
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
        "alerts": [
            {
                "alert_id": a.alert_id,
                "title": a.title,
                "severity": a.severity.value,
                "confidence": a.confidence.value,
                "risk_score": a.risk_score,
                "rationale": a.rationale,
            }
            for a in alerts
        ],
        "timeline_entries": [entry.as_dict() for entry in timeline],
        "timeline_summary": summarise_timeline(timeline),
    }

    correlation = correlate_case(session, investigation)
    state["case_severity"] = correlation["case_severity"]
    state["correlated_sequences"] = correlation["correlated_sequences"]
    state["evidence_gaps"] = [gap["note"] for gap in correlation["evidence_gaps"]]
    state["recommendations"] = correlation["recommendations"]
    state["alert_objects"] = []
    # The deterministic pipeline screens evidence for instruction-shaped content.
    # Surface that to the agents and the summary even when no LLM is configured.
    state["prompt_injection_detected"] = any(
        f.module == "prompt_injection_screen" for f in findings
    )
    return state


def run_ai_investigation(
    session: Session, investigation: Investigation, actor: str = "analyst"
) -> AIInvestigation:
    """Run the agent graph for a case and store the result."""
    state = build_state(session, investigation)
    run = run_investigation(state)

    record = repo.add_ai_run(
        session,
        investigation_id=investigation.id,
        engine=run.engine,
        model_name=(
            run.agent_results.get("reporting_agent", {}).get("model")
            if run.engine != "rule_based_fallback" else None
        ),
        question=None,
        executive_summary=run.executive_summary,
        agent_output_json=json.dumps(run.agent_results, default=str),
        hypotheses_json=json.dumps(run.hypotheses, default=str),
        recommendations_json=json.dumps(run.recommendations, default=str),
        evidence_refs=json.dumps(run.evidence_refs),
        status="completed" if not run.errors else "completed_with_errors",
        error_message="; ".join(run.errors[:5]) if run.errors else None,
        duration_seconds=run.duration_seconds,
    )
    repo.add_custody_record(
        session, investigation.id, None, "ai_investigation_run", actor=actor,
        details=(
            f"Engine {run.engine} via {run.orchestrator}; "
            f"{len(run.agent_results)} agent(s); "
            f"{len(run.hypotheses)} hypothesis/es"
            + ("; prompt-injection content detected in evidence"
               if run.prompt_injection_detected else "")
        ),
    )
    logger.info("Stored AI run %s for %s", record.run_id, investigation.case_id)
    return record


def ask_question(
    session: Session, investigation: Investigation, question: str,
    actor: str = "analyst", store: bool = True,
) -> Dict[str, Any]:
    """Answer an analyst question about a case."""
    state = build_state(session, investigation)
    answer = graph_answer_question(state, question)
    if store:
        repo.add_ai_run(
            session,
            investigation_id=investigation.id,
            engine=str(answer.get("engine", "rule_based_fallback")),
            model_name=answer.get("model"),
            question=question,
            executive_summary=str(answer.get("answer", ""))[:8000],
            agent_output_json=json.dumps(answer, default=str),
            evidence_refs=json.dumps(answer.get("evidence_refs", [])),
            status="completed",
            duration_seconds=0.0,
        )
    return answer
