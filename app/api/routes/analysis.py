"""Analysis endpoints: run modules, read findings, IOCs, timeline and MITRE."""
from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.api.dependencies import db_session, get_case, get_evidence_item
from app.api.schemas import (
    AnalysisRequest, AnalysisResponse, FindingResponse, IOCResponse,
    MITREMappingResponse, TimelineEventResponse,
)
from app.core.analysis_service import analyze_case, analyze_evidence, correlate_case
from app.database import repository as repo
from app.database.models import Evidence, Investigation
from app.detection.mitre_mapper import dataset_info
from app.detection.rules_engine import rule_catalog, load_thresholds
from app.forensic_modules.yara_scanner import status as yara_status
from app.utils.logging import get_logger

logger = get_logger(__name__)

router = APIRouter(prefix="/api", tags=["analysis"])


def _category(finding) -> str:
    if not finding.extra_json:
        return "informational"
    try:
        return json.loads(finding.extra_json).get("indicator_category", "informational")
    except json.JSONDecodeError:
        return "informational"


@router.post("/investigations/{case_id}/analyze", response_model=AnalysisResponse,
             summary="Analyse every evidence item in a case")
def run_case_analysis(
    payload: AnalysisRequest = AnalysisRequest(),
    investigation: Investigation = Depends(get_case),
    session: Session = Depends(db_session),
) -> AnalysisResponse:
    """Run all applicable forensic modules over the case's evidence."""
    summary = analyze_case(session, investigation, actor=payload.actor,
                           rebuild_timeline=payload.rebuild_timeline)
    session.commit()
    return AnalysisResponse(
        case_id=summary["case_id"],
        evidence_analysed=summary["evidence_analysed"],
        findings_created=summary["findings_created"],
        iocs_recorded=summary["iocs_recorded"],
        timeline_events=summary["timeline_events"],
        case_severity=summary["correlation"]["case_severity"],
        alerts_total=summary["correlation"]["alerts_total"],
        analysed_at=summary["analysed_at"],
    )


@router.post("/evidence/{evidence_id}/analyze", summary="Analyse one evidence item")
def run_evidence_analysis(
    evidence: Evidence = Depends(get_evidence_item),
    session: Session = Depends(db_session),
    actor: str = Query(default="analyst", max_length=120),
) -> Dict[str, Any]:
    """Run the applicable modules against a single evidence item."""
    report = analyze_evidence(session, evidence.investigation, evidence, actor=actor)
    session.commit()
    return report.as_dict()


@router.post("/investigations/{case_id}/correlate", summary="Re-run case correlation")
def run_correlation(
    investigation: Investigation = Depends(get_case),
    session: Session = Depends(db_session),
) -> Dict[str, Any]:
    """Recompute alerts, case severity and hypotheses from stored findings."""
    result = correlate_case(session, investigation)
    session.commit()
    return result


@router.get("/investigations/{case_id}/findings", response_model=List[FindingResponse],
            summary="List findings")
def list_findings(
    investigation: Investigation = Depends(get_case),
    session: Session = Depends(db_session),
    severity: Optional[str] = Query(
        default=None, pattern="^(informational|low|medium|high|critical)$"),
    module: Optional[str] = Query(default=None, max_length=60),
    limit: int = Query(default=500, ge=1, le=2000),
) -> List[FindingResponse]:
    """List the findings produced for a case."""
    findings = repo.list_findings(session, investigation.id, severity=severity,
                                  module=module, limit=limit)
    return [
        FindingResponse(
            finding_id=f.finding_id, module=f.module, title=f.title,
            description=f.description, detection_reason=f.detection_reason,
            classification=f.finding_class.value, severity=f.severity.value,
            confidence=f.confidence.value, risk_score=round(f.risk_score, 2),
            indicator_category=_category(f),
            evidence_id=f.evidence.evidence_id if f.evidence else None,
            evidence_reference=f.raw_reference, event_id=f.event_id,
            username=f.username, hostname=f.hostname, source_ip=f.source_ip,
            process_name=f.process_name, occurred_at=f.occurred_at,
            timestamp_uncertain=f.timestamp_uncertain,
        )
        for f in findings
    ]


@router.get("/investigations/{case_id}/iocs", response_model=List[IOCResponse],
            summary="List indicators of compromise")
def list_iocs(
    investigation: Investigation = Depends(get_case),
    session: Session = Depends(db_session),
    ioc_type: Optional[str] = Query(default=None, max_length=30),
    public_only: bool = Query(default=False,
                              description="Return only publicly routable indicators"),
) -> List[IOCResponse]:
    """List the indicators extracted from a case's evidence."""
    iocs = repo.list_iocs(session, investigation.id, ioc_type=ioc_type)
    if public_only:
        iocs = [i for i in iocs if i.is_public]
    return [
        IOCResponse(
            ioc_type=i.ioc_type.value, value=i.value, occurrences=i.occurrences,
            confidence=i.confidence.value, is_public=i.is_public,
            source_evidence=i.source_evidence, first_seen=i.first_seen,
            last_seen=i.last_seen, context=i.context,
            enrichment=json.loads(i.enrichment_json) if i.enrichment_json else None,
        )
        for i in iocs
    ]


@router.get("/investigations/{case_id}/timeline",
            response_model=List[TimelineEventResponse], summary="Retrieve the timeline")
def get_timeline(
    investigation: Investigation = Depends(get_case),
    session: Session = Depends(db_session),
    severity: Optional[str] = Query(
        default=None, pattern="^(informational|low|medium|high|critical)$"),
    event_type: Optional[str] = Query(default=None, max_length=60),
    source: Optional[str] = Query(default=None, max_length=120),
) -> List[TimelineEventResponse]:
    """Return the unified, chronologically ordered incident timeline."""
    events = repo.list_timeline(session, investigation.id, severity=severity,
                                event_type=event_type, source=source)
    return [
        TimelineEventResponse(
            occurred_at=e.occurred_at, original_timestamp=e.original_timestamp,
            original_timezone=e.original_timezone,
            timestamp_uncertain=e.timestamp_uncertain, event_type=e.event_type,
            severity=e.severity.value, source=e.source, description=e.description,
            username=e.username, hostname=e.hostname, source_ip=e.source_ip,
            raw_reference=e.raw_reference,
        )
        for e in events
    ]


@router.get("/investigations/{case_id}/mitre",
            response_model=List[MITREMappingResponse], summary="List ATT&CK mappings")
def list_mitre(
    investigation: Investigation = Depends(get_case),
    session: Session = Depends(db_session),
) -> List[MITREMappingResponse]:
    """List the ATT&CK techniques mapped for a case."""
    return [
        MITREMappingResponse(
            technique_id=m.technique_id, technique_name=m.technique_name,
            tactic=m.tactic, confidence=m.confidence.value, rationale=m.rationale,
            supporting_evidence=m.supporting_evidence,
        )
        for m in repo.list_mitre_mappings(session, investigation.id)
    ]


@router.get("/detection/rules", summary="Detection rule catalogue")
def detection_rules() -> Dict[str, Any]:
    """Return the configurable rules and thresholds currently loaded."""
    return {"thresholds": load_thresholds(), "rules": rule_catalog()}


@router.get("/detection/mitre-dataset", summary="Local ATT&CK dataset information")
def mitre_dataset() -> Dict[str, Any]:
    """Describe the local ATT&CK reference dataset."""
    return dataset_info()


@router.get("/detection/yara", summary="YARA module status")
def yara_module_status() -> Dict[str, Any]:
    """Report YARA availability and the loaded rule files."""
    return yara_status()
