"""Repository layer - all database access goes through these helpers.

Using the ORM (never string-built SQL) is what keeps the application free of
SQL-injection exposure.
"""
from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Sequence

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database.models import (
    AIInvestigation, Alert, AnalystNote, CaseStatus, ChainOfCustody, Confidence,
    Evidence, EvidenceHash, EvidenceStatus, FindingClass, ForensicFinding,
    GeneratedReport, IOCIndicator, IOCType, Investigation, MITRETechniqueMapping,
    Priority, Severity, TimelineEvent,
)
from app.utils.logging import get_logger
from app.utils.timestamps import utc_now

logger = get_logger(__name__)

SEVERITY_ORDER = {
    Severity.INFORMATIONAL: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


# --------------------------------------------------------------------------
# Investigations
# --------------------------------------------------------------------------
def create_investigation(
    session: Session,
    title: str,
    description: str = "",
    category: str = "unspecified",
    priority: Priority | str = Priority.MEDIUM,
    analyst: str = "unassigned",
    is_synthetic: bool = False,
    case_id: Optional[str] = None,
) -> Investigation:
    """Create a new case and log its creation in the chain of custody."""
    investigation = Investigation(
        title=title.strip(),
        description=description,
        category=category,
        priority=Priority(priority) if not isinstance(priority, Priority) else priority,
        analyst=analyst,
        is_synthetic=is_synthetic,
    )
    if case_id:
        investigation.case_id = case_id
    session.add(investigation)
    session.flush()
    add_custody_record(
        session, investigation.id, None, "case_created",
        actor=analyst, details=f"Case '{title}' created with priority {investigation.priority.value}",
    )
    logger.info("Created investigation %s", investigation.case_id)
    return investigation


def get_investigation(session: Session, case_id: str) -> Optional[Investigation]:
    """Fetch a case by its public case ID."""
    return session.scalar(select(Investigation).where(Investigation.case_id == case_id))


def get_investigation_by_pk(session: Session, pk: int) -> Optional[Investigation]:
    return session.get(Investigation, pk)


def list_investigations(
    session: Session,
    status: Optional[CaseStatus | str] = None,
    search: Optional[str] = None,
    limit: int = 200,
    offset: int = 0,
) -> List[Investigation]:
    """List cases with optional status filter and title/description search."""
    stmt = select(Investigation).order_by(Investigation.created_at.desc())
    if status:
        stmt = stmt.where(Investigation.status == CaseStatus(status))
    if search:
        pattern = f"%{search.strip()}%"
        stmt = stmt.where(
            Investigation.title.ilike(pattern)
            | Investigation.description.ilike(pattern)
            | Investigation.case_id.ilike(pattern)
        )
    return list(session.scalars(stmt.offset(offset).limit(limit)))


def update_investigation(
    session: Session, case_id: str, **fields: Any
) -> Optional[Investigation]:
    """Update mutable case fields.  Unknown fields are ignored."""
    investigation = get_investigation(session, case_id)
    if investigation is None:
        return None
    allowed = {"title", "description", "category", "priority", "status", "analyst"}
    changed: List[str] = []
    for key, value in fields.items():
        if key not in allowed or value is None:
            continue
        if key == "priority":
            value = Priority(value)
        if key == "status":
            value = CaseStatus(value)
            investigation.closed_at = utc_now() if value == CaseStatus.CLOSED else None
        setattr(investigation, key, value)
        changed.append(key)
    if changed:
        investigation.updated_at = utc_now()
        add_custody_record(
            session, investigation.id, None, "case_updated",
            actor=investigation.analyst, details=f"Updated fields: {', '.join(changed)}",
        )
    return investigation


# --------------------------------------------------------------------------
# Evidence
# --------------------------------------------------------------------------
def add_evidence(session: Session, investigation: Investigation, **fields: Any) -> Evidence:
    """Register an evidence record (file must already be stored read-only)."""
    evidence = Evidence(investigation_id=investigation.id, **fields)
    session.add(evidence)
    session.flush()
    return evidence


def get_evidence(session: Session, evidence_id: str) -> Optional[Evidence]:
    return session.scalar(select(Evidence).where(Evidence.evidence_id == evidence_id))


def find_evidence_by_hash(
    session: Session, investigation_id: int, sha256: str
) -> Optional[Evidence]:
    """Duplicate detection: same content already registered on this case."""
    return session.scalar(
        select(Evidence).where(
            Evidence.investigation_id == investigation_id, Evidence.sha256 == sha256
        )
    )


def list_evidence(
    session: Session, investigation_id: Optional[int] = None, limit: int = 500
) -> List[Evidence]:
    stmt = select(Evidence).order_by(Evidence.uploaded_at.desc())
    if investigation_id is not None:
        stmt = stmt.where(Evidence.investigation_id == investigation_id)
    return list(session.scalars(stmt.limit(limit)))


def record_hash(
    session: Session,
    evidence: Evidence,
    algorithm: str,
    hash_value: str,
    stage: str,
    matches_baseline: Optional[bool] = None,
) -> EvidenceHash:
    """Append a hash observation for an evidence item."""
    record = EvidenceHash(
        evidence_id=evidence.id, algorithm=algorithm, hash_value=hash_value,
        stage=stage, matches_baseline=matches_baseline,
    )
    session.add(record)
    session.flush()
    return record


def add_custody_record(
    session: Session,
    investigation_id: int,
    evidence_id: Optional[int],
    action: str,
    actor: str = "system",
    details: str = "",
    hash_at_action: Optional[str] = None,
) -> ChainOfCustody:
    """Append an entry to the chain-of-custody log."""
    record = ChainOfCustody(
        investigation_id=investigation_id, evidence_id=evidence_id, action=action,
        actor=actor, details=details, hash_at_action=hash_at_action,
    )
    session.add(record)
    session.flush()
    return record


def list_custody(session: Session, investigation_id: int) -> List[ChainOfCustody]:
    return list(session.scalars(
        select(ChainOfCustody)
        .where(ChainOfCustody.investigation_id == investigation_id)
        .order_by(ChainOfCustody.recorded_at.asc())
    ))


def mark_evidence_status(
    session: Session, evidence: Evidence, status: EvidenceStatus, error: Optional[str] = None
) -> Evidence:
    evidence.status = status
    evidence.parse_error = error
    if status == EvidenceStatus.ANALYZED:
        evidence.analyzed_at = utc_now()
    session.flush()
    return evidence


# --------------------------------------------------------------------------
# Findings / alerts / MITRE
# --------------------------------------------------------------------------
def add_finding(
    session: Session,
    investigation_id: int,
    evidence_id: Optional[int],
    title: str,
    module: str,
    description: str = "",
    detection_reason: str = "",
    finding_class: FindingClass = FindingClass.SUSPICIOUS_INDICATOR,
    severity: Severity = Severity.INFORMATIONAL,
    confidence: Confidence = Confidence.LOW,
    risk_score: float = 0.0,
    extra: Optional[Dict[str, Any]] = None,
    **context: Any,
) -> ForensicFinding:
    """Persist a finding with its detection reason and evidence reference."""
    allowed_context = {
        "event_id", "username", "hostname", "source_ip", "process_name",
        "file_path", "raw_reference", "occurred_at", "timestamp_uncertain",
    }
    payload = {k: v for k, v in context.items() if k in allowed_context}
    finding = ForensicFinding(
        investigation_id=investigation_id,
        evidence_id=evidence_id,
        title=title[:255],
        module=module,
        description=description,
        detection_reason=detection_reason,
        finding_class=finding_class,
        severity=severity,
        confidence=confidence,
        risk_score=risk_score,
        extra_json=json.dumps(extra, default=str) if extra else None,
        **payload,
    )
    session.add(finding)
    session.flush()
    return finding


def list_findings(
    session: Session,
    investigation_id: int,
    severity: Optional[Severity | str] = None,
    module: Optional[str] = None,
    limit: int = 1000,
) -> List[ForensicFinding]:
    stmt = (
        select(ForensicFinding)
        .where(ForensicFinding.investigation_id == investigation_id)
        .order_by(ForensicFinding.risk_score.desc(), ForensicFinding.created_at.asc())
    )
    if severity:
        stmt = stmt.where(ForensicFinding.severity == Severity(severity))
    if module:
        stmt = stmt.where(ForensicFinding.module == module)
    return list(session.scalars(stmt.limit(limit)))


def add_alert(
    session: Session,
    investigation_id: int,
    title: str,
    description: str,
    severity: Severity,
    confidence: Confidence,
    risk_score: float,
    rationale: str,
    related_finding_ids: Sequence[str] = (),
    dedup_key: Optional[str] = None,
) -> Optional[Alert]:
    """Create an alert unless an identical ``dedup_key`` already exists."""
    if dedup_key:
        existing = session.scalar(
            select(Alert).where(
                Alert.investigation_id == investigation_id, Alert.dedup_key == dedup_key
            )
        )
        if existing is not None:
            return None
    alert = Alert(
        investigation_id=investigation_id, title=title[:255], description=description,
        severity=severity, confidence=confidence, risk_score=risk_score,
        rationale=rationale, dedup_key=dedup_key,
        related_finding_ids=json.dumps(list(related_finding_ids)),
    )
    session.add(alert)
    session.flush()
    return alert


def list_alerts(
    session: Session, investigation_id: Optional[int] = None, limit: int = 200
) -> List[Alert]:
    stmt = select(Alert).order_by(Alert.risk_score.desc(), Alert.created_at.desc())
    if investigation_id is not None:
        stmt = stmt.where(Alert.investigation_id == investigation_id)
    return list(session.scalars(stmt.limit(limit)))


def add_mitre_mapping(
    session: Session,
    investigation_id: int,
    finding_id: Optional[int],
    technique_id: str,
    technique_name: str,
    tactic: str,
    rationale: str,
    confidence: Confidence,
    supporting_evidence: str = "",
) -> MITRETechniqueMapping:
    mapping = MITRETechniqueMapping(
        investigation_id=investigation_id, finding_id=finding_id,
        technique_id=technique_id, technique_name=technique_name, tactic=tactic,
        rationale=rationale, confidence=confidence,
        supporting_evidence=supporting_evidence,
    )
    session.add(mapping)
    session.flush()
    return mapping


def list_mitre_mappings(session: Session, investigation_id: int) -> List[MITRETechniqueMapping]:
    return list(session.scalars(
        select(MITRETechniqueMapping)
        .where(MITRETechniqueMapping.investigation_id == investigation_id)
        .order_by(MITRETechniqueMapping.technique_id.asc())
    ))


# --------------------------------------------------------------------------
# IOCs
# --------------------------------------------------------------------------
def upsert_ioc(
    session: Session,
    investigation_id: int,
    ioc_type: IOCType,
    value: str,
    evidence_id: Optional[int] = None,
    source_evidence: Optional[str] = None,
    observed_at: Optional[datetime] = None,
    occurrences: int = 1,
    confidence: Confidence = Confidence.MEDIUM,
    is_public: bool = True,
    context: Optional[str] = None,
) -> IOCIndicator:
    """Insert an IOC or merge it into the existing record for this case."""
    existing = session.scalar(
        select(IOCIndicator).where(
            IOCIndicator.investigation_id == investigation_id,
            IOCIndicator.ioc_type == ioc_type,
            IOCIndicator.value == value,
        )
    )
    if existing is not None:
        existing.occurrences += occurrences
        if observed_at:
            if existing.first_seen is None or observed_at < existing.first_seen:
                existing.first_seen = observed_at
            if existing.last_seen is None or observed_at > existing.last_seen:
                existing.last_seen = observed_at
        session.flush()
        return existing

    ioc = IOCIndicator(
        investigation_id=investigation_id, evidence_id=evidence_id, ioc_type=ioc_type,
        value=value[:600], source_evidence=source_evidence, occurrences=occurrences,
        first_seen=observed_at, last_seen=observed_at, confidence=confidence,
        is_public=is_public, context=context,
    )
    session.add(ioc)
    session.flush()
    return ioc


def list_iocs(
    session: Session,
    investigation_id: int,
    ioc_type: Optional[IOCType | str] = None,
    limit: int = 2000,
) -> List[IOCIndicator]:
    stmt = (
        select(IOCIndicator)
        .where(IOCIndicator.investigation_id == investigation_id)
        .order_by(IOCIndicator.occurrences.desc(), IOCIndicator.value.asc())
    )
    if ioc_type:
        stmt = stmt.where(IOCIndicator.ioc_type == IOCType(ioc_type))
    return list(session.scalars(stmt.limit(limit)))


def save_ioc_enrichment(
    session: Session, ioc: IOCIndicator, enrichment: Dict[str, Any]
) -> IOCIndicator:
    ioc.enrichment_json = json.dumps(enrichment, default=str)
    ioc.enriched_at = utc_now()
    session.flush()
    return ioc


# --------------------------------------------------------------------------
# Timeline
# --------------------------------------------------------------------------
def add_timeline_event(session: Session, investigation_id: int, **fields: Any) -> TimelineEvent:
    event = TimelineEvent(investigation_id=investigation_id, **fields)
    session.add(event)
    session.flush()
    return event


def list_timeline(
    session: Session,
    investigation_id: int,
    severity: Optional[Severity | str] = None,
    event_type: Optional[str] = None,
    source: Optional[str] = None,
    limit: int = 5000,
) -> List[TimelineEvent]:
    """Return timeline events ordered chronologically (unknown times last)."""
    stmt = select(TimelineEvent).where(TimelineEvent.investigation_id == investigation_id)
    if severity:
        stmt = stmt.where(TimelineEvent.severity == Severity(severity))
    if event_type:
        stmt = stmt.where(TimelineEvent.event_type == event_type)
    if source:
        stmt = stmt.where(TimelineEvent.source == source)
    events = list(session.scalars(stmt.limit(limit)))
    return sorted(
        events,
        key=lambda e: (e.occurred_at is None, e.occurred_at or utc_now()),
    )


def clear_timeline(session: Session, investigation_id: int) -> int:
    """Delete timeline events for a case before rebuilding it."""
    events = list(session.scalars(
        select(TimelineEvent).where(TimelineEvent.investigation_id == investigation_id)
    ))
    for event in events:
        session.delete(event)
    session.flush()
    return len(events)


# --------------------------------------------------------------------------
# AI runs / notes / reports
# --------------------------------------------------------------------------
def add_ai_run(session: Session, investigation_id: int, **fields: Any) -> AIInvestigation:
    run = AIInvestigation(investigation_id=investigation_id, **fields)
    session.add(run)
    session.flush()
    return run


def list_ai_runs(session: Session, investigation_id: int, limit: int = 50) -> List[AIInvestigation]:
    return list(session.scalars(
        select(AIInvestigation)
        .where(AIInvestigation.investigation_id == investigation_id)
        .order_by(AIInvestigation.created_at.desc())
        .limit(limit)
    ))


def add_note(session: Session, investigation_id: int, content: str,
             author: str = "analyst") -> AnalystNote:
    note = AnalystNote(investigation_id=investigation_id, content=content, author=author)
    session.add(note)
    session.flush()
    return note


def list_notes(session: Session, investigation_id: int) -> List[AnalystNote]:
    return list(session.scalars(
        select(AnalystNote)
        .where(AnalystNote.investigation_id == investigation_id)
        .order_by(AnalystNote.created_at.desc())
    ))


def add_report(session: Session, investigation_id: int, **fields: Any) -> GeneratedReport:
    report = GeneratedReport(investigation_id=investigation_id, **fields)
    session.add(report)
    session.flush()
    return report


def get_report(session: Session, report_id: str) -> Optional[GeneratedReport]:
    return session.scalar(select(GeneratedReport).where(GeneratedReport.report_id == report_id))


def list_reports(
    session: Session, investigation_id: Optional[int] = None, limit: int = 200
) -> List[GeneratedReport]:
    stmt = select(GeneratedReport).order_by(GeneratedReport.created_at.desc())
    if investigation_id is not None:
        stmt = stmt.where(GeneratedReport.investigation_id == investigation_id)
    return list(session.scalars(stmt.limit(limit)))


# --------------------------------------------------------------------------
# Dashboard statistics
# --------------------------------------------------------------------------
def dashboard_stats(session: Session) -> Dict[str, Any]:
    """Aggregate counters for the home dashboard."""
    def _count(model, *conditions) -> int:
        stmt = select(func.count()).select_from(model)
        for condition in conditions:
            stmt = stmt.where(condition)
        return int(session.scalar(stmt) or 0)

    return {
        "total_investigations": _count(Investigation),
        "open_cases": _count(
            Investigation,
            Investigation.status.in_([CaseStatus.OPEN, CaseStatus.IN_PROGRESS,
                                      CaseStatus.REOPENED, CaseStatus.PENDING_REVIEW]),
        ),
        "closed_cases": _count(Investigation, Investigation.status == CaseStatus.CLOSED),
        "total_evidence": _count(Evidence),
        "total_findings": _count(ForensicFinding),
        "total_iocs": _count(IOCIndicator),
        "total_timeline_events": _count(TimelineEvent),
        "total_reports": _count(GeneratedReport),
        "critical_alerts": _count(Alert, Alert.severity == Severity.CRITICAL),
        "high_alerts": _count(Alert, Alert.severity == Severity.HIGH),
        "total_alerts": _count(Alert),
    }


def recent_investigations(session: Session, limit: int = 5) -> List[Investigation]:
    return list(session.scalars(
        select(Investigation).order_by(Investigation.created_at.desc()).limit(limit)
    ))


def recent_findings(session: Session, limit: int = 10) -> List[ForensicFinding]:
    return list(session.scalars(
        select(ForensicFinding).order_by(ForensicFinding.created_at.desc()).limit(limit)
    ))


def severity_breakdown(session: Session, investigation_id: Optional[int] = None) -> Dict[str, int]:
    """Count findings per severity level."""
    stmt = select(ForensicFinding.severity, func.count()).group_by(ForensicFinding.severity)
    if investigation_id is not None:
        stmt = stmt.where(ForensicFinding.investigation_id == investigation_id)
    counts = {level.value: 0 for level in Severity}
    for severity, count in session.execute(stmt):
        counts[severity.value] = int(count)
    return counts
