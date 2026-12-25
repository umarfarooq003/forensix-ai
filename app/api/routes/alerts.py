"""Alert and dashboard-statistics endpoints."""
from __future__ import annotations

from typing import Any, Dict, List

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.dependencies import db_session, get_case
from app.api.schemas import AlertResponse
from app.database import repository as repo
from app.database.models import Investigation

router = APIRouter(prefix="/api", tags=["alerts"])


@router.get("/investigations/{case_id}/alerts", response_model=List[AlertResponse],
            summary="List alerts for a case")
def list_case_alerts(
    investigation: Investigation = Depends(get_case),
    session: Session = Depends(db_session),
) -> List[AlertResponse]:
    """List the correlated alerts raised for a case."""
    return [
        AlertResponse(
            alert_id=a.alert_id, title=a.title, description=a.description,
            severity=a.severity.value, confidence=a.confidence.value,
            risk_score=round(a.risk_score, 2), rationale=a.rationale,
            created_at=a.created_at,
        )
        for a in repo.list_alerts(session, investigation.id)
    ]


@router.get("/alerts", response_model=List[AlertResponse], summary="List all alerts")
def list_all_alerts(
    session: Session = Depends(db_session),
    limit: int = Query(default=100, ge=1, le=500),
) -> List[AlertResponse]:
    """List alerts across every case, highest risk first."""
    return [
        AlertResponse(
            alert_id=a.alert_id, title=a.title, description=a.description,
            severity=a.severity.value, confidence=a.confidence.value,
            risk_score=round(a.risk_score, 2), rationale=a.rationale,
            created_at=a.created_at,
        )
        for a in repo.list_alerts(session, limit=limit)
    ]


@router.get("/stats", summary="Dashboard statistics")
def dashboard_stats(session: Session = Depends(db_session)) -> Dict[str, Any]:
    """Aggregate counters and recent activity for the home dashboard."""
    stats = repo.dashboard_stats(session)
    stats["severity_breakdown"] = repo.severity_breakdown(session)
    stats["recent_investigations"] = [
        {
            "case_id": c.case_id, "title": c.title, "status": c.status.value,
            "priority": c.priority.value, "created_at": c.created_at.isoformat(),
            "is_synthetic": c.is_synthetic,
        }
        for c in repo.recent_investigations(session)
    ]
    stats["recent_findings"] = [
        {
            "finding_id": f.finding_id, "title": f.title, "severity": f.severity.value,
            "module": f.module, "created_at": f.created_at.isoformat(),
            "case_id": f.investigation.case_id,
        }
        for f in repo.recent_findings(session)
    ]
    return stats
