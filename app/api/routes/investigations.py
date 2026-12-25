"""Investigation (case) endpoints."""
from __future__ import annotations

from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.api.dependencies import db_session, get_case
from app.api.schemas import (
    InvestigationCreate, InvestigationResponse, InvestigationUpdate, NoteCreate,
)
from app.database import repository as repo
from app.database.models import Investigation
from app.utils.logging import get_logger

logger = get_logger(__name__)

router = APIRouter(prefix="/api/investigations", tags=["investigations"])


def _to_response(session: Session, investigation: Investigation) -> InvestigationResponse:
    return InvestigationResponse(
        case_id=investigation.case_id,
        title=investigation.title,
        description=investigation.description or "",
        category=investigation.category,
        priority=investigation.priority.value,
        status=investigation.status.value,
        analyst=investigation.analyst,
        is_synthetic=investigation.is_synthetic,
        created_at=investigation.created_at,
        updated_at=investigation.updated_at,
        closed_at=investigation.closed_at,
        evidence_count=len(repo.list_evidence(session, investigation.id)),
        finding_count=len(repo.list_findings(session, investigation.id)),
    )


@router.post("", response_model=InvestigationResponse,
             status_code=status.HTTP_201_CREATED, summary="Create an investigation")
def create_investigation(
    payload: InvestigationCreate, session: Session = Depends(db_session)
) -> InvestigationResponse:
    """Open a new forensic case."""
    investigation = repo.create_investigation(
        session, title=payload.title, description=payload.description,
        category=payload.category, priority=payload.priority, analyst=payload.analyst,
        is_synthetic=payload.is_synthetic,
    )
    session.commit()
    return _to_response(session, investigation)


@router.get("", response_model=List[InvestigationResponse],
            summary="List investigations")
def list_investigations(
    session: Session = Depends(db_session),
    status_filter: Optional[str] = Query(
        default=None, alias="status",
        pattern="^(open|in_progress|pending_review|closed|reopened)$"),
    search: Optional[str] = Query(default=None, max_length=120),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> List[InvestigationResponse]:
    """List cases, optionally filtered by status or a search term."""
    cases = repo.list_investigations(session, status=status_filter, search=search,
                                     limit=limit, offset=offset)
    return [_to_response(session, case) for case in cases]


@router.get("/{case_id}", response_model=InvestigationResponse,
            summary="Retrieve one investigation")
def get_investigation(
    investigation: Investigation = Depends(get_case),
    session: Session = Depends(db_session),
) -> InvestigationResponse:
    """Fetch a single case by its case ID."""
    return _to_response(session, investigation)


@router.patch("/{case_id}", response_model=InvestigationResponse,
              summary="Update an investigation")
def update_investigation(
    payload: InvestigationUpdate,
    investigation: Investigation = Depends(get_case),
    session: Session = Depends(db_session),
) -> InvestigationResponse:
    """Update case metadata or status."""
    updated = repo.update_investigation(
        session, investigation.case_id, **payload.model_dump(exclude_none=True)
    )
    if updated is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND,
                            detail="Investigation not found")
    session.commit()
    return _to_response(session, updated)


@router.get("/{case_id}/custody", summary="Chain-of-custody record")
def get_custody(
    investigation: Investigation = Depends(get_case),
    session: Session = Depends(db_session),
) -> List[dict]:
    """Return the append-only custody log for a case."""
    return [
        {
            "recorded_at": record.recorded_at.isoformat(),
            "action": record.action,
            "actor": record.actor,
            "evidence_id": record.evidence.evidence_id if record.evidence else None,
            "details": record.details,
            "hash_at_action": record.hash_at_action,
        }
        for record in repo.list_custody(session, investigation.id)
    ]


@router.post("/{case_id}/notes", status_code=status.HTTP_201_CREATED,
             summary="Add an analyst note")
def add_note(
    payload: NoteCreate,
    investigation: Investigation = Depends(get_case),
    session: Session = Depends(db_session),
) -> dict:
    """Attach a free-text note to a case."""
    note = repo.add_note(session, investigation.id, payload.content, payload.author)
    session.commit()
    return {"created_at": note.created_at.isoformat(), "author": note.author,
            "content": note.content}


@router.get("/{case_id}/notes", summary="List analyst notes")
def list_notes(
    investigation: Investigation = Depends(get_case),
    session: Session = Depends(db_session),
) -> List[dict]:
    """List the notes recorded against a case."""
    return [
        {"created_at": n.created_at.isoformat(), "author": n.author, "content": n.content}
        for n in repo.list_notes(session, investigation.id)
    ]
