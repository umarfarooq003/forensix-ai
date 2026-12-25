"""Shared FastAPI dependencies."""
from __future__ import annotations

from typing import Iterator

from fastapi import Depends, HTTPException, Path, status
from sqlalchemy.orm import Session

from app.database import repository as repo
from app.database.models import Evidence, Investigation
from app.database.session import get_session


def db_session() -> Iterator[Session]:
    """Yield a database session for the request."""
    yield from get_session()


def get_case(
    case_id: str = Path(..., min_length=3, max_length=40,
                        description="Public case identifier, e.g. CASE-1A2B3C4D5E6F"),
    session: Session = Depends(db_session),
) -> Investigation:
    """Resolve a case or return 404."""
    investigation = repo.get_investigation(session, case_id)
    if investigation is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation '{case_id}' was not found",
        )
    return investigation


def get_evidence_item(
    evidence_id: str = Path(..., min_length=3, max_length=40,
                            description="Public evidence identifier, e.g. EVD-1A2B3C4D"),
    session: Session = Depends(db_session),
) -> Evidence:
    """Resolve an evidence item or return 404."""
    evidence = repo.get_evidence(session, evidence_id)
    if evidence is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Evidence '{evidence_id}' was not found",
        )
    return evidence
