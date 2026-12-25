"""Evidence endpoints: upload, listing and integrity verification."""
from __future__ import annotations

from typing import List

from fastapi import (
    APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, status,
)
from sqlalchemy.orm import Session

from app.api.dependencies import db_session, get_case, get_evidence_item
from app.api.schemas import (
    EvidenceResponse, EvidenceUploadResponse, IntegrityResponse,
)
from app.config import settings
from app.core.evidence_manager import register_evidence_bytes, verify_evidence
from app.database import repository as repo
from app.database.models import Evidence, Investigation
from app.utils.logging import get_logger
from app.utils.validators import ValidationError

logger = get_logger(__name__)

router = APIRouter(prefix="/api", tags=["evidence"])


def _to_response(evidence: Evidence) -> EvidenceResponse:
    return EvidenceResponse(
        evidence_id=evidence.evidence_id,
        case_id=evidence.investigation.case_id,
        original_filename=evidence.original_filename,
        stored_filename=evidence.stored_filename,
        evidence_type=evidence.evidence_type,
        mime_type=evidence.mime_type,
        file_size=evidence.file_size,
        sha256=evidence.sha256,
        md5=evidence.md5,
        status=evidence.status.value,
        parse_error=evidence.parse_error,
        source_description=evidence.source_description or "",
        collected_by=evidence.collected_by,
        is_synthetic=evidence.is_synthetic,
        uploaded_at=evidence.uploaded_at,
        analyzed_at=evidence.analyzed_at,
    )


@router.post("/investigations/{case_id}/evidence", response_model=EvidenceUploadResponse,
             status_code=status.HTTP_201_CREATED, summary="Upload evidence")
async def upload_evidence(
    file: UploadFile = File(..., description="Evidence file to register"),
    source_description: str = Form(default=""),
    collected_by: str = Form(default="analyst"),
    is_synthetic: bool = Form(default=False),
    investigation: Investigation = Depends(get_case),
    session: Session = Depends(db_session),
) -> EvidenceUploadResponse:
    """Register an evidence file.

    The upload is stored read-only, hashed at intake and recorded in the chain
    of custody. Identical content already on the case is rejected as a duplicate.
    """
    data = await file.read()
    if len(data) > settings.max_upload_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=(
                f"File exceeds the {settings.max_upload_mb} MB upload limit "
                f"({len(data) / (1024 * 1024):.1f} MB received)"
            ),
        )
    try:
        result = register_evidence_bytes(
            session, investigation, file.filename or "evidence.bin", data,
            source_description=source_description, collected_by=collected_by,
            is_synthetic=is_synthetic,
        )
    except ValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                            detail=str(exc)) from exc
    session.commit()
    return EvidenceUploadResponse(
        created=result.created,
        message=result.message,
        evidence=_to_response(result.evidence) if result.evidence else None,
        extracted_members=result.extracted_members,
        skipped_members=[{"member": name, "reason": reason}
                         for name, reason in result.skipped_members],
    )


@router.get("/investigations/{case_id}/evidence", response_model=List[EvidenceResponse],
            summary="List evidence for a case")
def list_case_evidence(
    investigation: Investigation = Depends(get_case),
    session: Session = Depends(db_session),
    limit: int = Query(default=200, ge=1, le=1000),
) -> List[EvidenceResponse]:
    """List every evidence item registered to a case."""
    return [_to_response(e) for e in repo.list_evidence(session, investigation.id, limit)]


@router.get("/evidence/{evidence_id}", response_model=EvidenceResponse,
            summary="Retrieve one evidence item")
def get_evidence(evidence: Evidence = Depends(get_evidence_item)) -> EvidenceResponse:
    """Fetch evidence metadata by evidence ID."""
    return _to_response(evidence)


@router.post("/evidence/{evidence_id}/verify", response_model=IntegrityResponse,
             summary="Verify evidence integrity")
def verify(
    evidence: Evidence = Depends(get_evidence_item),
    session: Session = Depends(db_session),
    actor: str = Query(default="analyst", max_length=120),
) -> IntegrityResponse:
    """Re-hash the stored evidence and compare it with the intake baseline."""
    result = verify_evidence(session, evidence, actor=actor)
    session.commit()
    return IntegrityResponse(**result)
