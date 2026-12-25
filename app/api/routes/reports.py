"""Report generation and download endpoints."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.api.dependencies import db_session, get_case
from app.api.schemas import ReportRequest, ReportResponse
from app.config import settings
from app.database import repository as repo
from app.database.models import Investigation
from app.reporting.csv_report import available_sections
from app.reporting.report_service import generate_report, report_payload
from app.utils.logging import get_logger
from app.utils.validators import ValidationError, resolve_within

logger = get_logger(__name__)

router = APIRouter(prefix="/api", tags=["reports"])

MEDIA_TYPES = {
    "pdf": "application/pdf",
    "json": "application/json",
    "csv": "text/csv",
}


def _to_response(record, case_id: str) -> ReportResponse:
    return ReportResponse(
        report_id=record.report_id, case_id=case_id,
        report_format=record.report_format, filename=record.filename,
        file_size=record.file_size, sha256=record.sha256,
        generated_by=record.generated_by, created_at=record.created_at,
    )


@router.post("/investigations/{case_id}/reports", response_model=ReportResponse,
             status_code=status.HTTP_201_CREATED, summary="Generate a report")
def create_report(
    payload: ReportRequest = ReportRequest(),
    investigation: Investigation = Depends(get_case),
    session: Session = Depends(db_session),
) -> ReportResponse:
    """Generate a PDF, JSON or CSV report for a case."""
    try:
        record = generate_report(
            session, investigation, report_format=payload.report_format,
            section=payload.section, actor=payload.actor,
        )
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                            detail=str(exc)) from exc
    session.commit()
    return _to_response(record, investigation.case_id)


@router.get("/investigations/{case_id}/reports", response_model=List[ReportResponse],
            summary="List generated reports")
def list_reports(
    investigation: Investigation = Depends(get_case),
    session: Session = Depends(db_session),
) -> List[ReportResponse]:
    """List the report artefacts generated for a case."""
    return [_to_response(r, investigation.case_id)
            for r in repo.list_reports(session, investigation.id)]


@router.get("/reports/{report_id}/download", summary="Download a report")
def download_report(report_id: str, session: Session = Depends(db_session)) -> FileResponse:
    """Download a previously generated report file."""
    record = repo.get_report(session, report_id)
    if record is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND,
                            detail=f"Report '{report_id}' was not found")
    try:
        # Reports may only be served from inside the configured reports directory.
        path = resolve_within(settings.reports_dir, Path(record.file_path).name)
    except ValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                            detail=str(exc)) from exc
    if not path.is_file():
        raise HTTPException(
            status_code=status.HTTP_410_GONE,
            detail=f"The file for report '{report_id}' is no longer on disk",
        )
    return FileResponse(
        path=str(path), filename=record.filename,
        media_type=MEDIA_TYPES.get(record.report_format, "application/octet-stream"),
    )


@router.get("/investigations/{case_id}/report-preview", summary="Report payload preview")
def preview_report(
    investigation: Investigation = Depends(get_case),
    session: Session = Depends(db_session),
) -> Dict[str, Any]:
    """Return the full report payload as JSON without writing a file."""
    return report_payload(session, investigation)


@router.get("/reports/csv-sections", summary="CSV export sections")
def csv_sections() -> Dict[str, Any]:
    """List the sections available for CSV export."""
    return {"sections": available_sections()}
