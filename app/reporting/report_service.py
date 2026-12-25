"""Report generation service.

Builds the payload, writes the requested format, hashes the output and records
it in the database so the dashboard can offer it for download.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

from app.core.hashing import hash_file
from app.database import repository as repo
from app.database.models import GeneratedReport, Investigation
from app.reporting.csv_report import generate_csv
from app.reporting.json_report import generate_json
from app.reporting.pdf_report import generate_pdf, reportlab_available
from app.reporting.report_data import build_report_payload
from app.utils.logging import get_logger

logger = get_logger(__name__)

SUPPORTED_FORMATS = ("pdf", "json", "csv")


def generate_report(
    session: Session,
    investigation: Investigation,
    report_format: str = "pdf",
    section: str = "findings",
    actor: str = "analyst",
) -> GeneratedReport:
    """Generate a report and register it against the case."""
    fmt = report_format.lower().strip()
    if fmt not in SUPPORTED_FORMATS:
        raise ValueError(
            f"Unsupported report format '{report_format}'. "
            f"Supported: {', '.join(SUPPORTED_FORMATS)}"
        )
    if fmt == "pdf" and not reportlab_available():
        raise RuntimeError(
            "PDF generation needs ReportLab ('pip install reportlab'). "
            "JSON and CSV export are available without it."
        )

    payload = build_report_payload(session, investigation, analyst=actor)

    if fmt == "pdf":
        path = generate_pdf(payload)
    elif fmt == "json":
        path = generate_json(payload)
    else:
        path = generate_csv(payload, section=section)

    hashes = hash_file(path)
    record = repo.add_report(
        session,
        investigation_id=investigation.id,
        report_format=fmt,
        filename=path.name,
        file_path=str(path),
        file_size=hashes.size_bytes,
        sha256=hashes.sha256,
        generated_by=actor,
    )
    repo.add_custody_record(
        session, investigation.id, None, "report_generated", actor=actor,
        details=f"{fmt.upper()} report {record.report_id} written as {path.name} "
                f"({hashes.size_bytes} bytes)",
        hash_at_action=hashes.sha256,
    )
    logger.info("Generated %s report %s for %s", fmt, record.report_id,
                investigation.case_id)
    return record


def report_payload(session: Session, investigation: Investigation) -> Dict[str, Any]:
    """Return the report payload without writing a file (used by the dashboard)."""
    return build_report_payload(session, investigation)
