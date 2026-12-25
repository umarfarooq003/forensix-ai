"""CSV exports for findings, indicators, timeline and ATT&CK mappings."""
from __future__ import annotations

import csv
import io
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from app.config import settings
from app.utils.logging import get_logger

logger = get_logger(__name__)

SECTION_FIELDS: Dict[str, List[str]] = {
    "findings": [
        "finding_id", "module", "title", "classification", "severity", "confidence",
        "risk_score", "indicator_category", "event_id", "username", "hostname",
        "source_ip", "process_name", "file_path", "evidence_id", "evidence_reference",
        "occurred_at", "timestamp_uncertain", "detection_reason", "description",
    ],
    "iocs": [
        "ioc_type", "value", "occurrences", "confidence", "is_public", "source_evidence",
        "first_seen", "last_seen", "context",
    ],
    "timeline": [
        "occurred_at", "original_timestamp", "original_timezone", "timestamp_uncertain",
        "event_type", "severity", "source", "username", "hostname", "source_ip",
        "description", "raw_reference",
    ],
    "mitre_mappings": [
        "technique_id", "technique_name", "tactic", "confidence", "supporting_evidence",
        "rationale",
    ],
    "evidence_inventory": [
        "evidence_id", "filename", "type", "mime_type", "size_bytes", "status",
        "sha256", "md5", "collected_by", "uploaded_at", "analyzed_at", "is_synthetic",
        "parse_error",
    ],
    "chain_of_custody": [
        "recorded_at", "action", "actor", "evidence_id", "hash_at_action", "details",
    ],
    "alerts": [
        "alert_id", "title", "severity", "confidence", "risk_score", "created_at",
        "rationale",
    ],
}


def render_csv(rows: Sequence[Dict[str, Any]], fields: Sequence[str]) -> str:
    """Render a list of dictionaries as CSV text."""
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=list(fields), extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        writer.writerow({
            field: ("" if row.get(field) is None else
                    str(row.get(field)).replace("\r\n", " ").replace("\n", " "))
            for field in fields
        })
    return buffer.getvalue()


def render_section(payload: Dict[str, Any], section: str) -> str:
    """Render one report section as CSV text."""
    if section not in SECTION_FIELDS:
        raise ValueError(
            f"Unknown CSV section '{section}'. Available: {', '.join(sorted(SECTION_FIELDS))}"
        )
    return render_csv(payload.get(section, []), SECTION_FIELDS[section])


def generate_csv(
    payload: Dict[str, Any], section: str = "findings",
    output_path: Optional[Path] = None,
) -> Path:
    """Write one section to a CSV file."""
    case_id = payload["case"]["case_id"]
    if output_path is None:
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        settings.reports_dir.mkdir(parents=True, exist_ok=True)
        output_path = settings.reports_dir / f"{case_id}_{section}_{stamp}.csv"
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_section(payload, section), encoding="utf-8")
    logger.info("CSV export (%s) written to %s", section, output_path)
    return output_path


def available_sections() -> List[str]:
    """Sections that can be exported as CSV."""
    return sorted(SECTION_FIELDS)
