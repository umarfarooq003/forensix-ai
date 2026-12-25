"""Tests for report payload assembly and the PDF, JSON and CSV writers."""
from __future__ import annotations

import csv
import io
import json
from pathlib import Path

import pytest

from app.core.analysis_service import analyze_case
from app.core.hashing import hash_file
from app.database import repository as repo
from app.reporting.csv_report import available_sections, generate_csv, render_section
from app.reporting.json_report import generate_json, render_json
from app.reporting.pdf_report import generate_pdf, reportlab_available
from app.reporting.report_data import build_report_payload
from app.reporting.report_service import generate_report


@pytest.fixture
def analysed_case(session, investigation, linux_evidence, windows_evidence):
    """A case with evidence analysed and correlated."""
    analyze_case(session, investigation, actor="pytest")
    session.commit()
    return investigation


# -------------------------------------------------------------------- payload
def test_report_payload_contains_every_section(session, analysed_case):
    """The payload carries all the sections the report template needs."""
    payload = build_report_payload(session, analysed_case)
    for section in (
        "report", "case", "executive_summary", "scope", "evidence_inventory",
        "integrity", "chain_of_custody", "methodology", "findings", "alerts",
        "iocs", "mitre_mappings", "timeline", "timeline_summary",
        "severity_assessment", "hypotheses", "recommendations", "limitations",
        "conclusion", "statistics",
    ):
        assert section in payload, f"missing report section: {section}"


def test_report_payload_flags_synthetic_evidence(session, analysed_case):
    """Synthetic cases are marked so the report can warn the reader."""
    payload = build_report_payload(session, analysed_case)
    assert payload["report"]["contains_synthetic_evidence"] is True
    assert any("synthetic" in limit.lower() for limit in payload["limitations"])


def test_report_payload_states_limitations(session, analysed_case):
    """Missing evidence types are stated as limitations, not glossed over."""
    payload = build_report_payload(session, analysed_case)
    joined = " ".join(payload["limitations"]).lower()
    assert "memory image" in joined
    assert "network capture" in joined
    assert "absence of evidence" in joined


def test_report_integrity_section_has_both_hashes(session, analysed_case):
    """Each evidence item lists SHA-256 and MD5 with the verification log."""
    payload = build_report_payload(session, analysed_case)
    entries = payload["integrity"]["hashes"]
    assert entries
    for entry in entries:
        assert len(entry["sha256"]) == 64
        assert len(entry["md5"]) == 32
        assert entry["verifications"]
    assert "not used to prove integrity" in payload["integrity"]["note"]


def test_findings_in_report_keep_their_reasons(session, analysed_case):
    """Every finding in the report explains why it was raised."""
    payload = build_report_payload(session, analysed_case)
    assert payload["findings"]
    for finding in payload["findings"]:
        assert finding["detection_reason"]
        assert finding["classification"] in {
            "confirmed_evidence", "suspicious_indicator", "hypothesis"}


def test_empty_case_conclusion_is_honest(session, investigation):
    """A case with no findings says so instead of implying safety."""
    payload = build_report_payload(session, investigation)
    assert "No findings were produced" in payload["conclusion"]
    assert "does not establish" in payload["conclusion"]


# ------------------------------------------------------------------------ PDF
@pytest.mark.optional_dep
def test_pdf_report_is_generated(session, analysed_case, tmp_path):
    """A valid, non-trivial PDF file is produced."""
    if not reportlab_available():
        pytest.skip("reportlab is not installed")
    payload = build_report_payload(session, analysed_case)
    output = generate_pdf(payload, tmp_path / "report.pdf")
    assert output.exists()
    data = output.read_bytes()
    assert data.startswith(b"%PDF-")
    assert len(data) > 15_000
    assert data.count(b"/Type /Page") >= 4


# ----------------------------------------------------------------------- JSON
def test_json_report_round_trips(session, analysed_case, tmp_path):
    """The JSON export parses back into the same structure."""
    payload = build_report_payload(session, analysed_case)
    output = generate_json(payload, tmp_path / "report.json")
    reloaded = json.loads(output.read_text())
    assert reloaded["case"]["case_id"] == analysed_case.case_id
    assert reloaded["statistics"]["finding_count"] == payload["statistics"]["finding_count"]


def test_render_json_is_serialisable(session, analysed_case):
    """Datetimes and enums serialise without raising."""
    payload = build_report_payload(session, analysed_case)
    assert json.loads(render_json(payload))["case"]["case_id"]


# ------------------------------------------------------------------------ CSV
def test_csv_sections_are_exportable(session, analysed_case):
    """Every advertised CSV section renders with a header row."""
    payload = build_report_payload(session, analysed_case)
    for section in available_sections():
        text = render_section(payload, section)
        rows = list(csv.reader(io.StringIO(text)))
        assert rows and rows[0], f"section {section} produced no header"


def test_csv_findings_export_has_expected_columns(session, analysed_case, tmp_path):
    """The findings export keeps the reason and classification columns."""
    payload = build_report_payload(session, analysed_case)
    output = generate_csv(payload, "findings", tmp_path / "findings.csv")
    rows = list(csv.DictReader(io.StringIO(output.read_text())))
    assert rows
    assert "detection_reason" in rows[0]
    assert "classification" in rows[0]


def test_unknown_csv_section_raises(session, analysed_case):
    """Asking for an unknown section fails with a helpful message."""
    payload = build_report_payload(session, analysed_case)
    with pytest.raises(ValueError) as error:
        render_section(payload, "not_a_section")
    assert "Available" in str(error.value)


# --------------------------------------------------------------------- service
@pytest.mark.parametrize("report_format", ["json", "csv"])
def test_report_service_registers_artefact(session, analysed_case, report_format):
    """Generated reports are hashed and recorded against the case."""
    record = generate_report(session, analysed_case, report_format, actor="pytest")
    session.commit()
    path = Path(record.file_path)
    assert path.exists()
    assert record.sha256 == hash_file(path).sha256
    assert record.file_size == path.stat().st_size

    stored = repo.list_reports(session, analysed_case.id)
    assert any(r.report_id == record.report_id for r in stored)

    custody = repo.list_custody(session, analysed_case.id)
    assert any(r.action == "report_generated" for r in custody)


@pytest.mark.optional_dep
def test_report_service_generates_pdf(session, analysed_case):
    """The service produces a PDF when ReportLab is available."""
    if not reportlab_available():
        pytest.skip("reportlab is not installed")
    record = generate_report(session, analysed_case, "pdf", actor="pytest")
    session.commit()
    assert record.report_format == "pdf"
    assert Path(record.file_path).read_bytes().startswith(b"%PDF-")


def test_report_service_rejects_unknown_format(session, analysed_case):
    """An unsupported format is refused with a clear error."""
    with pytest.raises(ValueError):
        generate_report(session, analysed_case, "docx")


def test_report_download_endpoint(api_client):
    """A generated report can be downloaded through the API."""
    case_id = api_client.post("/api/investigations", json={
        "title": "Report download test", "analyst": "pytest"}).json()["case_id"]
    from tests.conftest import SAMPLE_AUTH_LOG

    api_client.post(f"/api/investigations/{case_id}/evidence",
                    files={"file": ("auth.log", SAMPLE_AUTH_LOG.encode(), "text/plain")})
    api_client.post(f"/api/investigations/{case_id}/analyze", json={"actor": "pytest"})

    created = api_client.post(f"/api/investigations/{case_id}/reports",
                              json={"report_format": "json", "actor": "pytest"})
    assert created.status_code == 201
    report_id = created.json()["report_id"]

    response = api_client.get(f"/api/reports/{report_id}/download")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/json")
    assert json.loads(response.content)["case"]["case_id"] == case_id


def test_report_download_unknown_id_returns_404(api_client):
    """Downloading a report that does not exist returns 404."""
    assert api_client.get("/api/reports/RPT-NOPE/download").status_code == 404
