"""Tests for the REST API, including validation and error handling."""
from __future__ import annotations

import io

import pytest

from tests.conftest import SAMPLE_AUTH_LOG, SAMPLE_WINDOWS_CSV


def _create_case(client, title="API test case"):
    response = client.post("/api/investigations", json={
        "title": title, "description": "created by pytest", "category": "test",
        "priority": "high", "analyst": "pytest", "is_synthetic": True,
    })
    assert response.status_code == 201
    return response.json()["case_id"]


def _upload(client, case_id, name="auth.log", content=None):
    payload = (content or SAMPLE_AUTH_LOG).encode() if isinstance(
        content or SAMPLE_AUTH_LOG, str) else content
    return client.post(
        f"/api/investigations/{case_id}/evidence",
        files={"file": (name, payload, "text/plain")},
        data={"source_description": "pytest", "collected_by": "pytest",
              "is_synthetic": "true"},
    )


# ------------------------------------------------------------------- service
def test_health_endpoint_reports_modules(api_client):
    """Health reports database state and optional module availability."""
    response = api_client.get("/health")
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["database_ready"] is True
    assert "yara" in payload["modules"]
    assert payload["modules"]["ai"]["engine"] == "rule_based_fallback"


def test_root_endpoint_lists_links(api_client):
    """The service banner points at the docs and dashboard."""
    payload = api_client.get("/").json()
    assert payload["documentation"] == "/docs"
    assert "authorised" in payload["notice"]


def test_openapi_schema_is_generated(api_client):
    """Swagger/OpenAPI documentation is available."""
    schema = api_client.get("/openapi.json").json()
    assert "/api/investigations" in schema["paths"]
    assert schema["info"]["title"]


# ------------------------------------------------------------- investigations
def test_create_and_fetch_investigation(api_client):
    """A created case can be read back with its metadata."""
    case_id = _create_case(api_client)
    payload = api_client.get(f"/api/investigations/{case_id}").json()
    assert payload["case_id"] == case_id
    assert payload["priority"] == "high"
    assert payload["is_synthetic"] is True


def test_create_investigation_validates_input(api_client):
    """A too-short title is rejected with 422."""
    response = api_client.post("/api/investigations", json={"title": "x"})
    assert response.status_code == 422


def test_list_and_filter_investigations(api_client):
    """Cases can be listed, filtered by status and searched."""
    first = _create_case(api_client, "SSH brute force review")
    _create_case(api_client, "Malware triage")

    assert len(api_client.get("/api/investigations").json()) == 2
    found = api_client.get("/api/investigations", params={"search": "brute"}).json()
    assert len(found) == 1 and found[0]["case_id"] == first

    api_client.patch(f"/api/investigations/{first}", json={"status": "closed"})
    closed = api_client.get("/api/investigations", params={"status": "closed"}).json()
    assert len(closed) == 1


def test_update_investigation_status(api_client):
    """Status and priority updates are persisted."""
    case_id = _create_case(api_client)
    response = api_client.patch(f"/api/investigations/{case_id}",
                                json={"status": "in_progress", "priority": "urgent"})
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "in_progress"
    assert payload["priority"] == "urgent"


def test_unknown_case_returns_404(api_client):
    """An unknown case ID produces a clear 404."""
    response = api_client.get("/api/investigations/CASE-DOESNOTEXIST")
    assert response.status_code == 404
    assert "not found" in response.json()["detail"].lower()


def test_notes_can_be_added_and_listed(api_client):
    """Analyst notes round-trip through the API."""
    case_id = _create_case(api_client)
    api_client.post(f"/api/investigations/{case_id}/notes",
                    json={"content": "Confirmed with the account owner.",
                          "author": "pytest"})
    notes = api_client.get(f"/api/investigations/{case_id}/notes").json()
    assert len(notes) == 1
    assert notes[0]["author"] == "pytest"


# ------------------------------------------------------------------- evidence
def test_upload_and_list_evidence(api_client):
    """Uploaded evidence is registered, hashed and listed."""
    case_id = _create_case(api_client)
    response = _upload(api_client, case_id)
    assert response.status_code == 201
    payload = response.json()
    assert payload["created"] is True
    assert len(payload["evidence"]["sha256"]) == 64

    listing = api_client.get(f"/api/investigations/{case_id}/evidence").json()
    assert len(listing) == 1


def test_duplicate_upload_is_reported(api_client):
    """Uploading identical content twice does not create two records."""
    case_id = _create_case(api_client)
    _upload(api_client, case_id)
    second = _upload(api_client, case_id, name="copy.log")
    assert second.json()["created"] is False
    assert len(api_client.get(f"/api/investigations/{case_id}/evidence").json()) == 1


def test_upload_rejects_unsupported_extension(api_client):
    """An unsupported file type is refused with 400 and an explanation."""
    case_id = _create_case(api_client)
    response = api_client.post(
        f"/api/investigations/{case_id}/evidence",
        files={"file": ("payload.docx", b"data", "application/octet-stream")},
    )
    assert response.status_code == 400
    assert "not an accepted evidence type" in response.json()["detail"]


def test_upload_rejects_empty_file(api_client):
    """An empty file cannot be registered as evidence."""
    case_id = _create_case(api_client)
    response = api_client.post(
        f"/api/investigations/{case_id}/evidence",
        files={"file": ("empty.log", b"", "text/plain")},
    )
    assert response.status_code == 400


def test_evidence_integrity_endpoint(api_client):
    """Integrity verification is exposed and passes for intact evidence."""
    case_id = _create_case(api_client)
    evidence_id = _upload(api_client, case_id).json()["evidence"]["evidence_id"]
    payload = api_client.post(f"/api/evidence/{evidence_id}/verify").json()
    assert payload["verified"] is True
    assert payload["baseline_sha256"] == payload["current_sha256"]


# ------------------------------------------------------------------- analysis
def test_analyse_case_endpoint(api_client):
    """Running analysis produces findings, indicators and a severity."""
    case_id = _create_case(api_client)
    _upload(api_client, case_id)
    payload = api_client.post(f"/api/investigations/{case_id}/analyze",
                              json={"actor": "pytest"}).json()
    assert payload["findings_created"] > 0
    assert payload["iocs_recorded"] > 0
    assert payload["case_severity"]["severity"] in {"low", "medium", "high", "critical"}


def test_findings_iocs_timeline_and_mitre_endpoints(api_client):
    """Every analysis read endpoint returns data after a run."""
    case_id = _create_case(api_client)
    _upload(api_client, case_id)
    _upload(api_client, case_id, name="security.csv", content=SAMPLE_WINDOWS_CSV)
    api_client.post(f"/api/investigations/{case_id}/analyze", json={"actor": "pytest"})

    findings = api_client.get(f"/api/investigations/{case_id}/findings").json()
    assert findings and all(f["detection_reason"] for f in findings)

    high = api_client.get(f"/api/investigations/{case_id}/findings",
                          params={"severity": "high"}).json()
    assert all(f["severity"] == "high" for f in high)

    iocs = api_client.get(f"/api/investigations/{case_id}/iocs").json()
    assert iocs
    public = api_client.get(f"/api/investigations/{case_id}/iocs",
                            params={"public_only": "true"}).json()
    assert all(i["is_public"] for i in public)

    timeline = api_client.get(f"/api/investigations/{case_id}/timeline").json()
    assert timeline

    mitre = api_client.get(f"/api/investigations/{case_id}/mitre").json()
    assert mitre and all(m["rationale"] for m in mitre)

    alerts = api_client.get(f"/api/investigations/{case_id}/alerts").json()
    assert alerts


def test_custody_endpoint_records_actions(api_client):
    """The custody log captures registration and analysis."""
    case_id = _create_case(api_client)
    _upload(api_client, case_id)
    api_client.post(f"/api/investigations/{case_id}/analyze", json={"actor": "pytest"})
    custody = api_client.get(f"/api/investigations/{case_id}/custody").json()
    actions = {record["action"] for record in custody}
    assert {"case_created", "evidence_registered", "analysis_completed"} <= actions


def test_detection_catalogue_endpoints(api_client):
    """Rule, dataset and YARA status endpoints are available."""
    rules = api_client.get("/api/detection/rules").json()
    assert rules["rules"] and rules["thresholds"]
    dataset = api_client.get("/api/detection/mitre-dataset").json()
    assert dataset["technique_count"] > 20
    yara = api_client.get("/api/detection/yara").json()
    assert "available" in yara


# ------------------------------------------------------------------------- AI
def test_ai_investigation_runs_without_api_key(api_client):
    """The agent graph completes using the local engine."""
    case_id = _create_case(api_client)
    _upload(api_client, case_id)
    api_client.post(f"/api/investigations/{case_id}/analyze", json={"actor": "pytest"})

    response = api_client.post(f"/api/investigations/{case_id}/ai-investigation",
                               json={"actor": "pytest"})
    assert response.status_code == 201
    payload = response.json()
    assert payload["engine"] == "rule_based_fallback"
    assert payload["executive_summary"]
    assert len(payload["agent_results"]) == 7
    assert payload["hypotheses"]


def test_ask_question_endpoint(api_client):
    """Questions are answered from stored case data only."""
    case_id = _create_case(api_client)
    _upload(api_client, case_id)
    api_client.post(f"/api/investigations/{case_id}/analyze", json={"actor": "pytest"})

    payload = api_client.post(f"/api/investigations/{case_id}/ask",
                              json={"question": "which source IP failed to log in?"}).json()
    assert payload["engine"] == "rule_based_fallback"
    assert payload["answer"]

    unknown = api_client.post(
        f"/api/investigations/{case_id}/ask",
        json={"question": "what did the quantum satellite firmware report"}).json()
    assert unknown["classification"] == "not_answerable"


def test_ai_status_endpoint(api_client):
    """AI status reports the engine and orchestrator in use."""
    payload = api_client.get("/api/ai/status").json()
    assert payload["llm"]["engine"] == "rule_based_fallback"
    assert len(payload["graph"]["nodes"]) == 7


# -------------------------------------------------------------- threat intel
def test_threat_intel_status_endpoint(api_client):
    """Enrichment is reported as disabled by default."""
    payload = api_client.get("/api/threat-intel/status").json()
    assert payload["enrichment"]["external_enrichment_enabled"] is False
    assert payload["local_indicator_lists"]["indicator_count"] > 0


def test_enrichment_refuses_non_public_indicator(api_client):
    """A private address is never submitted, even with consent."""
    payload = api_client.post("/api/threat-intel/enrich", json={
        "ioc_type": "ipv4", "value": "10.0.0.5", "consent": True}).json()
    assert payload["results"][0]["status"] == "skipped"
    assert "manual_guidance" in payload


def test_enrichment_rejects_unknown_type(api_client):
    """An unknown indicator type returns a helpful 400."""
    response = api_client.post("/api/threat-intel/enrich", json={
        "ioc_type": "banana", "value": "x", "consent": True})
    assert response.status_code == 400
    assert "Valid types" in response.json()["detail"]
