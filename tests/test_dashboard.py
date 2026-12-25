"""Tests that every Streamlit page renders without an uncaught exception.

The dashboard's API client is redirected through the FastAPI test client, so
the pages exercise the real backend against the isolated test database.
"""
from __future__ import annotations

import glob
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

import pytest

from dashboard.components import api_client

PROJECT_ROOT = Path(__file__).resolve().parents[1]
# Absolute paths: AppTest resolves relative paths against the calling test file.
PAGES = [str(PROJECT_ROOT / "dashboard" / "Home.py")] + sorted(
    str(path) for path in (PROJECT_ROOT / "dashboard" / "pages").glob("*.py")
)


@pytest.fixture
def wired_dashboard(monkeypatch, api_client_fixture):
    """Route dashboard HTTP calls through the FastAPI test client."""
    client = api_client_fixture

    def _request(method: str, path: str, params: Optional[Dict[str, Any]] = None,
                 json_body: Optional[Dict[str, Any]] = None,
                 files: Optional[Dict[str, Any]] = None,
                 data: Optional[Dict[str, Any]] = None) -> Tuple[bool, Any]:
        response = client.request(method, path, params=params, json=json_body,
                                  files=files, data=data)
        if response.status_code >= 400:
            try:
                detail = response.json().get("detail", response.text)
            except Exception:
                detail = response.text
            return False, f"HTTP {response.status_code}: {detail}"
        if response.headers.get("content-type", "").startswith("application/json"):
            return True, response.json()
        return True, response.content

    monkeypatch.setattr(api_client, "request", _request)
    monkeypatch.setattr(api_client, "get",
                        lambda path, params=None: _request("GET", path, params=params))
    monkeypatch.setattr(api_client, "post",
                        lambda path, json_body=None, params=None, files=None, data=None:
                        _request("POST", path, params=params, json_body=json_body,
                                 files=files, data=data))
    monkeypatch.setattr(api_client, "patch",
                        lambda path, json_body=None:
                        _request("PATCH", path, json_body=json_body))
    monkeypatch.setattr(api_client, "download", lambda path: _request("GET", path))
    monkeypatch.setattr(api_client, "health", lambda: _request("GET", "/health"))
    return client


@pytest.fixture
def api_client_fixture(api_client):
    """Alias so the wiring fixture can depend on the shared API client."""
    return api_client


@pytest.fixture
def seeded_case(api_client_fixture):
    """A case with evidence analysed, so pages have data to render."""
    from tests.conftest import SAMPLE_AUTH_LOG, SAMPLE_WINDOWS_CSV

    client = api_client_fixture
    case_id = client.post("/api/investigations", json={
        "title": "Dashboard render test", "analyst": "pytest", "priority": "high",
        "is_synthetic": True,
    }).json()["case_id"]
    client.post(f"/api/investigations/{case_id}/evidence",
                files={"file": ("auth.log", SAMPLE_AUTH_LOG.encode(), "text/plain")})
    client.post(f"/api/investigations/{case_id}/evidence",
                files={"file": ("security.csv", SAMPLE_WINDOWS_CSV.encode(), "text/csv")})
    client.post(f"/api/investigations/{case_id}/analyze", json={"actor": "pytest"})
    client.post(f"/api/investigations/{case_id}/ai-investigation",
                json={"actor": "pytest"})
    return case_id


@pytest.mark.slow
@pytest.mark.parametrize("page", PAGES, ids=[Path(p).name for p in PAGES])
def test_dashboard_page_renders(page, wired_dashboard, seeded_case):
    """Each page runs to completion with real case data loaded."""
    from streamlit.testing.v1 import AppTest

    app = AppTest.from_file(page, default_timeout=180)
    app.run()
    assert not app.exception, (
        f"{page} raised: "
        + "; ".join(str(e.value)[:300] for e in app.exception)
    )
    errors = [str(e.value) for e in app.error]
    assert not any("Could not reach the backend" in message for message in errors), (
        f"{page} failed to reach the backend: {errors}"
    )
