"""HTTP client for the ForensiX AI backend.

Every call returns ``(ok, payload)`` so pages can render a clear message instead
of raising when the backend is unreachable.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.config import settings  # noqa: E402

API_BASE = os.environ.get("FORENSIX_API_BASE_URL", settings.api_base_url).rstrip("/")
TIMEOUT = 180.0


def _client():
    import httpx

    return httpx.Client(base_url=API_BASE, timeout=TIMEOUT)


def request(
    method: str,
    path: str,
    params: Optional[Dict[str, Any]] = None,
    json_body: Optional[Dict[str, Any]] = None,
    files: Optional[Dict[str, Any]] = None,
    data: Optional[Dict[str, Any]] = None,
) -> Tuple[bool, Any]:
    """Perform one API request.

    Returns ``(True, payload)`` on success, or ``(False, message)`` with a
    human-readable explanation on failure.
    """
    try:
        with _client() as client:
            response = client.request(method, path, params=params, json=json_body,
                                      files=files, data=data)
    except Exception as exc:
        return False, (
            f"Could not reach the backend at {API_BASE} ({type(exc).__name__}). "
            "Start it with: ./scripts/start.sh  (or "
            "uvicorn app.main:app --host 127.0.0.1 --port 8000)"
        )

    if response.status_code >= 400:
        try:
            detail = response.json().get("detail", response.text)
        except Exception:
            detail = response.text
        return False, f"HTTP {response.status_code}: {detail}"

    if response.headers.get("content-type", "").startswith("application/json"):
        return True, response.json()
    return True, response.content


def get(path: str, params: Optional[Dict[str, Any]] = None) -> Tuple[bool, Any]:
    """GET a resource."""
    return request("GET", path, params=params)


def post(path: str, json_body: Optional[Dict[str, Any]] = None,
         params: Optional[Dict[str, Any]] = None,
         files: Optional[Dict[str, Any]] = None,
         data: Optional[Dict[str, Any]] = None) -> Tuple[bool, Any]:
    """POST to an endpoint."""
    return request("POST", path, params=params, json_body=json_body, files=files, data=data)


def patch(path: str, json_body: Optional[Dict[str, Any]] = None) -> Tuple[bool, Any]:
    """PATCH a resource."""
    return request("PATCH", path, json_body=json_body)


def download(path: str) -> Tuple[bool, Any]:
    """Download a binary artefact."""
    return request("GET", path)


def health() -> Tuple[bool, Any]:
    """Check backend health."""
    return get("/health")
