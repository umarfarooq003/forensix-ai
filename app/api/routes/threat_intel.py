"""Threat-intelligence enrichment endpoints (opt-in)."""
from __future__ import annotations

from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.api.dependencies import db_session, get_case
from app.api.schemas import EnrichmentRequest
from app.database import repository as repo
from app.database.models import IOCType, Investigation
from app.detection.ioc_detection import list_status
from app.threat_intel.enrichment import (
    enrich_indicator, enrichment_status, manual_investigation_guidance,
)

router = APIRouter(prefix="/api/threat-intel", tags=["threat-intel"])


@router.get("/status", summary="Enrichment configuration")
def status_endpoint() -> Dict[str, Any]:
    """Report whether external enrichment is enabled and which keys are set."""
    return {"enrichment": enrichment_status(), "local_indicator_lists": list_status()}


@router.post("/enrich", summary="Look up one indicator")
def enrich(payload: EnrichmentRequest) -> Dict[str, Any]:
    """Submit one public indicator for reputation lookup.

    Requires both ``FORENSIX_EXTERNAL_ENRICHMENT=true`` and ``consent=true``.
    Non-public addresses are always refused.
    """
    try:
        ioc_type = IOCType(payload.ioc_type.lower())
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(f"Unknown indicator type '{payload.ioc_type}'. Valid types: "
                    + ", ".join(t.value for t in IOCType)),
        ) from exc

    results = enrich_indicator(ioc_type, payload.value, consent=payload.consent,
                               providers=payload.providers)
    payload_out: Dict[str, Any] = {"results": [r.as_dict() for r in results]}
    if all(r.status in {"disabled", "consent_required", "not_configured", "skipped"}
           for r in results):
        payload_out["manual_guidance"] = manual_investigation_guidance(
            ioc_type, payload.value
        )
    return payload_out


@router.post("/investigations/{case_id}/enrich-all", summary="Enrich a case's indicators")
def enrich_case(
    consent: bool = False,
    limit: int = 20,
    investigation: Investigation = Depends(get_case),
    session: Session = Depends(db_session),
) -> Dict[str, Any]:
    """Enrich the most frequently observed public indicators of a case."""
    iocs = [i for i in repo.list_iocs(session, investigation.id) if i.is_public][:limit]
    results: List[Dict[str, Any]] = []
    for ioc in iocs:
        lookups = enrich_indicator(ioc.ioc_type, ioc.value, consent=consent)
        payload = {"indicator": ioc.value, "ioc_type": ioc.ioc_type.value,
                   "results": [r.as_dict() for r in lookups]}
        successful = next((r for r in lookups if r.status == "ok"), None)
        if successful is not None:
            repo.save_ioc_enrichment(session, ioc, successful.as_dict())
        results.append(payload)
    session.commit()
    return {
        "case_id": investigation.case_id,
        "indicators_considered": len(iocs),
        "results": results,
        "note": (
            "Only publicly routable indicators are submitted. Private, loopback, "
            "reserved and documentation addresses are excluded."
        ),
    }
