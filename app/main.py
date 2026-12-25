"""ForensiX AI - FastAPI application entry point.

Run with:  uvicorn app.main:app --host 127.0.0.1 --port 8000
"""
from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any, Dict

from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.ai.llm_client import availability as ai_availability
from app.api.routes import (
    ai_investigation, alerts, analysis, evidence, investigations, reports, threat_intel,
)
from app.api.schemas import HealthResponse
from app.config import settings
from app.database.session import database_ready, get_schema_version, init_db
from app.detection.mitre_mapper import dataset_info
from app.detection.rules_engine import load_rules
from app.forensic_modules.eventlog_analyzer import evtx_available
from app.forensic_modules.yara_scanner import status as yara_status
from app.reporting.pdf_report import reportlab_available
from app.threat_intel.enrichment import enrichment_status
from app.utils.logging import get_logger
from app.utils.timestamps import utc_now
from app.utils.validators import ValidationError

logger = get_logger(__name__)

DESCRIPTION = """
AI-assisted digital forensics and incident response platform.

**Safety model**

* Evidence is stored read-only and hashed at intake; integrity is re-verified
  before and after every analysis.
* No uploaded file is ever executed, and no action is taken on a live system.
* External threat-intelligence lookups are off by default and require explicit
  consent per request.
* AI analysis is optional. Without an API key every agent uses a deterministic
  local implementation, and the platform remains fully functional.
* Findings are classified as confirmed evidence, suspicious indicator or
  hypothesis, and severity is reported separately from confidence.

Use this platform only on systems and evidence you are authorised to examine.
""".strip()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialise storage and the database on start-up."""
    settings.ensure_directories()
    init_db()
    logger.info("%s %s started (AI engine: %s)", settings.app_name, settings.version,
                ai_availability()["engine"])
    yield
    logger.info("%s shutting down", settings.app_name)


app = FastAPI(
    title=settings.app_name,
    version=settings.version,
    description=DESCRIPTION,
    lifespan=lifespan,
    contact={"name": "ForensiX AI"},
    license_info={"name": "For authorised forensic use only"},
)

# The dashboard runs on another localhost port, so it needs a CORS allowance.
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        f"http://127.0.0.1:{settings.dashboard_port}",
        f"http://localhost:{settings.dashboard_port}",
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["*"],
)


@app.exception_handler(ValidationError)
async def validation_error_handler(request: Request, exc: ValidationError) -> JSONResponse:
    """Return 400 for evidence-validation failures instead of a 500."""
    return JSONResponse(
        status_code=status.HTTP_400_BAD_REQUEST,
        content={"detail": str(exc), "error_type": "validation_error"},
    )


@app.exception_handler(Exception)
async def unhandled_error_handler(request: Request, exc: Exception) -> JSONResponse:
    """Log unexpected errors without leaking internals to the client."""
    logger.exception("Unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "detail": "An internal error occurred. Check the server log for details.",
            "error_type": type(exc).__name__,
        },
    )


@app.get("/", tags=["service"], summary="Service banner")
def root() -> Dict[str, Any]:
    """Basic service information and useful links."""
    return {
        "application": settings.app_name,
        "version": settings.version,
        "documentation": "/docs",
        "health": "/health",
        "dashboard": f"http://127.0.0.1:{settings.dashboard_port}",
        "notice": "For use only on systems and evidence you are authorised to examine.",
    }


@app.get("/health", response_model=HealthResponse, tags=["service"],
         summary="Health and module availability")
def health() -> HealthResponse:
    """Report service health and which optional modules are available."""
    yara = yara_status()
    return HealthResponse(
        status="ok" if database_ready() else "degraded",
        app=settings.app_name,
        version=settings.version,
        database_ready=database_ready(),
        schema_version=get_schema_version(),
        modules={
            "yara": {"available": yara["available"],
                     "rule_files": yara["rule_file_count"]},
            "evtx_parser": {"available": evtx_available()},
            "pdf_reporting": {"available": reportlab_available()},
            "ai": ai_availability(),
            "detection_rules": {"loaded": len(load_rules())},
            "mitre_dataset": dataset_info(),
            "threat_intel": {
                "external_enrichment_enabled":
                    enrichment_status()["external_enrichment_enabled"],
            },
            "storage": {
                "evidence_dir": str(settings.evidence_dir),
                "reports_dir": str(settings.reports_dir),
                "max_upload_mb": settings.max_upload_mb,
            },
        },
        timestamp=utc_now().isoformat(),
    )


app.include_router(investigations.router)
app.include_router(evidence.router)
app.include_router(analysis.router)
app.include_router(alerts.router)
app.include_router(ai_investigation.router)
app.include_router(reports.router)
app.include_router(threat_intel.router)
