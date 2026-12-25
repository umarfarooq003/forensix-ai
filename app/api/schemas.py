"""Pydantic request and response schemas for the REST API."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field


class HealthResponse(BaseModel):
    """Service health and module availability."""

    status: str
    app: str
    version: str
    database_ready: bool
    schema_version: int
    modules: Dict[str, Any]
    timestamp: str


class InvestigationCreate(BaseModel):
    """Payload for creating a case."""

    title: str = Field(min_length=3, max_length=255)
    description: str = Field(default="", max_length=20000)
    category: str = Field(default="unspecified", max_length=80)
    priority: str = Field(default="medium", pattern="^(low|medium|high|urgent)$")
    analyst: str = Field(default="unassigned", max_length=120)
    is_synthetic: bool = False


class InvestigationUpdate(BaseModel):
    """Mutable case fields."""

    title: Optional[str] = Field(default=None, min_length=3, max_length=255)
    description: Optional[str] = Field(default=None, max_length=20000)
    category: Optional[str] = Field(default=None, max_length=80)
    priority: Optional[str] = Field(default=None, pattern="^(low|medium|high|urgent)$")
    status: Optional[str] = Field(
        default=None,
        pattern="^(open|in_progress|pending_review|closed|reopened)$",
    )
    analyst: Optional[str] = Field(default=None, max_length=120)


class InvestigationResponse(BaseModel):
    """A case as returned by the API."""

    model_config = ConfigDict(from_attributes=True)

    case_id: str
    title: str
    description: Optional[str] = ""
    category: str
    priority: str
    status: str
    analyst: str
    is_synthetic: bool
    created_at: datetime
    updated_at: datetime
    closed_at: Optional[datetime] = None
    evidence_count: int = 0
    finding_count: int = 0


class EvidenceResponse(BaseModel):
    """A registered evidence item."""

    model_config = ConfigDict(from_attributes=True)

    evidence_id: str
    case_id: str
    original_filename: str
    stored_filename: str
    evidence_type: str
    mime_type: Optional[str] = None
    file_size: int
    sha256: str
    md5: str
    status: str
    parse_error: Optional[str] = None
    source_description: Optional[str] = ""
    collected_by: str
    is_synthetic: bool
    uploaded_at: datetime
    analyzed_at: Optional[datetime] = None


class EvidenceUploadResponse(BaseModel):
    """Result of an evidence upload."""

    created: bool
    message: str
    evidence: Optional[EvidenceResponse] = None
    extracted_members: List[str] = Field(default_factory=list)
    skipped_members: List[Dict[str, str]] = Field(default_factory=list)


class IntegrityResponse(BaseModel):
    """Outcome of an integrity verification."""

    evidence_id: str
    verified: bool
    reason: str
    baseline_sha256: Optional[str] = None
    current_sha256: Optional[str] = None
    baseline_md5: Optional[str] = None
    current_md5: Optional[str] = None
    checked_at: str


class FindingResponse(BaseModel):
    """A forensic finding."""

    finding_id: str
    module: str
    title: str
    description: str
    detection_reason: str
    classification: str
    severity: str
    confidence: str
    risk_score: float
    indicator_category: str
    evidence_id: Optional[str] = None
    evidence_reference: Optional[str] = None
    event_id: Optional[str] = None
    username: Optional[str] = None
    hostname: Optional[str] = None
    source_ip: Optional[str] = None
    process_name: Optional[str] = None
    occurred_at: Optional[datetime] = None
    timestamp_uncertain: bool = False


class IOCResponse(BaseModel):
    """An extracted indicator."""

    ioc_type: str
    value: str
    occurrences: int
    confidence: str
    is_public: bool
    source_evidence: Optional[str] = None
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    context: Optional[str] = None
    enrichment: Optional[Dict[str, Any]] = None


class TimelineEventResponse(BaseModel):
    """A timeline event."""

    occurred_at: Optional[datetime] = None
    original_timestamp: Optional[str] = None
    original_timezone: Optional[str] = None
    timestamp_uncertain: bool
    event_type: str
    severity: str
    source: str
    description: str
    username: Optional[str] = None
    hostname: Optional[str] = None
    source_ip: Optional[str] = None
    raw_reference: Optional[str] = None


class AlertResponse(BaseModel):
    """A correlated alert."""

    alert_id: str
    title: str
    description: str
    severity: str
    confidence: str
    risk_score: float
    rationale: str
    created_at: datetime


class MITREMappingResponse(BaseModel):
    """An ATT&CK technique mapping."""

    technique_id: str
    technique_name: str
    tactic: str
    confidence: str
    rationale: str
    supporting_evidence: Optional[str] = None


class AnalysisRequest(BaseModel):
    """Options for running analysis."""

    actor: str = Field(default="analyst", max_length=120)
    rebuild_timeline: bool = True


class AnalysisResponse(BaseModel):
    """Summary returned after analysis."""

    case_id: str
    evidence_analysed: int
    findings_created: int
    iocs_recorded: int
    timeline_events: int
    case_severity: Dict[str, Any]
    alerts_total: int
    analysed_at: str


class AIInvestigationRequest(BaseModel):
    """Options for an AI investigation run."""

    actor: str = Field(default="analyst", max_length=120)


class AIInvestigationResponse(BaseModel):
    """Result of an AI (or fallback) investigation."""

    run_id: str
    case_id: str
    engine: str
    model: Optional[str] = None
    status: str
    executive_summary: str
    hypotheses: List[Dict[str, Any]] = Field(default_factory=list)
    recommendations: List[Dict[str, Any]] = Field(default_factory=list)
    agent_results: Dict[str, Any] = Field(default_factory=dict)
    evidence_refs: List[str] = Field(default_factory=list)
    duration_seconds: float = 0.0
    created_at: datetime


class QuestionRequest(BaseModel):
    """An analyst question about a case."""

    question: str = Field(min_length=3, max_length=2000)
    actor: str = Field(default="analyst", max_length=120)


class QuestionResponse(BaseModel):
    """Answer to an analyst question."""

    answer: str
    classification: str
    engine: str
    evidence_refs: List[str] = Field(default_factory=list)
    missing_evidence: List[str] = Field(default_factory=list)


class ReportRequest(BaseModel):
    """Report generation options."""

    report_format: str = Field(default="pdf", pattern="^(pdf|json|csv)$")
    section: str = Field(default="findings", max_length=40)
    actor: str = Field(default="analyst", max_length=120)


class ReportResponse(BaseModel):
    """A generated report artefact."""

    model_config = ConfigDict(from_attributes=True)

    report_id: str
    case_id: str
    report_format: str
    filename: str
    file_size: int
    sha256: Optional[str] = None
    generated_by: str
    created_at: datetime


class EnrichmentRequest(BaseModel):
    """Request an external reputation lookup."""

    ioc_type: str
    value: str = Field(min_length=1, max_length=600)
    consent: bool = Field(
        default=False,
        description="Must be true to confirm the indicator may leave the platform.",
    )
    providers: Optional[List[str]] = None


class NoteCreate(BaseModel):
    """An analyst note."""

    content: str = Field(min_length=1, max_length=20000)
    author: str = Field(default="analyst", max_length=120)


class ErrorResponse(BaseModel):
    """Standard error envelope."""

    detail: str
    error_type: str = "error"
