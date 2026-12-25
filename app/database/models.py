"""SQLAlchemy ORM models for ForensiX AI.

Design notes
------------
* Every timestamp column stores timezone-aware UTC values.
* Findings keep ``confidence`` separate from ``severity`` so a high-impact
  hypothesis backed by weak evidence is never presented as a confirmed incident.
* ``ChainOfCustody`` and ``EvidenceHash`` give an auditable integrity trail.
"""
from __future__ import annotations

import enum
import uuid
from datetime import datetime, timezone
from typing import List, Optional

from sqlalchemy import (
    Boolean, DateTime, Enum, Float, ForeignKey, Index, Integer, String, Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12].upper()}"


class Base(DeclarativeBase):
    """Declarative base for all ForensiX models."""


# --------------------------------------------------------------------------
# Enumerations
# --------------------------------------------------------------------------
class Severity(str, enum.Enum):
    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Confidence(str, enum.Enum):
    """How well the underlying evidence supports a statement."""

    UNVERIFIED = "unverified"   # hypothesis only
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CONFIRMED = "confirmed"     # directly observed in evidence


class FindingClass(str, enum.Enum):
    """Separates fact from interpretation - never blur these."""

    CONFIRMED_EVIDENCE = "confirmed_evidence"
    SUSPICIOUS_INDICATOR = "suspicious_indicator"
    HYPOTHESIS = "hypothesis"


class CaseStatus(str, enum.Enum):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    PENDING_REVIEW = "pending_review"
    CLOSED = "closed"
    REOPENED = "reopened"


class Priority(str, enum.Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    URGENT = "urgent"


class EvidenceStatus(str, enum.Enum):
    REGISTERED = "registered"
    ANALYZED = "analyzed"
    PARSE_FAILED = "parse_failed"
    UNSUPPORTED = "unsupported"


class IOCType(str, enum.Enum):
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"
    EMAIL = "email"
    FILE_PATH = "file_path"
    PROCESS_NAME = "process_name"
    REGISTRY_PATH = "registry_path"
    USERNAME = "username"


# --------------------------------------------------------------------------
# Core tables
# --------------------------------------------------------------------------
class Investigation(Base):
    """A forensic case."""

    __tablename__ = "investigations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    case_id: Mapped[str] = mapped_column(String(40), unique=True, index=True,
                                         default=lambda: _new_id("CASE"))
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, default="")
    category: Mapped[str] = mapped_column(String(80), default="unspecified")
    priority: Mapped[Priority] = mapped_column(Enum(Priority), default=Priority.MEDIUM)
    status: Mapped[CaseStatus] = mapped_column(Enum(CaseStatus), default=CaseStatus.OPEN,
                                               index=True)
    analyst: Mapped[str] = mapped_column(String(120), default="unassigned")
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow,
                                                 index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow,
                                                 onupdate=_utcnow)
    closed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))

    evidence: Mapped[List["Evidence"]] = relationship(
        back_populates="investigation", cascade="all, delete-orphan")
    findings: Mapped[List["ForensicFinding"]] = relationship(
        back_populates="investigation", cascade="all, delete-orphan")
    iocs: Mapped[List["IOCIndicator"]] = relationship(
        back_populates="investigation", cascade="all, delete-orphan")
    timeline_events: Mapped[List["TimelineEvent"]] = relationship(
        back_populates="investigation", cascade="all, delete-orphan")
    alerts: Mapped[List["Alert"]] = relationship(
        back_populates="investigation", cascade="all, delete-orphan")
    notes: Mapped[List["AnalystNote"]] = relationship(
        back_populates="investigation", cascade="all, delete-orphan")
    reports: Mapped[List["GeneratedReport"]] = relationship(
        back_populates="investigation", cascade="all, delete-orphan")
    ai_runs: Mapped[List["AIInvestigation"]] = relationship(
        back_populates="investigation", cascade="all, delete-orphan")
    custody_records: Mapped[List["ChainOfCustody"]] = relationship(
        back_populates="investigation", cascade="all, delete-orphan")

    def __repr__(self) -> str:  # pragma: no cover
        return f"<Investigation {self.case_id} {self.title!r} {self.status.value}>"


class Evidence(Base):
    """A registered evidence item (always stored read-only)."""

    __tablename__ = "evidence"
    __table_args__ = (
        UniqueConstraint("investigation_id", "sha256", name="uq_evidence_case_sha256"),
        Index("ix_evidence_case_status", "investigation_id", "status"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    evidence_id: Mapped[str] = mapped_column(String(40), unique=True, index=True,
                                             default=lambda: _new_id("EVD"))
    investigation_id: Mapped[int] = mapped_column(
        ForeignKey("investigations.id", ondelete="CASCADE"), index=True)

    original_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    stored_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    stored_path: Mapped[str] = mapped_column(Text, nullable=False)
    file_size: Mapped[int] = mapped_column(Integer, default=0)
    extension: Mapped[str] = mapped_column(String(20), default="")
    mime_type: Mapped[Optional[str]] = mapped_column(String(120))
    evidence_type: Mapped[str] = mapped_column(String(60), default="unknown")

    sha256: Mapped[str] = mapped_column(String(64), index=True)
    md5: Mapped[str] = mapped_column(String(32), index=True)

    source_description: Mapped[Optional[str]] = mapped_column(Text, default="")
    collected_by: Mapped[str] = mapped_column(String(120), default="unknown")
    status: Mapped[EvidenceStatus] = mapped_column(Enum(EvidenceStatus),
                                                   default=EvidenceStatus.REGISTERED)
    parse_error: Mapped[Optional[str]] = mapped_column(Text)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=False)
    metadata_json: Mapped[Optional[str]] = mapped_column(Text)

    uploaded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow,
                                                  index=True)
    analyzed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))

    investigation: Mapped["Investigation"] = relationship(back_populates="evidence")
    hashes: Mapped[List["EvidenceHash"]] = relationship(
        back_populates="evidence", cascade="all, delete-orphan")
    findings: Mapped[List["ForensicFinding"]] = relationship(
        back_populates="evidence", cascade="all, delete-orphan")
    custody_records: Mapped[List["ChainOfCustody"]] = relationship(
        back_populates="evidence", cascade="all, delete-orphan")

    def __repr__(self) -> str:  # pragma: no cover
        return f"<Evidence {self.evidence_id} {self.original_filename!r}>"


class EvidenceHash(Base):
    """A hash recorded at a point in time (intake, pre-analysis, post-analysis)."""

    __tablename__ = "evidence_hashes"
    __table_args__ = (Index("ix_hash_evidence_stage", "evidence_id", "stage"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    evidence_id: Mapped[int] = mapped_column(
        ForeignKey("evidence.id", ondelete="CASCADE"), index=True)
    algorithm: Mapped[str] = mapped_column(String(20), default="sha256")
    hash_value: Mapped[str] = mapped_column(String(128), index=True)
    stage: Mapped[str] = mapped_column(String(40), default="intake")
    matches_baseline: Mapped[Optional[bool]] = mapped_column(Boolean)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    evidence: Mapped["Evidence"] = relationship(back_populates="hashes")


class ChainOfCustody(Base):
    """Append-only custody log for evidence handling."""

    __tablename__ = "chain_of_custody"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    investigation_id: Mapped[int] = mapped_column(
        ForeignKey("investigations.id", ondelete="CASCADE"), index=True)
    evidence_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("evidence.id", ondelete="CASCADE"), index=True)
    action: Mapped[str] = mapped_column(String(80), nullable=False)
    actor: Mapped[str] = mapped_column(String(120), default="system")
    details: Mapped[Optional[str]] = mapped_column(Text)
    hash_at_action: Mapped[Optional[str]] = mapped_column(String(64))
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow,
                                                  index=True)

    investigation: Mapped["Investigation"] = relationship(back_populates="custody_records")
    evidence: Mapped[Optional["Evidence"]] = relationship(back_populates="custody_records")


class ForensicFinding(Base):
    """A single analytic result tied to its source evidence."""

    __tablename__ = "forensic_findings"
    __table_args__ = (
        Index("ix_finding_case_sev", "investigation_id", "severity"),
        Index("ix_finding_module", "module"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    finding_id: Mapped[str] = mapped_column(String(40), unique=True, index=True,
                                            default=lambda: _new_id("FND"))
    investigation_id: Mapped[int] = mapped_column(
        ForeignKey("investigations.id", ondelete="CASCADE"), index=True)
    evidence_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("evidence.id", ondelete="CASCADE"), index=True)

    module: Mapped[str] = mapped_column(String(60), default="unknown")
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="")
    detection_reason: Mapped[str] = mapped_column(Text, default="")
    finding_class: Mapped[FindingClass] = mapped_column(
        Enum(FindingClass), default=FindingClass.SUSPICIOUS_INDICATOR)
    severity: Mapped[Severity] = mapped_column(Enum(Severity), default=Severity.INFORMATIONAL)
    confidence: Mapped[Confidence] = mapped_column(Enum(Confidence), default=Confidence.LOW)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0)

    # Context captured from the artifact, when available
    event_id: Mapped[Optional[str]] = mapped_column(String(40))
    username: Mapped[Optional[str]] = mapped_column(String(120))
    hostname: Mapped[Optional[str]] = mapped_column(String(160))
    source_ip: Mapped[Optional[str]] = mapped_column(String(60))
    process_name: Mapped[Optional[str]] = mapped_column(String(255))
    file_path: Mapped[Optional[str]] = mapped_column(Text)
    raw_reference: Mapped[Optional[str]] = mapped_column(Text)
    occurred_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), index=True)
    timestamp_uncertain: Mapped[bool] = mapped_column(Boolean, default=False)
    extra_json: Mapped[Optional[str]] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    investigation: Mapped["Investigation"] = relationship(back_populates="findings")
    evidence: Mapped[Optional["Evidence"]] = relationship(back_populates="findings")
    mitre_mappings: Mapped[List["MITRETechniqueMapping"]] = relationship(
        back_populates="finding", cascade="all, delete-orphan")

    def __repr__(self) -> str:  # pragma: no cover
        return f"<Finding {self.finding_id} {self.severity.value} {self.title!r}>"


class IOCIndicator(Base):
    """An extracted indicator of compromise with observation statistics."""

    __tablename__ = "ioc_indicators"
    __table_args__ = (
        UniqueConstraint("investigation_id", "ioc_type", "value", name="uq_ioc_case_type_value"),
        Index("ix_ioc_case_type", "investigation_id", "ioc_type"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    investigation_id: Mapped[int] = mapped_column(
        ForeignKey("investigations.id", ondelete="CASCADE"), index=True)
    evidence_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("evidence.id", ondelete="SET NULL"))

    ioc_type: Mapped[IOCType] = mapped_column(Enum(IOCType), index=True)
    value: Mapped[str] = mapped_column(String(600), index=True)
    source_evidence: Mapped[Optional[str]] = mapped_column(String(255))
    occurrences: Mapped[int] = mapped_column(Integer, default=1)
    first_seen: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    confidence: Mapped[Confidence] = mapped_column(Enum(Confidence), default=Confidence.MEDIUM)
    is_public: Mapped[bool] = mapped_column(Boolean, default=True)
    context: Mapped[Optional[str]] = mapped_column(Text)
    enrichment_json: Mapped[Optional[str]] = mapped_column(Text)
    enriched_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    investigation: Mapped["Investigation"] = relationship(back_populates="iocs")

    def __repr__(self) -> str:  # pragma: no cover
        return f"<IOC {self.ioc_type.value}:{self.value}>"


class TimelineEvent(Base):
    """A normalised event on the unified incident timeline."""

    __tablename__ = "timeline_events"
    __table_args__ = (
        Index("ix_timeline_case_time", "investigation_id", "occurred_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    investigation_id: Mapped[int] = mapped_column(
        ForeignKey("investigations.id", ondelete="CASCADE"), index=True)
    evidence_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("evidence.id", ondelete="SET NULL"))
    finding_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("forensic_findings.id", ondelete="SET NULL"))

    occurred_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), index=True)
    original_timestamp: Mapped[Optional[str]] = mapped_column(String(120))
    original_timezone: Mapped[Optional[str]] = mapped_column(String(60))
    timestamp_uncertain: Mapped[bool] = mapped_column(Boolean, default=False)

    event_type: Mapped[str] = mapped_column(String(80), default="generic", index=True)
    source: Mapped[str] = mapped_column(String(120), default="unknown")
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[Severity] = mapped_column(Enum(Severity), default=Severity.INFORMATIONAL)
    username: Mapped[Optional[str]] = mapped_column(String(120))
    hostname: Mapped[Optional[str]] = mapped_column(String(160))
    source_ip: Mapped[Optional[str]] = mapped_column(String(60))
    raw_reference: Mapped[Optional[str]] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    investigation: Mapped["Investigation"] = relationship(back_populates="timeline_events")


class Alert(Base):
    """A deduplicated, analyst-facing alert raised from one or more findings."""

    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    alert_id: Mapped[str] = mapped_column(String(40), unique=True, index=True,
                                          default=lambda: _new_id("ALR"))
    investigation_id: Mapped[int] = mapped_column(
        ForeignKey("investigations.id", ondelete="CASCADE"), index=True)
    title: Mapped[str] = mapped_column(String(255))
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[Severity] = mapped_column(Enum(Severity), default=Severity.MEDIUM, index=True)
    confidence: Mapped[Confidence] = mapped_column(Enum(Confidence), default=Confidence.MEDIUM)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0)
    rationale: Mapped[str] = mapped_column(Text, default="")
    related_finding_ids: Mapped[Optional[str]] = mapped_column(Text)
    dedup_key: Mapped[Optional[str]] = mapped_column(String(200), index=True)
    acknowledged: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow,
                                                 index=True)

    investigation: Mapped["Investigation"] = relationship(back_populates="alerts")


class MITRETechniqueMapping(Base):
    """A finding mapped to a MITRE ATT&CK technique with justification."""

    __tablename__ = "mitre_techniques"
    __table_args__ = (Index("ix_mitre_case_tech", "investigation_id", "technique_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    investigation_id: Mapped[int] = mapped_column(
        ForeignKey("investigations.id", ondelete="CASCADE"), index=True)
    finding_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("forensic_findings.id", ondelete="CASCADE"), index=True)

    technique_id: Mapped[str] = mapped_column(String(20), index=True)
    technique_name: Mapped[str] = mapped_column(String(200))
    tactic: Mapped[str] = mapped_column(String(120))
    rationale: Mapped[str] = mapped_column(Text, default="")
    confidence: Mapped[Confidence] = mapped_column(Enum(Confidence), default=Confidence.LOW)
    supporting_evidence: Mapped[Optional[str]] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    finding: Mapped[Optional["ForensicFinding"]] = relationship(back_populates="mitre_mappings")


class AIInvestigation(Base):
    """A record of one AI (or rule-based fallback) investigation run."""

    __tablename__ = "ai_investigations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[str] = mapped_column(String(40), unique=True, index=True,
                                        default=lambda: _new_id("AIR"))
    investigation_id: Mapped[int] = mapped_column(
        ForeignKey("investigations.id", ondelete="CASCADE"), index=True)
    engine: Mapped[str] = mapped_column(String(60), default="rule_based_fallback")
    model_name: Mapped[Optional[str]] = mapped_column(String(120))
    question: Mapped[Optional[str]] = mapped_column(Text)
    executive_summary: Mapped[Optional[str]] = mapped_column(Text)
    agent_output_json: Mapped[Optional[str]] = mapped_column(Text)
    hypotheses_json: Mapped[Optional[str]] = mapped_column(Text)
    recommendations_json: Mapped[Optional[str]] = mapped_column(Text)
    evidence_refs: Mapped[Optional[str]] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(40), default="completed")
    error_message: Mapped[Optional[str]] = mapped_column(Text)
    duration_seconds: Mapped[float] = mapped_column(Float, default=0.0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow,
                                                 index=True)

    investigation: Mapped["Investigation"] = relationship(back_populates="ai_runs")


class AnalystNote(Base):
    """Free-text investigator note attached to a case."""

    __tablename__ = "analyst_notes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    investigation_id: Mapped[int] = mapped_column(
        ForeignKey("investigations.id", ondelete="CASCADE"), index=True)
    author: Mapped[str] = mapped_column(String(120), default="analyst")
    content: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    investigation: Mapped["Investigation"] = relationship(back_populates="notes")


class GeneratedReport(Base):
    """A report artefact written to the reports directory."""

    __tablename__ = "generated_reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    report_id: Mapped[str] = mapped_column(String(40), unique=True, index=True,
                                           default=lambda: _new_id("RPT"))
    investigation_id: Mapped[int] = mapped_column(
        ForeignKey("investigations.id", ondelete="CASCADE"), index=True)
    report_format: Mapped[str] = mapped_column(String(10), default="pdf")
    filename: Mapped[str] = mapped_column(String(255))
    file_path: Mapped[str] = mapped_column(Text)
    file_size: Mapped[int] = mapped_column(Integer, default=0)
    sha256: Mapped[Optional[str]] = mapped_column(String(64))
    generated_by: Mapped[str] = mapped_column(String(120), default="forensix")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow,
                                                 index=True)

    investigation: Mapped["Investigation"] = relationship(back_populates="reports")


__all__ = [
    "Base", "Severity", "Confidence", "FindingClass", "CaseStatus", "Priority",
    "EvidenceStatus", "IOCType", "Investigation", "Evidence", "EvidenceHash",
    "ChainOfCustody", "ForensicFinding", "IOCIndicator", "TimelineEvent", "Alert",
    "MITRETechniqueMapping", "AIInvestigation", "AnalystNote", "GeneratedReport",
]
