"""Analysis orchestration.

Ties the forensic modules together for one evidence item or a whole case:

    evidence -> module analysis -> findings -> IOCs -> timeline -> MITRE -> alerts

Everything is persisted through the repository layer so the API and the
dashboard read the same results.  Analysis always runs against the stored
read-only original (or a working copy), never the investigator's source file.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from sqlalchemy.orm import Session

from app.core import ioc_extractor
from app.core.evidence_manager import verify_evidence
from app.core.timeline_engine import (
    TimelineEntry, build_timeline, find_correlations, summarise_timeline, timeline_gaps,
)
from app.database import repository as repo
from app.database.models import (
    Confidence, Evidence, EvidenceStatus, FindingClass, ForensicFinding, Investigation,
    IOCType, Severity,
)
from app.detection import ioc_detection, rules_engine
from app.detection.mitre_mapper import map_finding
from app.detection.suspicious_activity import (
    build_hypotheses, correlate_findings, overall_assessment, recommendations,
)
from app.forensic_modules import (
    file_analyzer, linux_analyzer, persistence_analyzer, process_analyzer,
    windows_analyzer, yara_scanner,
)
from app.utils.logging import get_logger
from app.utils.timestamps import utc_now

logger = get_logger(__name__)

# Which modules run for which evidence family.
MODULES_BY_TYPE: Dict[str, List[str]] = {
    "windows_eventlog": ["file", "windows", "ioc", "rules", "yara"],
    "linux_log": ["file", "linux", "persistence", "ioc", "rules", "yara"],
    "text_log": ["file", "linux", "persistence", "ioc", "rules", "yara"],
    "csv_log": ["file", "windows", "process", "persistence", "ioc", "rules"],
    "json_log": ["file", "windows", "process", "ioc", "rules"],
    "xml_log": ["file", "ioc", "rules"],
    "persistence_artifact": ["file", "persistence", "ioc", "rules", "yara"],
    "script": ["file", "ioc", "rules", "yara", "persistence"],
    "executable": ["file", "yara", "ioc"],
    "binary": ["file", "yara"],
    "archive": ["file"],
    "network_capture": ["file"],
    "memory_image": ["file"],
    "yara_rule": ["file"],
    "unknown": ["file", "ioc", "rules"],
}

_TEXT_TYPES = {"linux_log", "text_log", "csv_log", "json_log", "xml_log", "script",
               "persistence_artifact", "windows_eventlog", "unknown"}


@dataclass
class ModuleOutcome:
    """Result of one module running against one evidence item."""

    module: str
    findings_created: int = 0
    details: Dict[str, Any] = field(default_factory=dict)
    limitations: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


@dataclass
class EvidenceAnalysisReport:
    """Everything produced for a single evidence item."""

    evidence_id: str
    evidence_type: str
    integrity_verified: bool
    modules: List[ModuleOutcome] = field(default_factory=list)
    findings_created: int = 0
    iocs_recorded: int = 0
    timeline_events: int = 0
    limitations: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "evidence_type": self.evidence_type,
            "integrity_verified": self.integrity_verified,
            "findings_created": self.findings_created,
            "iocs_recorded": self.iocs_recorded,
            "timeline_events": self.timeline_events,
            "modules": [
                {
                    "module": m.module,
                    "findings_created": m.findings_created,
                    "details": m.details,
                    "limitations": m.limitations,
                    "errors": m.errors,
                }
                for m in self.modules
            ],
            "limitations": self.limitations,
            "errors": self.errors,
        }


def _severity(value: Any) -> Severity:
    return value if isinstance(value, Severity) else Severity(str(value).lower())


def _confidence(value: Any) -> Confidence:
    return value if isinstance(value, Confidence) else Confidence(str(value).lower())


def _finding_class(confidence: Confidence, category: str) -> FindingClass:
    if category == "informational":
        return FindingClass.CONFIRMED_EVIDENCE
    if confidence in (Confidence.CONFIRMED, Confidence.HIGH):
        return FindingClass.CONFIRMED_EVIDENCE
    if confidence == Confidence.UNVERIFIED:
        return FindingClass.HYPOTHESIS
    return FindingClass.SUSPICIOUS_INDICATOR


_RISK_BY_SEVERITY = {
    Severity.INFORMATIONAL: 5.0, Severity.LOW: 20.0, Severity.MEDIUM: 45.0,
    Severity.HIGH: 70.0, Severity.CRITICAL: 90.0,
}
_CONFIDENCE_FACTOR = {
    Confidence.UNVERIFIED: 0.2, Confidence.LOW: 0.4, Confidence.MEDIUM: 0.65,
    Confidence.HIGH: 0.85, Confidence.CONFIRMED: 1.0,
}


def _persist_finding(
    session: Session,
    investigation: Investigation,
    evidence: Optional[Evidence],
    module: str,
    payload: Dict[str, Any],
) -> ForensicFinding:
    """Store one finding and its ATT&CK mappings."""
    severity = _severity(payload.get("severity", Severity.INFORMATIONAL))
    confidence = _confidence(payload.get("confidence", Confidence.LOW))
    category = str(payload.get("indicator_category", "informational"))
    risk = _RISK_BY_SEVERITY[severity] * _CONFIDENCE_FACTOR[confidence]

    extra = dict(payload.get("extra") or {})
    extra["indicator_category"] = category

    finding = repo.add_finding(
        session,
        investigation_id=investigation.id,
        evidence_id=evidence.id if evidence else None,
        title=str(payload.get("title", "Untitled finding")),
        module=module,
        description=str(payload.get("description", "")),
        detection_reason=str(payload.get("detection_reason", "")),
        finding_class=_finding_class(confidence, category),
        severity=severity,
        confidence=confidence,
        risk_score=risk,
        extra=extra,
        event_id=payload.get("event_id"),
        username=payload.get("username"),
        hostname=payload.get("hostname"),
        source_ip=payload.get("source_ip"),
        process_name=payload.get("process_name"),
        file_path=payload.get("file_path"),
        raw_reference=payload.get("raw_reference"),
        occurred_at=payload.get("occurred_at"),
        timestamp_uncertain=bool(payload.get("timestamp_uncertain", False)),
    )

    for mapping in map_finding(
        indicator_category=category,
        title=finding.title,
        description=finding.description,
        detection_reason=finding.detection_reason,
        finding_confidence=confidence,
        supporting_evidence=(
            f"{evidence.evidence_id} ({evidence.original_filename})" if evidence
            else "case-level correlation"
        ),
        source_finding=finding.finding_id,
    ):
        repo.add_mitre_mapping(
            session,
            investigation_id=investigation.id,
            finding_id=finding.id,
            technique_id=mapping.technique_id,
            technique_name=mapping.technique_name,
            tactic=mapping.tactic,
            rationale=mapping.rationale,
            confidence=mapping.confidence,
            supporting_evidence=mapping.supporting_evidence,
        )
    return finding


def _store_timeline_entries(
    session: Session,
    investigation: Investigation,
    entries: Sequence[TimelineEntry],
    evidence: Optional[Evidence] = None,
) -> int:
    """Persist timeline entries for a case."""
    stored = 0
    for entry in entries:
        repo.add_timeline_event(
            session,
            investigation_id=investigation.id,
            evidence_id=evidence.id if evidence else None,
            occurred_at=entry.occurred_at,
            original_timestamp=entry.original_timestamp,
            original_timezone=entry.original_timezone,
            timestamp_uncertain=entry.timestamp_uncertain,
            event_type=entry.event_type,
            source=entry.source,
            description=entry.description[:2000],
            severity=entry.severity,
            username=entry.username,
            hostname=entry.hostname,
            source_ip=entry.source_ip,
            raw_reference=entry.raw_reference,
        )
        stored += 1
    return stored


def analyze_evidence(
    session: Session,
    investigation: Investigation,
    evidence: Evidence,
    actor: str = "analyst",
    run_yara: bool = True,
) -> EvidenceAnalysisReport:
    """Run every applicable module against one evidence item."""
    report = EvidenceAnalysisReport(
        evidence_id=evidence.evidence_id,
        evidence_type=evidence.evidence_type,
        integrity_verified=False,
    )
    path = Path(evidence.stored_path)

    # 1. Integrity check before any analysis touches the file.
    integrity = verify_evidence(session, evidence, actor=actor, stage="pre_analysis")
    report.integrity_verified = bool(integrity["verified"])
    if not report.integrity_verified:
        report.errors.append(
            f"Integrity check failed before analysis: {integrity['reason']}"
        )
        repo.mark_evidence_status(
            session, evidence, EvidenceStatus.PARSE_FAILED, integrity["reason"]
        )
        return report

    if not path.is_file():
        report.errors.append(f"stored evidence file is missing: {path}")
        repo.mark_evidence_status(session, evidence, EvidenceStatus.PARSE_FAILED,
                                  "stored file missing")
        return report

    modules = MODULES_BY_TYPE.get(evidence.evidence_type, MODULES_BY_TYPE["unknown"])
    repo.add_custody_record(
        session, investigation.id, evidence.id, "analysis_started", actor=actor,
        details=f"Modules queued: {', '.join(modules)}",
        hash_at_action=evidence.sha256,
    )

    timeline_entries: List[TimelineEntry] = []
    text: Optional[str] = None
    if evidence.evidence_type in _TEXT_TYPES:
        try:
            text = ioc_extractor.read_text_safely(path)
        except OSError as exc:
            report.errors.append(f"could not read text content: {exc}")

    # 2. Static file analysis
    if "file" in modules:
        outcome = ModuleOutcome(module="file_analyzer")
        try:
            result = file_analyzer.analyze_file(path, evidence_label=evidence.evidence_id)
            outcome.details = {
                "signature": result.signature,
                "is_executable": result.is_executable,
                "metadata": result.metadata,
                "hashes": result.hashes,
                "strings_found": result.strings_found,
            }
            outcome.errors.extend(result.errors)
            for detection in result.detections:
                payload = detection.as_dict()
                payload.update({
                    "severity": detection.severity,
                    "confidence": detection.confidence,
                    "detection_reason": detection.reason,
                    "description": detection.detail or detection.reason,
                    "file_path": str(path),
                    "raw_reference": evidence.original_filename,
                })
                _persist_finding(session, investigation, evidence, "file_analyzer", payload)
                outcome.findings_created += 1
        except Exception as exc:  # pragma: no cover - defensive
            outcome.errors.append(str(exc))
            logger.warning("file_analyzer failed on %s: %s", evidence.evidence_id, exc)
        report.modules.append(outcome)

    # 2b. Prompt-injection screening of evidence text.
    #     Runs whether or not an LLM is configured: instruction-shaped content
    #     inside evidence is a forensic artefact in its own right.
    if text is not None:
        outcome = ModuleOutcome(module="prompt_injection_screen")
        try:
            from app.ai import sanitizer

            detections = sanitizer.detect_injection(text)
            outcome.details = {"patterns_found": sorted({d["pattern"] for d in detections}),
                               "detection_count": len(detections)}
            if detections:
                _persist_finding(
                    session, investigation, evidence, "prompt_injection_screen",
                    sanitizer.injection_finding(detections, evidence.original_filename),
                )
                outcome.findings_created += 1
        except Exception as exc:
            outcome.errors.append(str(exc))
            logger.warning("prompt_injection_screen failed on %s: %s",
                           evidence.evidence_id, exc)
        report.modules.append(outcome)

    # 3. Windows event log analysis
    if "windows" in modules:
        outcome = ModuleOutcome(module="windows_analyzer")
        try:
            result = windows_analyzer.analyze_file(path)
            outcome.details = {"statistics": result.statistics,
                               "parser": result.parse_result.parser}
            outcome.limitations.extend(result.limitations)
            outcome.errors.extend(result.errors)
            for finding in result.findings:
                payload = finding.as_dict()
                payload.update({"severity": finding.severity,
                                "confidence": finding.confidence,
                                "occurred_at": finding.occurred_at})
                _persist_finding(session, investigation, evidence,
                                 "windows_analyzer", payload)
                outcome.findings_created += 1
            timeline_entries.extend(
                windows_analyzer.to_timeline_entries(result, evidence.evidence_id)
            )
        except Exception as exc:
            outcome.errors.append(str(exc))
            logger.warning("windows_analyzer failed on %s: %s", evidence.evidence_id, exc)
        report.modules.append(outcome)

    # 4. Linux log analysis
    if "linux" in modules and text is not None:
        outcome = ModuleOutcome(module="linux_analyzer")
        try:
            result = linux_analyzer.analyze_text(text, source=evidence.original_filename)
            outcome.details = {"statistics": result.statistics,
                               "parsed_events": len(result.parsed_events),
                               "unparsed_lines": result.unparsed_lines}
            outcome.errors.extend(result.errors)
            for finding in result.findings:
                payload = finding.as_dict()
                payload.update({"severity": finding.severity,
                                "confidence": finding.confidence,
                                "occurred_at": finding.occurred_at})
                _persist_finding(session, investigation, evidence, "linux_analyzer", payload)
                outcome.findings_created += 1
            timeline_entries.extend(
                linux_analyzer.to_timeline_entries(result, evidence.evidence_id)
            )
        except Exception as exc:
            outcome.errors.append(str(exc))
            logger.warning("linux_analyzer failed on %s: %s", evidence.evidence_id, exc)
        report.modules.append(outcome)

    # 5. Process analysis
    if "process" in modules:
        outcome = ModuleOutcome(module="process_analyzer")
        try:
            result = process_analyzer.parse_process_listing(path)
            outcome.details = {"process_count": len(result.processes)}
            outcome.limitations.extend(result.limitations)
            outcome.errors.extend(result.errors)
            for finding in result.findings:
                payload = finding.as_dict()
                payload.update({"severity": finding.severity,
                                "confidence": finding.confidence,
                                "occurred_at": finding.occurred_at})
                _persist_finding(session, investigation, evidence,
                                 "process_analyzer", payload)
                outcome.findings_created += 1
            timeline_entries.extend(
                process_analyzer.to_timeline_entries(result, evidence.evidence_id)
            )
        except Exception as exc:
            outcome.errors.append(str(exc))
            logger.warning("process_analyzer failed on %s: %s", evidence.evidence_id, exc)
        report.modules.append(outcome)

    # 6. Persistence artefact analysis
    if "persistence" in modules and text is not None:
        outcome = ModuleOutcome(module="persistence_analyzer")
        try:
            result = persistence_analyzer.analyze_text(
                text, source=evidence.original_filename, hint=evidence.original_filename
            )
            outcome.details = {"artifact_count": len(result.artifacts)}
            outcome.limitations.extend(result.limitations)
            outcome.errors.extend(result.errors)
            for finding in result.findings:
                payload = finding.as_dict()
                payload.update({"severity": finding.severity,
                                "confidence": finding.confidence})
                _persist_finding(session, investigation, evidence,
                                 "persistence_analyzer", payload)
                outcome.findings_created += 1
            timeline_entries.extend(
                persistence_analyzer.to_timeline_entries(result, evidence.evidence_id)
            )
        except Exception as exc:
            outcome.errors.append(str(exc))
            logger.warning("persistence_analyzer failed on %s: %s",
                           evidence.evidence_id, exc)
        report.modules.append(outcome)

    # 7. IOC extraction and local indicator matching
    if "ioc" in modules and text is not None:
        outcome = ModuleOutcome(module="ioc_extractor")
        try:
            iocs = ioc_extractor.extract_iocs(text, source_evidence=evidence.original_filename)
            for ioc in iocs:
                repo.upsert_ioc(
                    session,
                    investigation_id=investigation.id,
                    ioc_type=ioc.ioc_type,
                    value=ioc.value,
                    evidence_id=evidence.id,
                    source_evidence=evidence.original_filename,
                    observed_at=ioc.first_seen,
                    occurrences=ioc.occurrences,
                    confidence=ioc.confidence,
                    is_public=ioc.is_public,
                    context=ioc.context,
                )
                report.iocs_recorded += 1
            outcome.details = {"ioc_count": len(iocs),
                               "by_type": ioc_extractor.summarise(iocs)}

            for match in ioc_detection.match_iocs(iocs):
                _persist_finding(session, investigation, evidence,
                                 "ioc_detection", match.as_finding())
                outcome.findings_created += 1
            for observation in ioc_detection.suspicious_ioc_patterns(iocs):
                _persist_finding(session, investigation, evidence,
                                 "ioc_detection", observation)
                outcome.findings_created += 1
        except Exception as exc:
            outcome.errors.append(str(exc))
            logger.warning("ioc_extractor failed on %s: %s", evidence.evidence_id, exc)
        report.modules.append(outcome)

    # 8. Configurable rule engine
    if "rules" in modules and text is not None:
        outcome = ModuleOutcome(module="rules_engine")
        try:
            hits = rules_engine.evaluate_text(
                text, evidence_type=evidence.evidence_type,
                source=evidence.original_filename,
            )
            for hit in hits:
                _persist_finding(session, investigation, evidence,
                                 "rules_engine", hit.as_finding())
                outcome.findings_created += 1
            outcome.details = {"rule_hits": len(hits),
                               "rules_evaluated": len(rules_engine.load_rules())}
        except Exception as exc:
            outcome.errors.append(str(exc))
            logger.warning("rules_engine failed on %s: %s", evidence.evidence_id, exc)
        report.modules.append(outcome)

    # 9. YARA scanning
    if "yara" in modules and run_yara:
        outcome = ModuleOutcome(module="yara_scanner")
        try:
            result = yara_scanner.scan_file(path)
            outcome.details = {"rules_loaded": result.rules_loaded,
                               "matches": len(result.matches)}
            outcome.limitations.extend(result.limitations)
            outcome.errors.extend(result.errors)
            for match in result.matches:
                payload = {
                    "title": f"YARA rule matched: {match.rule_name}",
                    "description": (
                        f"{match.description}\nMatched strings: "
                        + "; ".join(match.matched_strings[:5])
                    ),
                    "detection_reason": (
                        f"Static YARA scan matched rule '{match.rule_name}'"
                        + (f" (reference: {match.reference})" if match.reference else "")
                        + ". The file was read only - it was never executed."
                    ),
                    "severity": match.severity,
                    "confidence": match.confidence,
                    "indicator_category": _yara_category(match.rule_name),
                    "file_path": match.file_path,
                    "raw_reference": evidence.original_filename,
                    "extra": {"rule": match.rule_name, "tags": match.tags,
                              "meta": match.meta},
                }
                _persist_finding(session, investigation, evidence, "yara_scanner", payload)
                outcome.findings_created += 1
        except Exception as exc:
            outcome.errors.append(str(exc))
            logger.warning("yara_scanner failed on %s: %s", evidence.evidence_id, exc)
        report.modules.append(outcome)

    # 10. Persist timeline entries
    report.timeline_events = _store_timeline_entries(
        session, investigation, timeline_entries, evidence
    )

    report.findings_created = sum(m.findings_created for m in report.modules)
    for module_outcome in report.modules:
        report.limitations.extend(module_outcome.limitations)
        report.errors.extend(module_outcome.errors)

    # 11. Post-analysis integrity check - proves nothing modified the original.
    post = verify_evidence(session, evidence, actor=actor, stage="post_analysis")
    if not post["verified"]:
        report.errors.append(
            "Post-analysis integrity check failed - the stored original changed during "
            "analysis, which should never happen. Investigate the storage path."
        )

    status = EvidenceStatus.ANALYZED if report.findings_created or not report.errors \
        else EvidenceStatus.PARSE_FAILED
    repo.mark_evidence_status(
        session, evidence, status,
        "; ".join(report.errors[:3]) if report.errors else None,
    )
    repo.add_custody_record(
        session, investigation.id, evidence.id, "analysis_completed", actor=actor,
        details=(
            f"{report.findings_created} finding(s), {report.iocs_recorded} IOC(s), "
            f"{report.timeline_events} timeline event(s)"
        ),
        hash_at_action=post.get("current_sha256"),
    )
    logger.info("Analysed %s: %d findings", evidence.evidence_id, report.findings_created)
    return report


def _yara_category(rule_name: str) -> str:
    """Map a YARA rule name to an indicator category for scoring."""
    name = rule_name.lower()
    if "credential" in name:
        return "credential_access"
    if "persistence" in name or "scheduled" in name or "account" in name:
        return "persistence"
    if "reverse_shell" in name or "c2" in name:
        return "lateral_movement"
    if "exfil" in name or "archive" in name:
        return "exfiltration"
    if "discovery" in name or "enumeration" in name:
        return "reconnaissance"
    if ("encoded" in name or "packed" in name or "obfusc" in name or "anti" in name
            or "temp" in name or "history" in name or "shadow" in name
            or "defender" in name or "bypass" in name):
        return "defense_evasion"
    if "download" in name or "powershell" in name or "shell" in name:
        return "execution"
    return "suspicious_file"


def analyze_case(
    session: Session,
    investigation: Investigation,
    actor: str = "analyst",
    rebuild_timeline: bool = True,
) -> Dict[str, Any]:
    """Analyse every registered evidence item, then correlate at case level."""
    evidence_items = repo.list_evidence(session, investigation.id)
    if rebuild_timeline:
        removed = repo.clear_timeline(session, investigation.id)
        logger.info("Cleared %d previous timeline event(s) for %s",
                    removed, investigation.case_id)

    reports: List[EvidenceAnalysisReport] = []
    for evidence in evidence_items:
        reports.append(analyze_evidence(session, investigation, evidence, actor=actor))

    correlation = correlate_case(session, investigation)
    summary = {
        "case_id": investigation.case_id,
        "evidence_analysed": len(reports),
        "findings_created": sum(r.findings_created for r in reports),
        "iocs_recorded": sum(r.iocs_recorded for r in reports),
        "timeline_events": sum(r.timeline_events for r in reports),
        "evidence_reports": [r.as_dict() for r in reports],
        "correlation": correlation,
        "analysed_at": utc_now().isoformat(),
    }
    return summary


def case_timeline_entries(session: Session, investigation: Investigation
                          ) -> List[TimelineEntry]:
    """Rebuild in-memory timeline entries from stored events."""
    entries: List[TimelineEntry] = []
    for event in repo.list_timeline(session, investigation.id):
        entries.append(TimelineEntry(
            occurred_at=event.occurred_at,
            event_type=event.event_type,
            source=event.source,
            description=event.description,
            severity=event.severity,
            original_timestamp=event.original_timestamp,
            original_timezone=event.original_timezone,
            timestamp_uncertain=event.timestamp_uncertain,
            username=event.username,
            hostname=event.hostname,
            source_ip=event.source_ip,
            raw_reference=event.raw_reference,
        ))
    return entries


def correlate_case(
    session: Session, investigation: Investigation, asset_importance: str = "unknown"
) -> Dict[str, Any]:
    """Correlate stored findings into alerts and produce the case assessment."""
    findings = repo.list_findings(session, investigation.id)
    payloads = [
        {
            "finding_id": f.finding_id,
            "title": f.title,
            "description": f.description,
            "detection_reason": f.detection_reason,
            "severity": f.severity,
            "confidence": f.confidence,
            "indicator_category": (
                json.loads(f.extra_json).get("indicator_category", "informational")
                if f.extra_json else "informational"
            ),
        }
        for f in findings
    ]
    timeline = case_timeline_entries(session, investigation)
    alerts = correlate_findings(payloads, timeline, asset_importance=asset_importance)

    created = 0
    for alert in alerts:
        stored = repo.add_alert(
            session,
            investigation_id=investigation.id,
            title=alert.title,
            description=alert.description,
            severity=alert.severity,
            confidence=alert.confidence,
            risk_score=alert.risk_score,
            rationale=alert.rationale,
            related_finding_ids=alert.related_findings,
            dedup_key=alert.dedup_key,
        )
        if stored is not None:
            created += 1

    assessment = overall_assessment(alerts, asset_importance=asset_importance)
    sequences = find_correlations(timeline)
    return {
        "alerts_created": created,
        "alerts_total": len(alerts),
        "alerts": [a.as_dict() for a in alerts],
        "case_severity": assessment.as_dict(),
        "timeline_summary": summarise_timeline(timeline),
        "correlated_sequences": sequences,
        "evidence_gaps": timeline_gaps(timeline),
        "hypotheses": build_hypotheses(payloads, timeline),
        "recommendations": recommendations(alerts),
    }
