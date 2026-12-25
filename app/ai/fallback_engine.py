"""Local rule-based investigation engine.

This is the default engine.  It produces a complete investigation from the
deterministic analysis results already stored in the database, with no network
access and no API key.  Its output has the same shape as the LLM-backed agents
so the dashboard and reports do not care which engine ran.
"""
from __future__ import annotations

import json
from collections import defaultdict
from typing import Any, Dict, List, Optional, Sequence

from app.core.severity_engine import case_severity
from app.database.models import Confidence, FindingClass, Severity
from app.detection.suspicious_activity import (
    build_hypotheses, correlate_findings, recommendations,
)
from app.utils.logging import get_logger

logger = get_logger(__name__)

_SEVERITY_RANK = {
    Severity.INFORMATIONAL: 0, Severity.LOW: 1, Severity.MEDIUM: 2,
    Severity.HIGH: 3, Severity.CRITICAL: 4,
}

_CLASS_LABEL = {
    FindingClass.CONFIRMED_EVIDENCE: "confirmed_evidence",
    FindingClass.SUSPICIOUS_INDICATOR: "suspicious_indicator",
    FindingClass.HYPOTHESIS: "hypothesis",
}


def _category(finding: Dict[str, Any]) -> str:
    return str(finding.get("indicator_category", "informational"))


def evidence_observations(state: Dict[str, Any]) -> Dict[str, Any]:
    """Evidence Analysis Agent - local implementation."""
    evidence = state.get("evidence", [])
    findings = state.get("findings", [])
    observations: List[Dict[str, Any]] = []

    unparsed = [e for e in evidence if e.get("status") in {"parse_failed", "unsupported"}]
    analysed = [e for e in evidence if e.get("status") == "analyzed"]
    synthetic = [e for e in evidence if e.get("is_synthetic")]

    observations.append({
        "statement": (
            f"{len(evidence)} evidence item(s) are registered; {len(analysed)} were "
            f"analysed successfully and {len(unparsed)} could not be parsed."
        ),
        "classification": "confirmed_evidence",
        "evidence_refs": [e["evidence_id"] for e in evidence][:40],
        "reason": "Counted directly from the case evidence inventory.",
    })

    if synthetic:
        observations.append({
            "statement": (
                f"{len(synthetic)} evidence item(s) are marked as synthetic demonstration "
                "data and must not be treated as real incident evidence."
            ),
            "classification": "confirmed_evidence",
            "evidence_refs": [e["evidence_id"] for e in synthetic][:40],
            "reason": "The synthetic flag was set when the evidence was registered.",
        })

    by_module: Dict[str, int] = defaultdict(int)
    for finding in findings:
        by_module[str(finding.get("module", "unknown"))] += 1
    file_findings = [f for f in findings if f.get("module") == "file_analyzer"]
    if file_findings:
        observations.append({
            "statement": (
                f"Static file analysis produced {len(file_findings)} observation(s), "
                "including extension, signature and content-string checks."
            ),
            "classification": "suspicious_indicator",
            "evidence_refs": [f["finding_id"] for f in file_findings][:20],
            "reason": "Each observation records the specific property that triggered it.",
        })

    integrity_failures = [e for e in evidence if e.get("integrity_verified") is False]
    gaps: List[str] = []
    if unparsed:
        gaps.append(
            f"{len(unparsed)} evidence item(s) could not be parsed: "
            + ", ".join(f"{e['evidence_id']} ({e.get('parse_error', 'reason not recorded')})"
                        for e in unparsed[:5])
        )
    if integrity_failures:
        gaps.append(
            f"{len(integrity_failures)} evidence item(s) failed integrity verification"
        )
    if not any(e.get("evidence_type") == "memory_image" for e in evidence):
        gaps.append("no memory image supplied; in-memory activity cannot be assessed")
    if not any(e.get("evidence_type") == "network_capture" for e in evidence):
        gaps.append("no network capture supplied; traffic volumes cannot be confirmed")

    return {
        "agent": "evidence_agent",
        "engine": "rule_based_fallback",
        "observations": observations,
        "evidence_gaps": gaps,
        "statistics": {"findings_by_module": dict(by_module)},
        "prompt_injection_detected": bool(state.get("prompt_injection_detected")),
    }


def log_observations(state: Dict[str, Any]) -> Dict[str, Any]:
    """Log Investigation Agent - local implementation."""
    findings = state.get("findings", [])
    log_findings = [f for f in findings
                    if f.get("module") in {"windows_analyzer", "linux_analyzer",
                                           "rules_engine"}]
    observations: List[Dict[str, Any]] = []
    for finding in sorted(
        log_findings,
        key=lambda f: -_SEVERITY_RANK.get(Severity(str(f.get("severity", "informational"))), 0),
    )[:15]:
        observations.append({
            "statement": finding.get("title", ""),
            "classification": finding.get("finding_class", "suspicious_indicator"),
            "evidence_refs": [finding.get("finding_id")],
            "reason": finding.get("detection_reason", ""),
        })

    correlations: List[Dict[str, Any]] = []
    for sequence in state.get("correlated_sequences", [])[:10]:
        correlations.append({
            "description": (
                f"{sequence['pattern']}: {sequence['first_event']['description']} then "
                f"{sequence['second_event']['description']} "
                f"({sequence['gap_seconds']}s apart)"
            ),
            "finding_refs": [],
            "explanation": sequence.get("explanation", ""),
        })

    auth_findings = [f for f in log_findings
                     if _category(f) in {"brute_force", "suspicious_authentication"}]
    return {
        "agent": "log_analysis_agent",
        "engine": "rule_based_fallback",
        "observations": observations,
        "correlations": correlations,
        "statistics": {
            "log_findings": len(log_findings),
            "authentication_findings": len(auth_findings),
        },
        "prompt_injection_detected": bool(state.get("prompt_injection_detected")),
    }


def ioc_observations(state: Dict[str, Any]) -> Dict[str, Any]:
    """IOC Investigation Agent - local implementation."""
    iocs = state.get("iocs", [])
    public = [i for i in iocs if i.get("is_public")]
    non_public = [i for i in iocs if not i.get("is_public")]
    matches = [f for f in state.get("findings", [])
               if f.get("module") == "ioc_detection"
               and _category(f) == "malicious_ioc_match"]

    observations = [{
        "statement": (
            f"{len(iocs)} unique indicator(s) were extracted; {len(public)} are publicly "
            f"routable and {len(non_public)} are private, loopback, reserved or "
            "documentation values that are excluded from external lookups."
        ),
        "classification": "confirmed_evidence",
        "evidence_refs": [i["value"] for i in iocs][:30],
        "reason": "Each indicator was classified by address scope during extraction.",
    }]
    if matches:
        observations.append({
            "statement": f"{len(matches)} indicator(s) matched the local indicator list.",
            "classification": "suspicious_indicator",
            "evidence_refs": [f["finding_id"] for f in matches],
            "reason": "Values were compared with the locally held indicator lists only; "
                      "no external service was contacted.",
        })

    priority = sorted(
        public, key=lambda i: -int(i.get("occurrences", 0))
    )[:10]
    return {
        "agent": "ioc_agent",
        "engine": "rule_based_fallback",
        "observations": observations,
        "priority_indicators": [
            {
                "value": i["value"],
                "type": i["ioc_type"],
                "why": (
                    f"observed {i.get('occurrences', 0)} time(s) in "
                    f"{i.get('source_evidence') or 'case evidence'}"
                ),
            }
            for i in priority
        ],
        "excluded_from_enrichment": [i["value"] for i in non_public][:30],
        "prompt_injection_detected": bool(state.get("prompt_injection_detected")),
    }


def hunting_hypotheses(state: Dict[str, Any]) -> Dict[str, Any]:
    """Threat Hunting Agent - local implementation."""
    findings = state.get("findings", [])
    timeline = state.get("timeline_entries", [])
    return {
        "agent": "threat_hunting_agent",
        "engine": "rule_based_fallback",
        "hypotheses": build_hypotheses(findings, timeline),
        "prompt_injection_detected": bool(state.get("prompt_injection_detected")),
    }


def mitre_assessment(state: Dict[str, Any]) -> Dict[str, Any]:
    """MITRE ATT&CK Agent - local implementation."""
    mappings = state.get("mitre_mappings", [])
    by_tactic: Dict[str, List[str]] = defaultdict(list)
    assessments: List[Dict[str, Any]] = []
    for mapping in mappings:
        label = f"{mapping['technique_id']} - {mapping['technique_name']}"
        for tactic in str(mapping.get("tactic", "unknown")).split(", "):
            if label not in by_tactic[tactic]:
                by_tactic[tactic].append(label)
        assessments.append({
            "technique_id": mapping["technique_id"],
            "technique_name": mapping["technique_name"],
            "tactic": mapping.get("tactic"),
            "agree": True,
            "reason": mapping.get("rationale", ""),
            "confidence": mapping.get("confidence"),
            "finding_refs": [mapping.get("supporting_evidence")],
        })
    return {
        "agent": "mitre_agent",
        "engine": "rule_based_fallback",
        "assessments": assessments,
        "tactic_coverage": {k: v for k, v in sorted(by_tactic.items())},
        "note": (
            "Mappings come from the deterministic mapper, which only emits a technique "
            "when the finding text or category supports it."
        ),
        "prompt_injection_detected": bool(state.get("prompt_injection_detected")),
    }


def correlation_narrative(state: Dict[str, Any]) -> Dict[str, Any]:
    """Correlation Agent - local implementation."""
    timeline = state.get("timeline_entries", [])
    narrative: List[Dict[str, Any]] = []
    unestablished: List[str] = []

    significant = [
        e for e in timeline
        if e.get("severity") not in {"informational"} or e.get("event_type") in {
            "persistence", "privilege_escalation", "account_created", "service_installed",
        }
    ] or timeline

    step = 1
    for entry in significant[:40]:
        if entry.get("occurred_at") is None:
            unestablished.append(
                f"{entry.get('description', 'event')} (source {entry.get('source')}) has no "
                "usable timestamp, so its position in the sequence is unknown"
            )
            continue
        narrative.append({
            "step": step,
            "when": entry.get("occurred_at"),
            "what": entry.get("description"),
            "classification": (
                "confirmed_evidence" if not entry.get("timestamp_uncertain")
                else "suspicious_indicator"
            ),
            "evidence_refs": [entry.get("raw_reference")] if entry.get("raw_reference") else [],
            "source": entry.get("source"),
            "severity": entry.get("severity"),
        })
        step += 1

    for entry in significant:
        if entry.get("timestamp_uncertain") and entry.get("occurred_at"):
            unestablished.append(
                f"{entry.get('description', 'event')}: the year was inferred because the "
                "source timestamp did not include one"
            )

    return {
        "agent": "correlation_agent",
        "engine": "rule_based_fallback",
        "attack_narrative": narrative,
        "unestablished_ordering": sorted(set(unestablished))[:15],
        "attack_stages": state.get("timeline_summary", {}).get("attack_stages", []),
        "evidence_gaps": state.get("evidence_gaps", []),
        "prompt_injection_detected": bool(state.get("prompt_injection_detected")),
    }


def reporting_summary(state: Dict[str, Any]) -> Dict[str, Any]:
    """Incident Reporting Agent - local implementation."""
    findings = state.get("findings", [])
    alerts = state.get("alerts", [])
    case = state.get("case", {})
    assessment = state.get("case_severity", {})

    confirmed = [f for f in findings if f.get("finding_class") == "confirmed_evidence"
                 and _category(f) != "informational"]
    indicators = [f for f in findings if f.get("finding_class") == "suspicious_indicator"]
    hypotheses = [f for f in findings if f.get("finding_class") == "hypothesis"]
    stages = state.get("timeline_summary", {}).get("attack_stages", [])

    severity_label = str(assessment.get("severity", "informational")).upper()
    confidence_label = str(assessment.get("confidence", "unverified"))

    parts = [
        f"Case {case.get('case_id', 'unknown')} ('{case.get('title', 'untitled')}') was "
        f"assessed at {severity_label} severity with {confidence_label} confidence.",
        f"Analysis of {state.get('evidence_count', 0)} evidence item(s) produced "
        f"{len(findings)} finding(s): {len(confirmed)} supported directly by evidence, "
        f"{len(indicators)} suspicious indicator(s) and {len(hypotheses)} hypothesis/es.",
    ]
    if stages:
        parts.append(
            "Activity spans the following stages: " + ", ".join(stages).replace("_", " ") + "."
        )
    top_alerts = sorted(alerts, key=lambda a: -float(a.get("risk_score", 0)))[:3]
    if top_alerts:
        parts.append(
            "The highest-risk alerts are: "
            + "; ".join(f"{a['title']} ({a['severity']})" for a in top_alerts) + "."
        )
    else:
        parts.append("No alert exceeded the informational threshold.")
    if state.get("prompt_injection_detected"):
        parts.append(
            "Note: evidence in this case contains text shaped like instructions to an AI "
            "system. It was neutralised before processing and recorded as a finding."
        )
    parts.append(
        "This summary was produced by the local rule-based engine from deterministic "
        "analysis results; no content was generated by a language model."
    )

    key_findings = [
        {
            "statement": f.get("title", ""),
            "classification": f.get("finding_class", "suspicious_indicator"),
            "severity": f.get("severity"),
            "evidence_refs": [f.get("finding_id")],
            "reason": f.get("detection_reason", "")[:400],
        }
        for f in sorted(
            [f for f in findings if _category(f) != "informational"],
            key=lambda f: -float(f.get("risk_score", 0)),
        )[:12]
    ]

    limitations = list(assessment.get("limitations", []))
    limitations.extend(state.get("evidence_gaps", []))
    limitations.append(
        "Findings describe what the supplied evidence shows. Absence of evidence for an "
        "activity is not evidence that it did not occur."
    )

    return {
        "agent": "reporting_agent",
        "engine": "rule_based_fallback",
        "executive_summary": " ".join(parts),
        "key_findings": key_findings,
        "recommendations": (
            state.get("recommendations")
            or recommendations(state.get("alert_objects", []))
        ),
        "limitations": sorted(set(limitations))[:12],
        "prompt_injection_detected": bool(state.get("prompt_injection_detected")),
    }


# Words that carry no retrieval value; without this filter a question like
# "what did the firmware report" matches every finding through "the".
_STOPWORDS = {
    "the", "and", "for", "was", "were", "are", "has", "have", "had", "did", "does",
    "what", "when", "who", "whom", "which", "where", "why", "how", "this", "that",
    "these", "those", "there", "from", "with", "into", "about", "any", "all", "can",
    "could", "would", "should", "its", "our", "your", "their", "his", "her", "them",
    "you", "they", "but", "not", "than", "then", "also", "been", "being", "will",
    "shall", "may", "might", "must", "show", "tell", "give", "list", "find", "happen",
    "happened", "occurred", "please", "need", "want", "know", "look", "see", "case",
}


def answer_question(state: Dict[str, Any], question: str) -> Dict[str, Any]:
    """Answer an analyst question from stored case data, without a model.

    The local engine performs keyword retrieval over the case's findings,
    indicators and timeline, and says plainly when the data does not answer.
    """
    question_lower = (question or "").lower()
    tokens = "".join(
        c if c.isalnum() or c in ".:-_/" else " " for c in question_lower
    ).split()
    terms = [token for token in tokens if len(token) > 2 and token not in _STOPWORDS]
    if not terms:
        return {
            "answer": "No searchable terms were found in the question.",
            "classification": "not_answerable",
            "evidence_refs": [],
            "missing_evidence": ["a more specific question"],
            "engine": "rule_based_fallback",
        }

    def score(text: str) -> int:
        lowered = (text or "").lower()
        return sum(1 for term in terms if term in lowered)

    scored_findings = sorted(
        (
            (score(" ".join([f.get("title", ""), f.get("description", ""),
                             f.get("detection_reason", ""), str(f.get("username", "")),
                             str(f.get("source_ip", ""))])), f)
            for f in state.get("findings", [])
        ),
        key=lambda pair: -pair[0],
    )
    # With several content terms, one incidental word match is not an answer.
    # Requiring two distinct term matches keeps the engine honest about what it
    # can and cannot answer from the stored data.
    minimum_score = 2 if len(terms) >= 3 else 1
    hits = [f for hit_score, f in scored_findings if hit_score >= minimum_score][:8]

    ioc_hits = [i for i in state.get("iocs", []) if score(i.get("value", "")) > 0][:10]
    timeline_hits = [
        e for e in state.get("timeline_entries", [])
        if score(" ".join([e.get("description", ""), str(e.get("username", "")),
                           str(e.get("source_ip", ""))])) >= minimum_score
    ][:10]

    if not hits and not ioc_hits and not timeline_hits:
        return {
            "answer": (
                "The case data does not contain information that answers this question. "
                f"Searched {len(state.get('findings', []))} finding(s), "
                f"{len(state.get('iocs', []))} indicator(s) and "
                f"{len(state.get('timeline_entries', []))} timeline event(s) for: "
                + ", ".join(terms[:8]) + "."
            ),
            "classification": "not_answerable",
            "evidence_refs": [],
            "missing_evidence": [
                "evidence covering the subject of the question",
                "consider uploading additional logs for the period in question",
            ],
            "engine": "rule_based_fallback",
        }

    lines: List[str] = []
    if hits:
        lines.append(f"{len(hits)} finding(s) relate to this question:")
        lines.extend(
            f"  - [{f.get('severity')}/{f.get('finding_class')}] {f.get('title')} "
            f"({f.get('finding_id')}) - {f.get('detection_reason', '')[:180]}"
            for f in hits
        )
    if timeline_hits:
        lines.append("")
        lines.append("Related timeline events:")
        lines.extend(
            f"  - {e.get('occurred_at') or 'time unknown'}: {e.get('description')}"
            for e in timeline_hits
        )
    if ioc_hits:
        lines.append("")
        lines.append("Related indicators:")
        lines.extend(
            f"  - {i['ioc_type']}: {i['value']} (seen {i.get('occurrences', 0)}x, "
            f"{'public' if i.get('is_public') else 'non-public'})"
            for i in ioc_hits
        )
    lines.append("")
    lines.append(
        "Answered by keyword retrieval over stored case data. Statements above are the "
        "recorded findings themselves, not an interpretation generated by a model."
    )

    classification = "confirmed_evidence" if any(
        f.get("finding_class") == "confirmed_evidence" for f in hits
    ) else "suspicious_indicator"

    return {
        "answer": "\n".join(lines),
        "classification": classification,
        "evidence_refs": [f.get("finding_id") for f in hits],
        "missing_evidence": [],
        "engine": "rule_based_fallback",
    }
