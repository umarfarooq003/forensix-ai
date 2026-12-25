"""Explainable severity and risk scoring.

Two numbers are produced for every assessment and they are deliberately kept
apart:

``impact_score``
    How bad this would be *if true* (0-100).
``confidence``
    How strongly the evidence supports it.

A high-impact hypothesis with weak evidence is reported as a hypothesis, never
as a confirmed critical incident.  ``severity`` is derived from impact but is
capped whenever confidence is low, and every rating carries the list of reasons
that produced it.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence

from app.database.models import Confidence, FindingClass, Severity

# Weight contributed by each category of indicator.
IMPACT_WEIGHTS: Dict[str, int] = {
    "credential_access": 35,
    "privilege_escalation": 30,
    "exfiltration": 30,
    "persistence": 28,
    "malicious_ioc_match": 28,
    "lateral_movement": 24,
    "defense_evasion": 20,
    "brute_force": 20,
    "execution": 18,
    "data_staging": 16,
    "suspicious_authentication": 15,
    "suspicious_file": 10,
    "reconnaissance": 6,
    "policy_violation": 5,
    "informational": 1,
}

CONFIDENCE_SCORE: Dict[Confidence, float] = {
    Confidence.UNVERIFIED: 0.15,
    Confidence.LOW: 0.35,
    Confidence.MEDIUM: 0.60,
    Confidence.HIGH: 0.82,
    Confidence.CONFIRMED: 1.0,
}

ASSET_MULTIPLIER: Dict[str, float] = {
    "unknown": 1.0,
    "workstation": 1.0,
    "server": 1.2,
    "domain_controller": 1.5,
    "database": 1.35,
    "crown_jewel": 1.5,
}

# Severity ceiling applied when the evidence is weak.
CONFIDENCE_CEILING: Dict[Confidence, Severity] = {
    Confidence.UNVERIFIED: Severity.LOW,
    Confidence.LOW: Severity.MEDIUM,
    Confidence.MEDIUM: Severity.HIGH,
    Confidence.HIGH: Severity.CRITICAL,
    Confidence.CONFIRMED: Severity.CRITICAL,
}

_SEVERITY_RANK: Dict[Severity, int] = {
    Severity.INFORMATIONAL: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}
_RANK_TO_SEVERITY = {rank: sev for sev, rank in _SEVERITY_RANK.items()}


@dataclass
class SeverityAssessment:
    """A severity rating together with the reasoning behind it."""

    severity: Severity
    confidence: Confidence
    impact_score: float
    risk_score: float
    finding_class: FindingClass
    reasons: List[str] = field(default_factory=list)
    limitations: List[str] = field(default_factory=list)

    @property
    def explanation(self) -> str:
        """Human-readable justification for the rating."""
        parts = [
            f"Severity {self.severity.value.upper()} "
            f"(impact {self.impact_score:.0f}/100, confidence {self.confidence.value})."
        ]
        if self.reasons:
            parts.append("Contributing factors: " + "; ".join(self.reasons) + ".")
        if self.limitations:
            parts.append("Limitations: " + "; ".join(self.limitations) + ".")
        return " ".join(parts)

    def as_dict(self) -> Dict[str, object]:
        return {
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "impact_score": round(self.impact_score, 2),
            "risk_score": round(self.risk_score, 2),
            "finding_class": self.finding_class.value,
            "reasons": self.reasons,
            "limitations": self.limitations,
            "explanation": self.explanation,
        }


def _severity_from_impact(impact: float) -> Severity:
    if impact >= 75:
        return Severity.CRITICAL
    if impact >= 55:
        return Severity.HIGH
    if impact >= 30:
        return Severity.MEDIUM
    if impact >= 12:
        return Severity.LOW
    return Severity.INFORMATIONAL


def cap_severity(severity: Severity, ceiling: Severity) -> Severity:
    """Return the lower of ``severity`` and ``ceiling``."""
    return _RANK_TO_SEVERITY[min(_SEVERITY_RANK[severity], _SEVERITY_RANK[ceiling])]


def assess(
    indicators: Sequence[str],
    confidence: Confidence = Confidence.MEDIUM,
    asset_importance: str = "unknown",
    correlated_count: int = 1,
    known_malicious_ioc: bool = False,
    attack_progression_stages: int = 0,
    extra_reasons: Optional[Iterable[str]] = None,
    extra_limitations: Optional[Iterable[str]] = None,
) -> SeverityAssessment:
    """Score a finding or incident and explain the result.

    Parameters
    ----------
    indicators
        Indicator categories observed (keys of :data:`IMPACT_WEIGHTS`).
    confidence
        How well the evidence supports the conclusion.
    asset_importance
        Importance of the affected asset, when the investigator supplied it.
    correlated_count
        Number of independent findings supporting the same conclusion.
    known_malicious_ioc
        True when an indicator matched a reputable threat-intelligence source.
    attack_progression_stages
        Count of distinct kill-chain stages observed for this case.
    """
    reasons: List[str] = []
    limitations: List[str] = []

    base = 0.0
    recognised: List[str] = []
    for indicator in indicators:
        weight = IMPACT_WEIGHTS.get(indicator)
        if weight is None:
            limitations.append(f"indicator category '{indicator}' has no defined weight")
            continue
        base += weight
        recognised.append(indicator)
    if recognised:
        reasons.append("indicator categories: " + ", ".join(sorted(set(recognised))))

    if correlated_count > 1:
        bonus = min(15.0, 3.0 * (correlated_count - 1))
        base += bonus
        reasons.append(f"{correlated_count} correlated findings (+{bonus:.0f})")

    if known_malicious_ioc:
        base += IMPACT_WEIGHTS["malicious_ioc_match"]
        reasons.append("indicator matched a threat-intelligence source")

    if attack_progression_stages >= 2:
        bonus = min(18.0, 6.0 * attack_progression_stages)
        base += bonus
        reasons.append(
            f"activity spans {attack_progression_stages} attack stages (+{bonus:.0f})"
        )

    multiplier = ASSET_MULTIPLIER.get(asset_importance, 1.0)
    if multiplier != 1.0:
        reasons.append(f"asset importance '{asset_importance}' (x{multiplier})")
    else:
        limitations.append("asset importance not provided; no asset weighting applied")

    impact = max(0.0, min(100.0, base * multiplier))
    raw_severity = _severity_from_impact(impact)
    ceiling = CONFIDENCE_CEILING[confidence]
    severity = cap_severity(raw_severity, ceiling)
    if severity != raw_severity:
        limitations.append(
            f"severity capped at {severity.value} because confidence is {confidence.value} "
            f"(impact alone suggested {raw_severity.value})"
        )

    confidence_factor = CONFIDENCE_SCORE[confidence]
    risk = impact * confidence_factor

    if confidence in (Confidence.CONFIRMED, Confidence.HIGH):
        finding_class = FindingClass.CONFIRMED_EVIDENCE
    elif confidence == Confidence.UNVERIFIED:
        finding_class = FindingClass.HYPOTHESIS
    else:
        finding_class = FindingClass.SUSPICIOUS_INDICATOR

    if finding_class == FindingClass.HYPOTHESIS:
        limitations.append(
            "treated as a hypothesis: no direct evidence confirms this conclusion"
        )

    reasons.extend(extra_reasons or [])
    limitations.extend(extra_limitations or [])

    return SeverityAssessment(
        severity=severity, confidence=confidence, impact_score=impact,
        risk_score=risk, finding_class=finding_class,
        reasons=reasons, limitations=limitations,
    )


def case_severity(assessments: Sequence[SeverityAssessment]) -> SeverityAssessment:
    """Roll individual assessments up into an overall case severity."""
    if not assessments:
        return SeverityAssessment(
            severity=Severity.INFORMATIONAL, confidence=Confidence.UNVERIFIED,
            impact_score=0.0, risk_score=0.0, finding_class=FindingClass.HYPOTHESIS,
            reasons=["no findings produced for this case"],
            limitations=["no evidence has been analysed yet"],
        )

    top = max(assessments, key=lambda a: (a.risk_score, _SEVERITY_RANK[a.severity]))
    distinct_categories = {
        reason for a in assessments for reason in a.reasons if reason.startswith("indicator")
    }
    aggregate_impact = min(100.0, top.impact_score + 2.0 * (len(assessments) - 1))
    confidence = max(
        (a.confidence for a in assessments), key=lambda c: CONFIDENCE_SCORE[c]
    )
    severity = cap_severity(_severity_from_impact(aggregate_impact),
                            CONFIDENCE_CEILING[confidence])
    reasons = [
        f"{len(assessments)} assessed findings",
        f"highest single finding severity: {top.severity.value}",
    ]
    if distinct_categories:
        reasons.append(f"{len(distinct_categories)} distinct indicator groupings")
    limitations = sorted({limit for a in assessments for limit in a.limitations})[:6]
    return SeverityAssessment(
        severity=severity, confidence=confidence, impact_score=aggregate_impact,
        risk_score=aggregate_impact * CONFIDENCE_SCORE[confidence],
        finding_class=top.finding_class, reasons=reasons, limitations=limitations,
    )
