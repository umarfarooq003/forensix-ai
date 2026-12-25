"""Configurable detection-rule engine.

Rules live in ``datasets/detection_rules.yaml`` so an analyst can tune
thresholds and add keyword rules without touching Python.  Each rule carries an
explanation that is copied into the finding, so every detection can be
justified.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from app.config import settings
from app.database.models import Confidence, Severity
from app.utils.logging import get_logger

logger = get_logger(__name__)

RULES_PATH = settings.datasets_dir / "detection_rules.yaml"

DEFAULT_THRESHOLDS: Dict[str, int] = {
    "brute_force_attempts": 5,
    "brute_force_window_minutes": 10,
    "password_spray_distinct_accounts": 5,
    "failed_sudo_attempts": 3,
    "rdp_external_sessions": 1,
    "timeline_gap_minutes": 60,
}


@dataclass
class DetectionRule:
    """One keyword-based detection rule."""

    rule_id: str
    name: str
    description: str
    severity: Severity
    confidence: Confidence
    indicator_category: str
    explanation: str
    applies_to: List[str] = field(default_factory=lambda: ["any"])
    match_any: List[str] = field(default_factory=list)
    match_all_groups: List[List[str]] = field(default_factory=list)

    def applicable(self, evidence_type: str) -> bool:
        return "any" in self.applies_to or evidence_type in self.applies_to

    def evaluate(self, text: str) -> List[str]:
        """Return the matched keywords, or an empty list when the rule misses."""
        lowered = text.lower()
        matched: List[str] = []
        for needle in self.match_any:
            if needle.lower() in lowered:
                matched.append(needle)
        if self.match_all_groups:
            group_hits: List[str] = []
            for group in self.match_all_groups:
                hit = next((n for n in group if n.lower() in lowered), None)
                if hit is None:
                    return matched  # a required group is missing
                group_hits.append(hit)
            matched.extend(group_hits)
        return matched


@dataclass
class RuleHit:
    """A rule that fired against a specific piece of content."""

    rule: DetectionRule
    matched_keywords: List[str]
    line_number: Optional[int] = None
    excerpt: str = ""
    source: str = ""

    def as_finding(self) -> Dict[str, Any]:
        """Render the hit as a finding dictionary."""
        return {
            "title": f"[{self.rule.rule_id}] {self.rule.name}",
            "description": (
                f"{self.rule.description}. Matched: "
                f"{', '.join(repr(k) for k in self.matched_keywords[:6])}."
                + (f"\nExcerpt: {self.excerpt[:220]}" if self.excerpt else "")
            ),
            "detection_reason": (
                f"Rule {self.rule.rule_id} fired because the content contains "
                f"{', '.join(repr(k) for k in self.matched_keywords[:6])}. "
                f"{self.rule.explanation.strip()}"
            ),
            "severity": self.rule.severity,
            "confidence": self.rule.confidence,
            "indicator_category": self.rule.indicator_category,
            "raw_reference": (f"{self.source} line {self.line_number}"
                              if self.line_number else self.source),
            "extra": {
                "rule_id": self.rule.rule_id,
                "matched_keywords": self.matched_keywords,
            },
        }


def _parse_rule(payload: Dict[str, Any]) -> Optional[DetectionRule]:
    try:
        return DetectionRule(
            rule_id=str(payload["id"]),
            name=str(payload.get("name", payload["id"])),
            description=str(payload.get("description", "")),
            severity=Severity(str(payload.get("severity", "medium")).lower()),
            confidence=Confidence(str(payload.get("confidence", "medium")).lower()),
            indicator_category=str(payload.get("indicator_category", "suspicious_file")),
            explanation=str(payload.get("explanation", "")),
            applies_to=[str(a) for a in payload.get("applies_to", ["any"])],
            match_any=[str(m) for m in payload.get("match_any", [])],
            match_all_groups=[[str(x) for x in group]
                              for group in payload.get("match_all_groups", [])],
        )
    except (KeyError, ValueError) as exc:
        logger.warning("Skipping malformed detection rule %s: %s", payload.get("id"), exc)
        return None


@lru_cache(maxsize=1)
def load_rules(path: Optional[str] = None) -> List[DetectionRule]:
    """Load and cache the rule set from YAML."""
    rules_path = Path(path) if path else RULES_PATH
    try:
        import yaml  # type: ignore

        payload = yaml.safe_load(rules_path.read_text(encoding="utf-8")) or {}
    except Exception as exc:
        logger.warning("Could not load detection rules from %s: %s", rules_path, exc)
        return []
    rules = [r for r in (_parse_rule(item) for item in payload.get("rules", [])) if r]
    logger.info("Loaded %d detection rule(s)", len(rules))
    return rules


def load_thresholds(path: Optional[str] = None) -> Dict[str, int]:
    """Load tunable thresholds, falling back to the built-in defaults."""
    rules_path = Path(path) if path else RULES_PATH
    thresholds = dict(DEFAULT_THRESHOLDS)
    try:
        import yaml  # type: ignore

        payload = yaml.safe_load(rules_path.read_text(encoding="utf-8")) or {}
        for key, value in (payload.get("thresholds") or {}).items():
            try:
                thresholds[str(key)] = int(value)
            except (TypeError, ValueError):
                continue
    except Exception:  # pragma: no cover - fall back silently to defaults
        pass
    # Environment settings win so a deployment can override the file.
    thresholds["brute_force_attempts"] = settings.brute_force_threshold
    thresholds["brute_force_window_minutes"] = settings.brute_force_window_minutes
    return thresholds


def evaluate_text(
    text: str,
    evidence_type: str = "any",
    source: str = "",
    max_hits_per_rule: int = 3,
) -> List[RuleHit]:
    """Run every applicable rule over a block of text, line by line."""
    hits: List[RuleHit] = []
    rules = [r for r in load_rules() if r.applicable(evidence_type)]
    if not rules:
        return hits

    counts: Dict[str, int] = {}
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        for rule in rules:
            if counts.get(rule.rule_id, 0) >= max_hits_per_rule:
                continue
            matched = rule.evaluate(line)
            if not matched:
                continue
            # A rule using match_all_groups must satisfy every group.
            if rule.match_all_groups and len(matched) < len(rule.match_all_groups):
                continue
            counts[rule.rule_id] = counts.get(rule.rule_id, 0) + 1
            hits.append(RuleHit(
                rule=rule, matched_keywords=matched, line_number=number,
                excerpt=line.strip(), source=source,
            ))
    if hits:
        logger.info("Rule engine produced %d hit(s) on %s", len(hits), source or evidence_type)
    return hits


def evaluate_file(path: Path, evidence_type: str = "any") -> List[RuleHit]:
    """Run the rule set against a file's text content."""
    from app.core.ioc_extractor import read_text_safely

    file_path = Path(path)
    try:
        text = read_text_safely(file_path)
    except OSError as exc:
        logger.warning("Could not read %s for rule evaluation: %s", file_path, exc)
        return []
    return evaluate_text(text, evidence_type=evidence_type, source=file_path.name)


def rule_catalog() -> List[Dict[str, Any]]:
    """Describe the loaded rules for the dashboard."""
    return [
        {
            "rule_id": rule.rule_id,
            "name": rule.name,
            "description": rule.description,
            "severity": rule.severity.value,
            "confidence": rule.confidence.value,
            "indicator_category": rule.indicator_category,
            "applies_to": rule.applies_to,
            "explanation": rule.explanation.strip(),
        }
        for rule in load_rules()
    ]
