"""Shared agent plumbing.

Each agent describes itself with a name, a system prompt, a function that
renders the case state into user content, and a local fallback function.  The
runner tries the LLM when it is available and silently degrades to the local
engine on any failure, so an agent always returns a result.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional

from app.ai import sanitizer
from app.ai.llm_client import complete_json, llm_available
from app.ai.prompts import AGENT_PROMPTS
from app.utils.logging import get_logger

logger = get_logger(__name__)

MAX_PROMPT_ITEMS = 40


@dataclass
class AgentResult:
    """What an agent produced, and which engine produced it."""

    agent: str
    engine: str
    data: Dict[str, Any]
    duration_seconds: float = 0.0
    fallback_reason: Optional[str] = None

    def as_dict(self) -> Dict[str, Any]:
        payload = dict(self.data)
        payload.update({
            "agent": self.agent,
            "engine": self.engine,
            "duration_seconds": round(self.duration_seconds, 3),
        })
        if self.fallback_reason:
            payload["fallback_reason"] = self.fallback_reason
        return payload


def compact(items: List[Dict[str, Any]], keys: List[str],
            limit: int = MAX_PROMPT_ITEMS) -> List[Dict[str, Any]]:
    """Trim a list of records down to the keys an agent needs."""
    return [{k: item.get(k) for k in keys if k in item} for item in items[:limit]]


def evidence_block(state: Dict[str, Any], limit: int = 60) -> str:
    """Build the sanitised, clearly delimited untrusted-data block."""
    lines: List[str] = []
    for finding in state.get("findings", [])[:limit]:
        lines.append(
            f"- {finding.get('finding_id')} | {finding.get('severity')} | "
            f"{finding.get('finding_class')} | {finding.get('title')} | "
            f"{finding.get('detection_reason', '')[:240]}"
        )
    for entry in state.get("timeline_entries", [])[:limit]:
        lines.append(
            f"- timeline {entry.get('occurred_at') or 'time-unknown'} | "
            f"{entry.get('event_type')} | {entry.get('description', '')[:200]}"
        )
    result = sanitizer.sanitise("\n".join(lines))
    if result.injection_detected:
        state["prompt_injection_detected"] = True
        state.setdefault("prompt_injection_detections", []).extend(result.detections)
    return sanitizer.wrap_evidence(result.text, label="case findings and timeline")


def run_agent(
    name: str,
    state: Dict[str, Any],
    build_user_content: Callable[[Dict[str, Any]], str],
    fallback: Callable[[Dict[str, Any]], Dict[str, Any]],
    required_keys: Optional[List[str]] = None,
) -> AgentResult:
    """Run one agent, preferring the LLM and falling back locally."""
    started = time.perf_counter()

    if not llm_available():
        data = fallback(state)
        return AgentResult(
            agent=name, engine="rule_based_fallback", data=data,
            duration_seconds=time.perf_counter() - started,
            fallback_reason="no LLM configured; local engine used",
        )

    system_prompt = AGENT_PROMPTS.get(name, AGENT_PROMPTS["evidence_agent"])
    try:
        user_content = build_user_content(state)
    except Exception as exc:  # pragma: no cover - defensive
        logger.warning("Agent %s could not build its prompt: %s", name, exc)
        data = fallback(state)
        return AgentResult(
            agent=name, engine="rule_based_fallback", data=data,
            duration_seconds=time.perf_counter() - started,
            fallback_reason=f"prompt construction failed: {exc}",
        )

    response = complete_json(system_prompt, user_content)
    if not response.ok:
        data = fallback(state)
        return AgentResult(
            agent=name, engine="rule_based_fallback", data=data,
            duration_seconds=time.perf_counter() - started,
            fallback_reason=response.error or "LLM call failed",
        )

    missing = [key for key in (required_keys or []) if key not in response.data]
    if missing:
        logger.warning("Agent %s response missing keys %s; using fallback", name, missing)
        data = fallback(state)
        return AgentResult(
            agent=name, engine="rule_based_fallback", data=data,
            duration_seconds=time.perf_counter() - started,
            fallback_reason=f"LLM response missing keys: {', '.join(missing)}",
        )

    data = dict(response.data)
    data["model"] = response.model
    if state.get("prompt_injection_detected"):
        data["prompt_injection_detected"] = True
    return AgentResult(
        agent=name, engine="openai", data=data,
        duration_seconds=time.perf_counter() - started,
    )


def case_header(state: Dict[str, Any]) -> str:
    """Short, trusted description of the case for the prompt preamble."""
    case = state.get("case", {})
    return json.dumps({
        "case_id": case.get("case_id"),
        "title": case.get("title"),
        "category": case.get("category"),
        "priority": case.get("priority"),
        "evidence_count": state.get("evidence_count", 0),
        "finding_count": len(state.get("findings", [])),
        "ioc_count": len(state.get("iocs", [])),
        "timeline_event_count": len(state.get("timeline_entries", [])),
        "attack_stages": state.get("timeline_summary", {}).get("attack_stages", []),
    }, indent=2)
