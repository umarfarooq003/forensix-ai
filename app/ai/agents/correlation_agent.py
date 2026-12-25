"""Correlation Agent."""
from __future__ import annotations

import json
from typing import Any, Dict

from app.ai import fallback_engine
from app.ai.agents.base import AgentResult, case_header, compact, evidence_block, run_agent

AGENT_NAME = "correlation_agent"


def _user_content(state: Dict[str, Any]) -> str:
    timeline = compact(
        state.get("timeline_entries", []),
        ["occurred_at", "event_type", "source", "description", "severity",
         "timestamp_uncertain", "username", "source_ip", "raw_reference"],
        limit=80,
    )
    return (
        f"CASE CONTEXT (trusted):\n{case_header(state)}\n\n"
        f"UNIFIED TIMELINE:\n{json.dumps(timeline, indent=2, default=str)}\n\n"
        f"{evidence_block(state)}\n\n"
        "TASK: describe what happened in order. Mark any step whose position cannot be "
        "established from the evidence, and do not invent missing events."
    )


def run(state: Dict[str, Any]) -> AgentResult:
    """Combine module findings into one account of the incident."""
    return run_agent(
        AGENT_NAME, state, _user_content, fallback_engine.correlation_narrative,
        required_keys=["attack_narrative"],
    )
