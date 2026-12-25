"""IOC Investigation Agent."""
from __future__ import annotations

import json
from typing import Any, Dict

from app.ai import fallback_engine
from app.ai.agents.base import AgentResult, case_header, compact, run_agent

AGENT_NAME = "ioc_agent"


def _user_content(state: Dict[str, Any]) -> str:
    iocs = compact(
        state.get("iocs", []),
        ["ioc_type", "value", "occurrences", "is_public", "confidence",
         "source_evidence", "first_seen", "last_seen"],
        limit=80,
    )
    return (
        f"CASE CONTEXT (trusted):\n{case_header(state)}\n\n"
        f"EXTRACTED INDICATORS:\n{json.dumps(iocs, indent=2, default=str)}\n\n"
        "NOTE: indicators with is_public=false are private, loopback, reserved or "
        "documentation addresses. They must never be submitted to an external "
        "reputation service.\n\n"
        "TASK: identify which indicators justify enrichment or blocking, and explain why."
    )


def run(state: Dict[str, Any]) -> AgentResult:
    """Review extracted indicators of compromise."""
    return run_agent(
        AGENT_NAME, state, _user_content, fallback_engine.ioc_observations,
        required_keys=["observations"],
    )
