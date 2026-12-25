"""MITRE ATT&CK Agent."""
from __future__ import annotations

import json
from typing import Any, Dict

from app.ai import fallback_engine
from app.ai.agents.base import AgentResult, case_header, compact, run_agent

AGENT_NAME = "mitre_agent"


def _user_content(state: Dict[str, Any]) -> str:
    mappings = compact(
        state.get("mitre_mappings", []),
        ["technique_id", "technique_name", "tactic", "confidence", "rationale",
         "supporting_evidence"],
        limit=60,
    )
    return (
        f"CASE CONTEXT (trusted):\n{case_header(state)}\n\n"
        f"TECHNIQUE MAPPINGS PRODUCED BY THE DETERMINISTIC MAPPER:\n"
        f"{json.dumps(mappings, indent=2, default=str)}\n\n"
        "TASK: for each mapping say whether you agree and why, referencing the supporting "
        "finding. Do not introduce technique IDs that are not listed above."
    )


def run(state: Dict[str, Any]) -> AgentResult:
    """Review and justify the ATT&CK mappings."""
    return run_agent(
        AGENT_NAME, state, _user_content, fallback_engine.mitre_assessment,
        required_keys=["assessments"],
    )
