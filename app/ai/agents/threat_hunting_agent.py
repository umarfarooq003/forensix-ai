"""Threat Hunting Agent."""
from __future__ import annotations

import json
from typing import Any, Dict

from app.ai import fallback_engine
from app.ai.agents.base import AgentResult, case_header, compact, evidence_block, run_agent

AGENT_NAME = "threat_hunting_agent"


def _user_content(state: Dict[str, Any]) -> str:
    findings = compact(
        state.get("findings", []),
        ["finding_id", "title", "severity", "finding_class", "detection_reason"],
    )
    return (
        f"CASE CONTEXT (trusted):\n{case_header(state)}\n\n"
        f"FINDINGS:\n{json.dumps(findings, indent=2, default=str)}\n\n"
        f"KNOWN EVIDENCE GAPS:\n{json.dumps(state.get('evidence_gaps', []), indent=2)}\n\n"
        f"{evidence_block(state)}\n\n"
        "TASK: propose investigation hypotheses. For each, state what would confirm it, "
        "what would refute it, and what evidence is missing. Never present a hypothesis "
        "as established fact."
    )


def run(state: Dict[str, Any]) -> AgentResult:
    """Generate investigation hypotheses and identify evidence gaps."""
    return run_agent(
        AGENT_NAME, state, _user_content, fallback_engine.hunting_hypotheses,
        required_keys=["hypotheses"],
    )
