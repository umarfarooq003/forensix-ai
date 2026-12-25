"""Log Investigation Agent."""
from __future__ import annotations

import json
from typing import Any, Dict

from app.ai import fallback_engine
from app.ai.agents.base import AgentResult, case_header, compact, evidence_block, run_agent

AGENT_NAME = "log_analysis_agent"


def _user_content(state: Dict[str, Any]) -> str:
    log_findings = compact(
        [f for f in state.get("findings", [])
         if f.get("module") in {"windows_analyzer", "linux_analyzer", "rules_engine"}],
        ["finding_id", "title", "severity", "confidence", "finding_class", "event_id",
         "username", "source_ip", "hostname", "detection_reason", "occurred_at"],
    )
    sequences = state.get("correlated_sequences", [])[:10]
    return (
        f"CASE CONTEXT (trusted):\n{case_header(state)}\n\n"
        f"LOG FINDINGS (produced by deterministic parsers):\n"
        f"{json.dumps(log_findings, indent=2, default=str)}\n\n"
        f"TIMELINE SEQUENCES ALREADY CORRELATED:\n"
        f"{json.dumps([s['pattern'] for s in sequences], indent=2)}\n\n"
        f"{evidence_block(state)}\n\n"
        "TASK: describe the suspicious authentication and system activity these findings "
        "show, and correlate related events."
    )


def run(state: Dict[str, Any]) -> AgentResult:
    """Analyse Windows and Linux log findings."""
    return run_agent(
        AGENT_NAME, state, _user_content, fallback_engine.log_observations,
        required_keys=["observations"],
    )
