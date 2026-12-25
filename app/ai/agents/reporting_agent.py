"""Incident Reporting Agent."""
from __future__ import annotations

import json
from typing import Any, Dict

from app.ai import fallback_engine
from app.ai.agents.base import AgentResult, case_header, compact, run_agent

AGENT_NAME = "reporting_agent"


def _user_content(state: Dict[str, Any]) -> str:
    alerts = compact(
        state.get("alerts", []),
        ["title", "severity", "confidence", "risk_score", "rationale"],
        limit=20,
    )
    findings = compact(
        state.get("findings", []),
        ["finding_id", "title", "severity", "finding_class", "risk_score"],
        limit=40,
    )
    return (
        f"CASE CONTEXT (trusted):\n{case_header(state)}\n\n"
        f"CASE SEVERITY ASSESSMENT:\n"
        f"{json.dumps(state.get('case_severity', {}), indent=2, default=str)}\n\n"
        f"ALERTS:\n{json.dumps(alerts, indent=2, default=str)}\n\n"
        f"FINDINGS:\n{json.dumps(findings, indent=2, default=str)}\n\n"
        f"EVIDENCE GAPS:\n{json.dumps(state.get('evidence_gaps', []), indent=2)}\n\n"
        "TASK: write the executive summary, list the key findings with their "
        "classification, and give prioritised recommendations that a human will approve "
        "before execution."
    )


def run(state: Dict[str, Any]) -> AgentResult:
    """Produce the executive summary and recommendations."""
    return run_agent(
        AGENT_NAME, state, _user_content, fallback_engine.reporting_summary,
        required_keys=["executive_summary"],
    )
