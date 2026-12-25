"""Evidence Analysis Agent."""
from __future__ import annotations

import json
from typing import Any, Dict

from app.ai import fallback_engine
from app.ai.agents.base import AgentResult, case_header, compact, evidence_block, run_agent

AGENT_NAME = "evidence_agent"


def _user_content(state: Dict[str, Any]) -> str:
    inventory = compact(
        state.get("evidence", []),
        ["evidence_id", "original_filename", "evidence_type", "file_size", "mime_type",
         "status", "parse_error", "is_synthetic", "sha256"],
    )
    return (
        f"CASE CONTEXT (trusted):\n{case_header(state)}\n\n"
        f"EVIDENCE INVENTORY (trusted metadata):\n{json.dumps(inventory, indent=2)}\n\n"
        f"{evidence_block(state)}\n\n"
        "TASK: identify evidence items that deserve closer inspection and list the gaps "
        "in evidence coverage."
    )


def run(state: Dict[str, Any]) -> AgentResult:
    """Examine the evidence inventory and extracted artefacts."""
    return run_agent(
        AGENT_NAME, state, _user_content, fallback_engine.evidence_observations,
        required_keys=["observations"],
    )
