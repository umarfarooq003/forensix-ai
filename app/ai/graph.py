"""Agent orchestration.

The investigation is expressed as a graph of agent nodes.  When ``langgraph``
is installed the graph is compiled and executed by LangGraph; otherwise the same
node definitions are executed by a small built-in sequential runner.  Both paths
produce an identical result structure, so LangGraph is an optimisation rather
than a requirement.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence

from app.ai import fallback_engine
from app.ai.agents import AGENT_MODULES
from app.ai.agents.base import AgentResult
from app.ai.llm_client import availability
from app.utils.logging import get_logger
from app.utils.timestamps import utc_now

logger = get_logger(__name__)

# Execution order. Independent collectors run first; correlation and reporting
# depend on everything before them.
NODE_ORDER: List[str] = [
    "evidence_agent",
    "log_analysis_agent",
    "ioc_agent",
    "threat_hunting_agent",
    "mitre_agent",
    "correlation_agent",
    "reporting_agent",
]

# Declared edges - used by LangGraph and shown in the dashboard.
EDGES: List[tuple] = [
    ("__start__", "evidence_agent"),
    ("evidence_agent", "log_analysis_agent"),
    ("log_analysis_agent", "ioc_agent"),
    ("ioc_agent", "threat_hunting_agent"),
    ("threat_hunting_agent", "mitre_agent"),
    ("mitre_agent", "correlation_agent"),
    ("correlation_agent", "reporting_agent"),
    ("reporting_agent", "__end__"),
]


def langgraph_available() -> bool:
    """True when the optional ``langgraph`` package is importable."""
    try:
        import langgraph.graph  # type: ignore  # noqa: F401

        return True
    except Exception:
        return False


@dataclass
class InvestigationRun:
    """Outcome of one full agent run over a case."""

    case_id: str
    engine: str
    orchestrator: str
    agent_results: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    executive_summary: str = ""
    hypotheses: List[Dict[str, Any]] = field(default_factory=list)
    recommendations: List[Dict[str, Any]] = field(default_factory=list)
    evidence_refs: List[str] = field(default_factory=list)
    prompt_injection_detected: bool = False
    duration_seconds: float = 0.0
    errors: List[str] = field(default_factory=list)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "case_id": self.case_id,
            "engine": self.engine,
            "orchestrator": self.orchestrator,
            "agent_results": self.agent_results,
            "executive_summary": self.executive_summary,
            "hypotheses": self.hypotheses,
            "recommendations": self.recommendations,
            "evidence_refs": self.evidence_refs,
            "prompt_injection_detected": self.prompt_injection_detected,
            "duration_seconds": round(self.duration_seconds, 3),
            "errors": self.errors,
            "completed_at": utc_now().isoformat(),
        }


def _node(name: str) -> Callable[[Dict[str, Any]], Dict[str, Any]]:
    """Wrap an agent module as a graph node function."""
    module = AGENT_MODULES[name]

    def _run(state: Dict[str, Any]) -> Dict[str, Any]:
        result: AgentResult = module.run(state)
        payload = result.as_dict()
        results = dict(state.get("agent_results", {}))
        results[name] = payload
        update: Dict[str, Any] = {"agent_results": results}
        if payload.get("prompt_injection_detected"):
            update["prompt_injection_detected"] = True
        # Later agents consume these, so promote them into the shared state.
        if name == "evidence_agent" and payload.get("evidence_gaps"):
            update["evidence_gaps"] = list(
                dict.fromkeys(list(state.get("evidence_gaps", []))
                              + list(payload["evidence_gaps"]))
            )
        if name == "threat_hunting_agent" and payload.get("hypotheses"):
            update["hypotheses"] = payload["hypotheses"]
        return update

    return _run


def _run_sequential(state: Dict[str, Any]) -> Dict[str, Any]:
    """Built-in executor used when LangGraph is not installed."""
    working = dict(state)
    working.setdefault("agent_results", {})
    for name in NODE_ORDER:
        try:
            working.update(_node(name)(working))
        except Exception as exc:  # pragma: no cover - defensive
            logger.warning("Agent %s failed: %s", name, exc)
            working.setdefault("errors", []).append(f"{name}: {exc}")
    return working


def _run_langgraph(state: Dict[str, Any]) -> Dict[str, Any]:
    """Execute the graph with LangGraph."""
    from typing import Annotated, TypedDict  # noqa: F401  (runtime import)

    from langgraph.graph import END, START, StateGraph  # type: ignore

    graph = StateGraph(dict)
    for name in NODE_ORDER:
        graph.add_node(name, _node(name))
    graph.add_edge(START, NODE_ORDER[0])
    for current, following in zip(NODE_ORDER, NODE_ORDER[1:]):
        graph.add_edge(current, following)
    graph.add_edge(NODE_ORDER[-1], END)
    compiled = graph.compile()
    return compiled.invoke(dict(state))


def run_investigation(state: Dict[str, Any]) -> InvestigationRun:
    """Run every agent over the prepared case state."""
    started = time.perf_counter()
    engine_info = availability()
    orchestrator = "langgraph" if langgraph_available() else "builtin_sequential"

    prepared = dict(state)
    prepared.setdefault("agent_results", {})
    prepared.setdefault("evidence_gaps", [])

    if orchestrator == "langgraph":
        try:
            final = _run_langgraph(prepared)
        except Exception as exc:
            logger.warning("LangGraph execution failed (%s); running sequentially",
                           type(exc).__name__)
            orchestrator = "builtin_sequential"
            final = _run_sequential(prepared)
            final.setdefault("errors", []).append(f"langgraph: {exc}")
    else:
        final = _run_sequential(prepared)

    agent_results = final.get("agent_results", {})
    reporting = agent_results.get("reporting_agent", {})
    hunting = agent_results.get("threat_hunting_agent", {})

    engines_used = {payload.get("engine") for payload in agent_results.values()}
    engine = "openai" if engines_used == {"openai"} else (
        "hybrid" if "openai" in engines_used else "rule_based_fallback"
    )

    evidence_refs: List[str] = []
    for payload in agent_results.values():
        for observation in payload.get("observations", []) or []:
            evidence_refs.extend(observation.get("evidence_refs", []) or [])
        for finding in payload.get("key_findings", []) or []:
            evidence_refs.extend(finding.get("evidence_refs", []) or [])

    run = InvestigationRun(
        case_id=str(state.get("case", {}).get("case_id", "unknown")),
        engine=engine,
        orchestrator=orchestrator,
        agent_results=agent_results,
        executive_summary=str(reporting.get("executive_summary", "")),
        hypotheses=list(hunting.get("hypotheses", []) or []),
        recommendations=list(reporting.get("recommendations", []) or []),
        evidence_refs=sorted({ref for ref in evidence_refs if ref}),
        prompt_injection_detected=bool(final.get("prompt_injection_detected")),
        duration_seconds=time.perf_counter() - started,
        errors=list(final.get("errors", [])),
    )
    logger.info(
        "Investigation of %s completed with engine=%s orchestrator=%s in %.2fs",
        run.case_id, run.engine, run.orchestrator, run.duration_seconds,
    )
    return run


def answer_question(state: Dict[str, Any], question: str) -> Dict[str, Any]:
    """Answer a single analyst question about a case."""
    from app.ai.agents.base import case_header, evidence_block
    from app.ai.llm_client import complete_json, llm_available
    from app.ai.prompts import QUESTION_AGENT

    if not llm_available():
        result = fallback_engine.answer_question(state, question)
        result["engine"] = "rule_based_fallback"
        return result

    user_content = (
        f"CASE CONTEXT (trusted):\n{case_header(state)}\n\n"
        f"{evidence_block(state)}\n\n"
        f"ANALYST QUESTION (trusted): {question}\n\n"
        "TASK: answer the question using only the case data above."
    )
    response = complete_json(QUESTION_AGENT, user_content)
    if not response.ok or "answer" not in response.data:
        result = fallback_engine.answer_question(state, question)
        result["engine"] = "rule_based_fallback"
        result["fallback_reason"] = response.error or "LLM response missing 'answer'"
        return result

    payload = dict(response.data)
    payload["engine"] = "openai"
    payload["model"] = response.model
    return payload


def graph_description() -> Dict[str, Any]:
    """Describe the agent graph for the dashboard."""
    info = availability()
    return {
        "nodes": NODE_ORDER,
        "edges": [{"from": a, "to": b} for a, b in EDGES],
        "orchestrator": "langgraph" if langgraph_available() else "builtin_sequential",
        "langgraph_installed": langgraph_available(),
        "llm": info,
        "note": (
            "Agents run in the declared order. Every agent has a deterministic local "
            "implementation, so an investigation completes with or without an API key."
        ),
    }
