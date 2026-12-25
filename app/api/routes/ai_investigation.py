"""AI investigation endpoints."""
from __future__ import annotations

import json
from typing import Any, Dict, List

from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from app.ai.graph import graph_description
from app.ai.investigation_service import ask_question, run_ai_investigation
from app.ai.llm_client import availability
from app.api.dependencies import db_session, get_case
from app.api.schemas import (
    AIInvestigationRequest, AIInvestigationResponse, QuestionRequest, QuestionResponse,
)
from app.database import repository as repo
from app.database.models import Investigation

router = APIRouter(prefix="/api", tags=["ai"])


def _to_response(record, case_id: str) -> AIInvestigationResponse:
    return AIInvestigationResponse(
        run_id=record.run_id,
        case_id=case_id,
        engine=record.engine,
        model=record.model_name,
        status=record.status,
        executive_summary=record.executive_summary or "",
        hypotheses=json.loads(record.hypotheses_json) if record.hypotheses_json else [],
        recommendations=(json.loads(record.recommendations_json)
                         if record.recommendations_json else []),
        agent_results=(json.loads(record.agent_output_json)
                       if record.agent_output_json else {}),
        evidence_refs=json.loads(record.evidence_refs) if record.evidence_refs else [],
        duration_seconds=record.duration_seconds,
        created_at=record.created_at,
    )


@router.post("/investigations/{case_id}/ai-investigation",
             response_model=AIInvestigationResponse,
             status_code=status.HTTP_201_CREATED,
             summary="Run an AI investigation")
def start_ai_investigation(
    payload: AIInvestigationRequest = AIInvestigationRequest(),
    investigation: Investigation = Depends(get_case),
    session: Session = Depends(db_session),
) -> AIInvestigationResponse:
    """Run the agent graph over a case.

    Works with or without an API key: without one, every agent uses its
    deterministic local implementation.
    """
    record = run_ai_investigation(session, investigation, actor=payload.actor)
    session.commit()
    return _to_response(record, investigation.case_id)


@router.get("/investigations/{case_id}/ai-investigation",
            response_model=List[AIInvestigationResponse],
            summary="List previous AI runs")
def list_ai_runs(
    investigation: Investigation = Depends(get_case),
    session: Session = Depends(db_session),
) -> List[AIInvestigationResponse]:
    """List the AI investigation runs recorded for a case."""
    return [
        _to_response(record, investigation.case_id)
        for record in repo.list_ai_runs(session, investigation.id)
        if record.question is None
    ]


@router.post("/investigations/{case_id}/ask", response_model=QuestionResponse,
             summary="Ask a question about a case")
def ask(
    payload: QuestionRequest,
    investigation: Investigation = Depends(get_case),
    session: Session = Depends(db_session),
) -> QuestionResponse:
    """Answer an analyst question using only this case's stored data."""
    answer = ask_question(session, investigation, payload.question, actor=payload.actor)
    session.commit()
    return QuestionResponse(
        answer=str(answer.get("answer", "")),
        classification=str(answer.get("classification", "not_answerable")),
        engine=str(answer.get("engine", "rule_based_fallback")),
        evidence_refs=[str(r) for r in answer.get("evidence_refs", []) or []],
        missing_evidence=[str(m) for m in answer.get("missing_evidence", []) or []],
    )


@router.get("/ai/status", summary="AI engine status")
def ai_status() -> Dict[str, Any]:
    """Report which engine and orchestrator will be used."""
    return {"llm": availability(), "graph": graph_description()}
