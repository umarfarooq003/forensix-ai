"""Optional LLM client.

The application is fully functional without this module ever succeeding.  The
client is only used when an API key is configured *and* AI is explicitly
enabled; every failure degrades to the local rule-based engine.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Dict, Optional

from app.config import settings
from app.utils.logging import get_logger

logger = get_logger(__name__)

REQUEST_TIMEOUT = 60


@dataclass
class LLMResponse:
    """Outcome of one model call."""

    ok: bool
    data: Dict[str, Any]
    raw_text: str = ""
    error: Optional[str] = None
    model: Optional[str] = None


def llm_available() -> bool:
    """True when an API key is configured, AI is enabled and the SDK imports."""
    if not settings.llm_available:
        return False
    try:
        import openai  # type: ignore  # noqa: F401

        return True
    except Exception:  # pragma: no cover - optional dependency
        logger.info("AI is enabled but the 'openai' package is not installed")
        return False


def availability() -> Dict[str, Any]:
    """Describe AI availability for the dashboard and health check."""
    try:
        import openai  # type: ignore  # noqa: F401

        sdk = True
    except Exception:
        sdk = False
    return {
        "api_key_configured": bool(settings.openai_api_key),
        "ai_enabled_flag": settings.ai_enabled_flag,
        "sdk_installed": sdk,
        "available": llm_available(),
        "model": settings.openai_model if llm_available() else None,
        "engine": "openai" if llm_available() else "rule_based_fallback",
        "note": (
            "Rule-based fallback is active. Set OPENAI_API_KEY and "
            "FORENSIX_AI_ENABLED=true in .env, and install the 'openai' package, to use "
            "LLM-assisted analysis. The platform produces complete investigations either "
            "way." if not llm_available() else
            "LLM-assisted analysis is enabled. Evidence excerpts are sanitised before "
            "being sent to the provider."
        ),
    }


def complete_json(
    system_prompt: str,
    user_content: str,
    model: Optional[str] = None,
    temperature: float = 0.1,
) -> LLMResponse:
    """Ask the model for a JSON object.

    Returns an ``LLMResponse`` with ``ok=False`` on any failure - the caller is
    expected to fall back to the local engine rather than raise.
    """
    if not llm_available():
        return LLMResponse(ok=False, data={}, error="LLM not available")

    import openai  # type: ignore

    chosen_model = model or settings.openai_model
    try:
        client = openai.OpenAI(api_key=settings.openai_api_key, timeout=REQUEST_TIMEOUT)
        response = client.chat.completions.create(
            model=chosen_model,
            temperature=temperature,
            response_format={"type": "json_object"},
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_content},
            ],
        )
        text = (response.choices[0].message.content or "").strip()
    except Exception as exc:
        # Never log the key; the redacting filter also guards this path.
        logger.warning("LLM request failed (%s); using rule-based fallback",
                       type(exc).__name__)
        return LLMResponse(ok=False, data={}, error=f"{type(exc).__name__}: {exc}")

    try:
        data = json.loads(text)
        if not isinstance(data, dict):
            raise ValueError("response was not a JSON object")
    except (json.JSONDecodeError, ValueError) as exc:
        logger.warning("LLM returned unparsable JSON: %s", exc)
        return LLMResponse(ok=False, data={}, raw_text=text[:2000],
                           error=f"invalid JSON: {exc}", model=chosen_model)

    return LLMResponse(ok=True, data=data, raw_text=text[:4000], model=chosen_model)
