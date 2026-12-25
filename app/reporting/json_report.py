"""JSON report export - the full machine-readable payload."""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional

from app.config import settings
from app.utils.logging import get_logger

logger = get_logger(__name__)


def render_json(payload: Dict[str, Any], indent: int = 2) -> str:
    """Serialise the report payload as JSON text."""
    return json.dumps(payload, indent=indent, default=str, ensure_ascii=False)


def generate_json(payload: Dict[str, Any], output_path: Optional[Path] = None) -> Path:
    """Write the report payload to a JSON file."""
    case_id = payload["case"]["case_id"]
    if output_path is None:
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        settings.reports_dir.mkdir(parents=True, exist_ok=True)
        output_path = settings.reports_dir / f"{case_id}_report_{stamp}.json"
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_json(payload), encoding="utf-8")
    logger.info("JSON report written to %s", output_path)
    return output_path
