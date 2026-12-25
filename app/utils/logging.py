"""Logging helpers.

A single place to build loggers so that secrets are never written to disk.
``SecretRedactingFilter`` masks anything that looks like an API key.
"""
from __future__ import annotations

import logging
import re
import sys
from pathlib import Path
from typing import Optional

from app.config import settings

_SECRET_PATTERNS = [
    re.compile(r"(sk-[A-Za-z0-9_\-]{12,})"),
    re.compile(r"(?i)(api[_-]?key\s*[=:]\s*)([^\s,;}'\"]+)"),
    re.compile(r"(?i)(token\s*[=:]\s*)([^\s,;}'\"]+)"),
    re.compile(r"(?i)(password\s*[=:]\s*)([^\s,;}'\"]+)"),
]

_CONFIGURED: set[str] = set()


class SecretRedactingFilter(logging.Filter):
    """Replace API keys/tokens/passwords in log records with ``***redacted***``."""

    def filter(self, record: logging.LogRecord) -> bool:  # noqa: D102
        try:
            message = record.getMessage()
        except Exception:  # pragma: no cover - defensive
            return True
        redacted = message
        for pattern in _SECRET_PATTERNS:
            if pattern.groups == 1:
                redacted = pattern.sub("***redacted***", redacted)
            else:
                redacted = pattern.sub(r"\1***redacted***", redacted)
        if redacted != message:
            record.msg = redacted
            record.args = ()
        return True


def get_logger(name: str, log_file: Optional[str] = None) -> logging.Logger:
    """Return a configured logger that writes to stderr and optionally a file."""
    logger = logging.getLogger(name)
    if name in _CONFIGURED:
        return logger

    logger.setLevel(getattr(logging, settings.log_level, logging.INFO))
    logger.propagate = False
    formatter = logging.Formatter(
        "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    redactor = SecretRedactingFilter()

    stream_handler = logging.StreamHandler(stream=sys.stderr)
    stream_handler.setFormatter(formatter)
    stream_handler.addFilter(redactor)
    logger.addHandler(stream_handler)

    target = log_file or "forensix.log"
    try:
        log_dir: Path = settings.logs_dir
        log_dir.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(log_dir / target, encoding="utf-8")
        file_handler.setFormatter(formatter)
        file_handler.addFilter(redactor)
        logger.addHandler(file_handler)
    except OSError:
        # Running from a read-only location must not break logging entirely.
        logger.debug("File logging unavailable; continuing with console logging only")

    _CONFIGURED.add(name)
    return logger
