"""Central configuration for ForensiX AI.

Configuration is read from environment variables, optionally seeded from a
``.env`` file in the project root.  No third-party settings library is used so
that the application starts even on a minimal Kali install.

Secrets (API keys) are *only* read from the environment and are never written
to logs or reports.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import List

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _load_dotenv(path: Path) -> None:
    """Populate ``os.environ`` from a simple KEY=VALUE file (no overwrite)."""
    if not path.is_file():
        return
    try:
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = value
    except OSError:
        # A broken .env must never prevent start-up.
        pass


_load_dotenv(PROJECT_ROOT / ".env")


def _env_str(key: str, default: str) -> str:
    value = os.environ.get(key)
    return value if value not in (None, "") else default


def _env_int(key: str, default: int) -> int:
    try:
        return int(str(os.environ.get(key, default)).strip())
    except (TypeError, ValueError):
        return default


def _env_bool(key: str, default: bool = False) -> bool:
    value = os.environ.get(key)
    if value is None or value == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "on", "enabled"}


def _resolve(path_value: str) -> Path:
    path = Path(path_value).expanduser()
    if not path.is_absolute():
        path = (PROJECT_ROOT / path).resolve()
    return path


@dataclass(frozen=True)
class Settings:
    """Immutable application settings."""

    # Application
    app_name: str = field(default_factory=lambda: _env_str("FORENSIX_APP_NAME", "ForensiX AI"))
    version: str = "1.0.0"
    debug: bool = field(default_factory=lambda: _env_bool("FORENSIX_DEBUG", False))
    log_level: str = field(default_factory=lambda: _env_str("FORENSIX_LOG_LEVEL", "INFO").upper())

    # Networking - localhost only unless the investigator changes it on purpose
    api_host: str = field(default_factory=lambda: _env_str("FORENSIX_API_HOST", "127.0.0.1"))
    api_port: int = field(default_factory=lambda: _env_int("FORENSIX_API_PORT", 8000))
    dashboard_port: int = field(default_factory=lambda: _env_int("FORENSIX_DASHBOARD_PORT", 8501))
    api_base_url: str = field(
        default_factory=lambda: _env_str("FORENSIX_API_BASE_URL", "http://127.0.0.1:8000")
    )

    # Storage
    database_url: str = field(
        default_factory=lambda: _env_str("FORENSIX_DATABASE_URL", "sqlite:///./storage/forensix.db")
    )
    evidence_dir: Path = field(
        default_factory=lambda: _resolve(_env_str("FORENSIX_EVIDENCE_DIR", "./storage/evidence"))
    )
    reports_dir: Path = field(
        default_factory=lambda: _resolve(_env_str("FORENSIX_REPORTS_DIR", "./storage/reports"))
    )
    cases_dir: Path = field(
        default_factory=lambda: _resolve(_env_str("FORENSIX_CASES_DIR", "./storage/cases"))
    )
    yara_rules_dir: Path = field(default_factory=lambda: PROJECT_ROOT / "yara_rules")
    datasets_dir: Path = field(default_factory=lambda: PROJECT_ROOT / "datasets")
    logs_dir: Path = field(default_factory=lambda: PROJECT_ROOT / "logs")

    # Upload safety
    max_upload_mb: int = field(default_factory=lambda: _env_int("FORENSIX_MAX_UPLOAD_MB", 200))
    max_archive_members: int = field(
        default_factory=lambda: _env_int("FORENSIX_MAX_ARCHIVE_MEMBERS", 500)
    )
    max_archive_uncompressed_mb: int = field(
        default_factory=lambda: _env_int("FORENSIX_MAX_ARCHIVE_UNCOMPRESSED_MB", 500)
    )
    archive_max_ratio: int = field(
        default_factory=lambda: _env_int("FORENSIX_ARCHIVE_MAX_RATIO", 120)
    )

    # AI
    openai_api_key: str = field(default_factory=lambda: _env_str("OPENAI_API_KEY", ""))
    openai_model: str = field(
        default_factory=lambda: _env_str("FORENSIX_OPENAI_MODEL", "gpt-4o-mini")
    )
    ai_enabled_flag: bool = field(default_factory=lambda: _env_bool("FORENSIX_AI_ENABLED", False))

    # Threat intelligence (opt-in only)
    external_enrichment: bool = field(
        default_factory=lambda: _env_bool("FORENSIX_EXTERNAL_ENRICHMENT", False)
    )
    virustotal_api_key: str = field(default_factory=lambda: _env_str("VIRUSTOTAL_API_KEY", ""))
    abuseipdb_api_key: str = field(default_factory=lambda: _env_str("ABUSEIPDB_API_KEY", ""))

    # Detection thresholds
    brute_force_threshold: int = field(
        default_factory=lambda: _env_int("FORENSIX_BRUTE_FORCE_THRESHOLD", 5)
    )
    brute_force_window_minutes: int = field(
        default_factory=lambda: _env_int("FORENSIX_BRUTE_FORCE_WINDOW_MINUTES", 10)
    )

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_mb * 1024 * 1024

    @property
    def max_archive_uncompressed_bytes(self) -> int:
        return self.max_archive_uncompressed_mb * 1024 * 1024

    @property
    def llm_available(self) -> bool:
        """True only when an API key is present *and* AI was explicitly enabled."""
        return bool(self.openai_api_key) and self.ai_enabled_flag

    @property
    def allowed_evidence_extensions(self) -> List[str]:
        return [
            # Logs and structured exports
            ".evtx", ".log", ".txt", ".csv", ".tsv", ".json", ".jsonl", ".xml",
            # Persistence and configuration artefacts
            ".reg", ".service", ".timer", ".conf", ".cfg", ".ini",
            # Archives, captures and images
            ".zip", ".pcap", ".pcapng", ".raw", ".mem", ".dmp",
            # Binaries and scripts for static analysis
            ".exe", ".dll", ".bin", ".ps1", ".sh", ".py", ".bat", ".vbs", ".yar",
        ]

    def ensure_directories(self) -> None:
        """Create the runtime directories the application writes to."""
        for directory in (
            self.evidence_dir, self.reports_dir, self.cases_dir, self.logs_dir
        ):
            directory.mkdir(parents=True, exist_ok=True)

    def safe_dump(self) -> dict:
        """Settings snapshot with every secret redacted - safe to log or display."""
        return {
            "app_name": self.app_name,
            "version": self.version,
            "debug": self.debug,
            "log_level": self.log_level,
            "api_host": self.api_host,
            "api_port": self.api_port,
            "dashboard_port": self.dashboard_port,
            "database_url": self.database_url,
            "evidence_dir": str(self.evidence_dir),
            "reports_dir": str(self.reports_dir),
            "max_upload_mb": self.max_upload_mb,
            "ai_enabled": self.llm_available,
            "openai_api_key": "***set***" if self.openai_api_key else "***not set***",
            "external_enrichment": self.external_enrichment,
            "virustotal_api_key": "***set***" if self.virustotal_api_key else "***not set***",
            "abuseipdb_api_key": "***set***" if self.abuseipdb_api_key else "***not set***",
            "brute_force_threshold": self.brute_force_threshold,
            "brute_force_window_minutes": self.brute_force_window_minutes,
        }


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the cached settings singleton."""
    return Settings()


settings = get_settings()
