"""Database engine and session management (SQLite + SQLAlchemy 2.x)."""
from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.config import settings
from app.database.models import Base
from app.utils.logging import get_logger

logger = get_logger(__name__)

_SCHEMA_VERSION = 1


def _build_engine() -> Engine:
    url = settings.database_url
    connect_args = {}
    if url.startswith("sqlite"):
        connect_args = {"check_same_thread": False, "timeout": 30}
        # Make sure the parent directory of a file-based SQLite DB exists.
        raw_path = url.split("sqlite:///")[-1]
        if raw_path and raw_path != ":memory:":
            db_path = Path(raw_path)
            if not db_path.is_absolute():
                db_path = (Path(settings.database_url and ".") / db_path).resolve()
            db_path.parent.mkdir(parents=True, exist_ok=True)
    return create_engine(url, echo=False, future=True, connect_args=connect_args)


engine: Engine = _build_engine()
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False,
                            expire_on_commit=False, future=True)


@event.listens_for(Engine, "connect")
def _set_sqlite_pragmas(dbapi_connection, connection_record):  # pragma: no cover - driver hook
    """Enable foreign keys and WAL for SQLite connections."""
    module = type(dbapi_connection).__module__
    if "sqlite" not in module:
        return
    cursor = dbapi_connection.cursor()
    try:
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA synchronous=NORMAL")
    finally:
        cursor.close()


def init_db(create_dirs: bool = True) -> None:
    """Create tables and record the schema version.  Safe to call repeatedly."""
    if create_dirs:
        settings.ensure_directories()
    Base.metadata.create_all(bind=engine)
    _record_schema_version()
    logger.info("Database initialised at %s", settings.database_url)


def _record_schema_version() -> None:
    """Store a simple schema version so future upgrades have a reference point.

    ForensiX uses an additive schema-update approach (documented in
    docs/ARCHITECTURE.md) rather than a migration framework, keeping the
    dependency footprint small for a single-VM deployment.
    """
    with engine.begin() as conn:
        conn.execute(text(
            "CREATE TABLE IF NOT EXISTS schema_version ("
            "  version INTEGER PRIMARY KEY,"
            "  applied_at TEXT NOT NULL)"
        ))
        existing = conn.execute(
            text("SELECT version FROM schema_version WHERE version = :v"),
            {"v": _SCHEMA_VERSION},
        ).first()
        if existing is None:
            conn.execute(
                text("INSERT INTO schema_version (version, applied_at) "
                     "VALUES (:v, datetime('now'))"),
                {"v": _SCHEMA_VERSION},
            )


def get_schema_version() -> int:
    """Return the highest applied schema version (0 when uninitialised)."""
    try:
        with engine.connect() as conn:
            row = conn.execute(text("SELECT MAX(version) FROM schema_version")).first()
            return int(row[0]) if row and row[0] is not None else 0
    except Exception:  # pragma: no cover - table may not exist yet
        return 0


def database_ready() -> bool:
    """True when the expected tables are present."""
    try:
        existing = set(inspect(engine).get_table_names())
    except Exception:  # pragma: no cover - driver/connection failure
        return False
    return set(Base.metadata.tables).issubset(existing)


@contextmanager
def session_scope() -> Iterator[Session]:
    """Transactional session context manager."""
    session = SessionLocal()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def get_session() -> Iterator[Session]:
    """FastAPI dependency yielding a database session."""
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


def reset_database() -> None:
    """Drop and recreate all tables.  Used by tests and ``--reset`` tooling."""
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    _record_schema_version()
    logger.warning("Database schema reset")
