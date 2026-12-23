"""SQLAlchemy engine creation, session dependency, and connectivity check."""

from collections.abc import Generator
from typing import Any

from sqlalchemy import Engine, create_engine, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings, get_settings
from app.core.logging import get_logger

logger = get_logger("database")

_engine_cache: dict[str, Engine] = {}


def create_db_engine(
    settings: Settings | None = None,
    *,
    connect_timeout_seconds: int = 2,
) -> Engine:
    """Create a configured SQLAlchemy Engine from Settings without connecting eagerly."""
    active_settings = settings or get_settings()
    url = active_settings.DATABASE_URL.get_secret_value()
    kwargs: dict[str, Any] = {
        "echo": active_settings.DB_ECHO,
        "pool_pre_ping": True,
        "future": True,
    }
    if not url.startswith("sqlite"):
        kwargs["pool_size"] = active_settings.DB_POOL_SIZE
        kwargs["max_overflow"] = active_settings.DB_MAX_OVERFLOW
        kwargs["connect_args"] = {"connect_timeout": connect_timeout_seconds}
    return create_engine(url, **kwargs)


def get_engine(settings: Settings | None = None) -> Engine:
    """Return a cached Engine keyed by database URL to avoid repeated pool creation."""
    active_settings = settings or get_settings()
    url = active_settings.DATABASE_URL.get_secret_value()
    engine = _engine_cache.get(url)
    if engine is None:
        engine = create_db_engine(active_settings)
        _engine_cache[url] = engine
    return engine


def dispose_engines() -> None:
    """Dispose and clear all cached SQLAlchemy engines (useful in tests/shutdown)."""
    for engine in list(_engine_cache.values()):
        engine.dispose()
    _engine_cache.clear()


def get_session_factory(
    settings: Settings | None = None,
) -> sessionmaker[Session]:
    """Return a sessionmaker bound to the active Engine."""
    return sessionmaker(
        bind=get_engine(settings),
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a scoped database session."""
    session = get_session_factory()()
    try:
        yield session
    finally:
        session.close()


def check_database_connection(
    settings: Settings | None = None,
    *,
    connect_timeout_seconds: int = 2,
) -> tuple[bool, str | None]:
    """Execute ``SELECT 1`` against the configured database and return safe status."""
    engine: Engine | None = None
    try:
        engine = create_db_engine(
            settings,
            connect_timeout_seconds=connect_timeout_seconds,
        )
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return True, None
    except SQLAlchemyError as exc:
        logger.warning(
            "Database readiness check failed",
            extra={"context": {"error_type": type(exc).__name__}},
        )
        return False, "Database connection unavailable"
    except Exception as exc:
        logger.error(
            "Unexpected error during database readiness check",
            extra={"context": {"error_type": type(exc).__name__}},
        )
        return False, "Database connection unavailable"
    finally:
        if engine is not None:
            engine.dispose()
