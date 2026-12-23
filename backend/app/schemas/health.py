"""Pydantic response schemas for health and dependency readiness endpoints."""

from typing import Literal

from pydantic import BaseModel

from app.core.config import AppEnvironment


class HealthResponse(BaseModel):
    """Operational status reported by the FastAPI application itself."""

    status: Literal["healthy"] = "healthy"
    application: str
    version: str
    environment: AppEnvironment


class DependencyStatus(BaseModel):
    """Verified connectivity status for an individual backing service."""

    status: Literal["healthy", "unavailable"]
    detail: str | None = None


class ReadinessResponse(BaseModel):
    """Readiness check reporting live PostgreSQL and Redis connectivity."""

    status: Literal["ready", "not_ready"]
    application: str
    version: str
    environment: AppEnvironment
    checks: dict[str, DependencyStatus]
