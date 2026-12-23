"""Pydantic response schema for the backend health endpoint."""

from typing import Literal

from pydantic import BaseModel

from app.core.config import AppEnvironment


class HealthResponse(BaseModel):
    """Operational status reported by the FastAPI application itself."""

    status: Literal["healthy"] = "healthy"
    application: str
    version: str
    environment: AppEnvironment
