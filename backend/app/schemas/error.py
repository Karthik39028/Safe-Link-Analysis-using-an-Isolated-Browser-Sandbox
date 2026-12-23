"""Standardized Pydantic error response schemas."""

from typing import Literal

from pydantic import BaseModel, Field


class ErrorDetail(BaseModel):
    """Structured detail item for validation or domain errors."""

    field: str | None = None
    message: str
    type: str | None = None


class ErrorPayload(BaseModel):
    """Normalized error object returned in API error responses."""

    code: str
    message: str
    details: list[ErrorDetail] = Field(default_factory=list)


class ErrorResponse(BaseModel):
    """Top-level envelope for all SafeScope API error responses."""

    success: Literal[False] = False
    error: ErrorPayload
