"""Health check endpoint reporting FastAPI application operational status."""

from fastapi import APIRouter, Depends, status

from app.core.config import Settings, get_settings
from app.schemas.health import HealthResponse

router = APIRouter(tags=["health"])


@router.get(
    "/health",
    response_model=HealthResponse,
    status_code=status.HTTP_200_OK,
    summary="Application health check",
    description=(
        "Returns operational status for the SafeScope API process only. "
        "Does not report external dependency health (PostgreSQL, Redis, Celery, or sandbox)."
    ),
)
async def get_health(
    settings: Settings = Depends(get_settings),
) -> HealthResponse:
    """Return validated application status populated from centralized settings."""
    return HealthResponse(
        status="healthy",
        application=settings.APP_NAME,
        version=settings.APP_VERSION,
        environment=settings.APP_ENV,
    )
