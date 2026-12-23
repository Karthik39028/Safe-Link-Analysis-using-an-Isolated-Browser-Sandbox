"""Health and dependency readiness endpoints for the SafeScope API."""

from fastapi import APIRouter, Depends, Response, status

from app.core.config import Settings, get_settings
from app.models.session import check_database_connection
from app.schemas.health import DependencyStatus, HealthResponse, ReadinessResponse
from app.workers.celery_app import check_redis_connection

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


@router.get(
    "/health/ready",
    response_model=ReadinessResponse,
    summary="Dependency readiness check",
    description=(
        "Performs live connectivity checks against PostgreSQL (SELECT 1) and Redis (PING). "
        "Returns HTTP 200 when all backing services are reachable, or HTTP 503 otherwise. "
        "Does not claim browser sandbox readiness."
    ),
)
def get_readiness(
    response: Response,
    settings: Settings = Depends(get_settings),
) -> ReadinessResponse:
    """Check real connectivity to PostgreSQL and Redis without fabricating status."""
    db_ok, db_detail = check_database_connection(settings)
    redis_ok, redis_detail = check_redis_connection(settings)

    checks = {
        "postgres": DependencyStatus(
            status="healthy" if db_ok else "unavailable",
            detail=db_detail,
        ),
        "redis": DependencyStatus(
            status="healthy" if redis_ok else "unavailable",
            detail=redis_detail,
        ),
    }
    all_ready = db_ok and redis_ok
    if not all_ready:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE

    return ReadinessResponse(
        status="ready" if all_ready else "not_ready",
        application=settings.APP_NAME,
        version=settings.APP_VERSION,
        environment=settings.APP_ENV,
        checks=checks,
    )
