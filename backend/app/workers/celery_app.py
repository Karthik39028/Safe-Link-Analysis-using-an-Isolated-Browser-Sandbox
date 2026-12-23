"""Celery application factory and Redis connectivity check."""

import redis
from celery import Celery
from redis.exceptions import RedisError

from app.core.config import Settings, get_settings
from app.core.logging import get_logger

logger = get_logger("workers")


def create_celery_app(settings: Settings | None = None) -> Celery:
    """Create a configured Celery instance using JSON-only serialization."""
    active_settings = settings or get_settings()
    app = Celery(
        "safescope",
        broker=active_settings.CELERY_BROKER_URL.get_secret_value(),
        backend=active_settings.CELERY_RESULT_BACKEND.get_secret_value(),
        include=["app.workers.tasks"],
    )
    app.conf.update(
        task_serializer="json",
        result_serializer="json",
        accept_content=["json"],
        timezone="UTC",
        enable_utc=True,
        task_track_started=True,
        worker_prefetch_multiplier=1,
        broker_connection_retry_on_startup=True,
        task_time_limit=active_settings.CELERY_TASK_TIME_LIMIT_SECONDS,
        task_always_eager=active_settings.CELERY_TASK_ALWAYS_EAGER,
        task_eager_propagates=active_settings.CELERY_TASK_ALWAYS_EAGER,
        result_expires=3600,
    )
    return app


celery_app = create_celery_app()


def check_redis_connection(
    settings: Settings | None = None,
    *,
    timeout_seconds: float = 2.0,
) -> tuple[bool, str | None]:
    """Execute ``PING`` against the configured Redis instance and return safe status."""
    active_settings = settings or get_settings()
    client: redis.Redis | None = None
    try:
        client = redis.Redis.from_url(
            active_settings.REDIS_URL.get_secret_value(),
            socket_connect_timeout=timeout_seconds,
            socket_timeout=timeout_seconds,
        )
        client.ping()
        return True, None
    except RedisError as exc:
        logger.warning(
            "Redis readiness check failed",
            extra={"context": {"error_type": type(exc).__name__}},
        )
        return False, "Redis connection unavailable"
    except Exception as exc:
        logger.error(
            "Unexpected error during Redis readiness check",
            extra={"context": {"error_type": type(exc).__name__}},
        )
        return False, "Redis connection unavailable"
    finally:
        if client is not None:
            client.close()
