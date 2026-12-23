"""Unit and readiness tests for Redis, Celery configuration, and /api/v1/health/ready."""

from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app
from app.workers.celery_app import check_redis_connection, create_celery_app
from app.workers.tasks import ping_worker


def test_celery_uses_json_only_serialization() -> None:
    settings = Settings(_env_file=None, CELERY_TASK_TIME_LIMIT_SECONDS=90)
    celery = create_celery_app(settings)

    assert celery.conf.task_serializer == "json"
    assert celery.conf.result_serializer == "json"
    assert list(celery.conf.accept_content) == ["json"]
    assert celery.conf.timezone == "UTC"
    assert celery.conf.enable_utc is True
    assert celery.conf.task_time_limit == 90


def test_ping_worker_task_executes_locally() -> None:
    result = ping_worker.apply()
    assert result.successful() is True
    payload = result.get()
    assert payload["status"] == "ok"
    assert payload["worker"] == "safescope"
    assert "timestamp" in payload


def test_redis_check_fails_safely_without_leaking_credentials() -> None:
    secret_pw = "super_secret_unreachable_redis_pw"
    bad_settings = Settings(
        _env_file=None,
        REDIS_URL=f"redis://:{secret_pw}@127.0.0.1:1/0",
    )
    ok, detail = check_redis_connection(bad_settings, timeout_seconds=0.5)
    assert ok is False
    assert detail is not None
    assert secret_pw not in detail


def test_readiness_returns_200_when_postgres_and_redis_healthy() -> None:
    settings = Settings(_env_file=None, APP_ENV="testing")
    app = create_app(settings=settings)
    with (
        patch(
            "app.api.v1.endpoints.health.check_database_connection",
            return_value=(True, None),
        ),
        patch(
            "app.api.v1.endpoints.health.check_redis_connection",
            return_value=(True, None),
        ),
        TestClient(app) as client,
    ):
        response = client.get("/api/v1/health/ready")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ready"
    assert body["checks"]["postgres"]["status"] == "healthy"
    assert body["checks"]["redis"]["status"] == "healthy"


def test_readiness_returns_503_when_dependency_unavailable() -> None:
    settings = Settings(_env_file=None, APP_ENV="testing")
    app = create_app(settings=settings)
    with (
        patch(
            "app.api.v1.endpoints.health.check_database_connection",
            return_value=(False, "Database connection unavailable"),
        ),
        patch(
            "app.api.v1.endpoints.health.check_redis_connection",
            return_value=(True, None),
        ),
        TestClient(app) as client,
    ):
        response = client.get("/api/v1/health/ready")

    assert response.status_code == 503
    body = response.json()
    assert body["status"] == "not_ready"
    assert body["checks"]["postgres"]["status"] == "unavailable"
    assert body["checks"]["redis"]["status"] == "healthy"


def test_live_redis_connection() -> None:
    settings = Settings(_env_file=None)
    ok, detail = check_redis_connection(settings, timeout_seconds=1.0)
    if not ok:
        pytest.skip(f"Redis not reachable in this environment ({detail})")
    assert ok is True
    assert detail is None
