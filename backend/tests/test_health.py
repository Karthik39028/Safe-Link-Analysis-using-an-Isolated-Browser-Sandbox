"""Automated tests for the Stage 1A health endpoint and OpenAPI routes."""

from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app


def test_health_endpoint_returns_expected_payload(
    client: TestClient, test_settings: Settings
) -> None:
    response = client.get("/api/v1/health")

    assert response.status_code == 200
    body = response.json()
    assert set(body.keys()) == {"status", "application", "version", "environment"}
    assert body == {
        "status": "healthy",
        "application": test_settings.APP_NAME,
        "version": test_settings.APP_VERSION,
        "environment": test_settings.APP_ENV,
    }


def test_health_endpoint_reflects_configured_settings() -> None:
    custom_settings = Settings(
        _env_file=None,
        APP_NAME="SafeScopeCustom",
        APP_VERSION="2.3.4",
        APP_ENV="production",
        API_V1_PREFIX="/api/v1",
        DEBUG=False,
        LOG_LEVEL="WARNING",
        LOG_FORMAT="json",
        DATABASE_URL="postgresql+psycopg://produser:test-non-placeholder@db:5432/safescope",
        REDIS_URL="redis://:test-non-placeholder@redis:6379/0",
        CELERY_BROKER_URL="redis://:test-non-placeholder@redis:6379/1",
        CELERY_RESULT_BACKEND="redis://:test-non-placeholder@redis:6379/2",
    )
    custom_app = create_app(settings=custom_settings)

    with TestClient(custom_app) as custom_client:
        response = custom_client.get("/api/v1/health")

    assert response.status_code == 200
    assert response.json() == {
        "status": "healthy",
        "application": "SafeScopeCustom",
        "version": "2.3.4",
        "environment": "production",
    }


def test_health_endpoint_does_not_fabricate_dependencies(
    client: TestClient,
) -> None:
    response = client.get("/api/v1/health")
    assert response.status_code == 200

    body = response.json()
    forbidden_keys = {
        "postgres",
        "postgresql",
        "database",
        "db",
        "redis",
        "celery",
        "sandbox",
        "dependencies",
    }
    assert forbidden_keys.isdisjoint(body.keys())


def test_openapi_docs_and_schema_are_accessible(client: TestClient) -> None:
    docs_response = client.get("/docs")
    assert docs_response.status_code == 200
    assert "swagger" in docs_response.text.lower()

    schema_response = client.get("/api/v1/openapi.json")
    assert schema_response.status_code == 200
    schema = schema_response.json()
    assert "/api/v1/health" in schema["paths"]
    assert schema["info"]["title"] == "SafeScope"
    assert schema["info"]["version"] == "1.0.0"
