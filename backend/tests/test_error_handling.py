"""Automated tests for centralized FastAPI exception handling."""

import pytest
from fastapi import FastAPI, HTTPException, status
from fastapi.testclient import TestClient
from pydantic import BaseModel, Field

from app.core.config import Settings
from app.core.exceptions import AppException
from app.main import create_app
from app.schemas.error import ErrorDetail


class _SamplePayload(BaseModel):
    target_count: int = Field(ge=1)
    label: str = Field(min_length=3)


def _create_isolated_error_test_app() -> FastAPI:
    """Create a fresh app with test-only routes that exercise error handlers."""
    settings = Settings(
        _env_file=None,
        APP_ENV="testing",
        LOG_LEVEL="ERROR",
        LOG_FORMAT="json",
    )
    isolated_app = create_app(settings=settings)

    @isolated_app.post("/__test/validate")
    async def validate_route(payload: _SamplePayload) -> dict[str, str | int]:
        return {"target_count": payload.target_count, "label": payload.label}

    @isolated_app.get("/__test/app-error")
    async def app_error_route() -> None:
        raise AppException(
            "Domain validation failed",
            code="DOMAIN_RULE_VIOLATION",
            status_code=status.HTTP_409_CONFLICT,
            details=[ErrorDetail(field="label", message="Already exists", type="conflict")],
        )

    @isolated_app.get("/__test/http-401")
    async def unauthorized_route() -> None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    @isolated_app.get("/__test/http-403")
    async def forbidden_route() -> None:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied")

    @isolated_app.get("/__test/http-429")
    async def rate_limited_route() -> None:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many requests",
            headers={"Retry-After": "60"},
        )

    @isolated_app.get("/__test/http-500")
    async def http_500_route() -> None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="sensitive_internal_http_error_detail",
        )

    @isolated_app.get("/__test/boom")
    async def unexpected_error_route() -> None:
        raise RuntimeError(r"DB_PASSWORD=supersecret at C:\internal\secret_module.py")

    return isolated_app


@pytest.fixture
def error_client() -> TestClient:
    return TestClient(_create_isolated_error_test_app(), raise_server_exceptions=False)


def test_not_found_returns_consistent_error_schema(client: TestClient) -> None:
    response = client.get("/api/v1/does-not-exist")

    assert response.status_code == 404
    body = response.json()
    assert body["success"] is False
    assert body["error"]["code"] == "NOT_FOUND"
    assert isinstance(body["error"]["message"], str)
    assert body["error"]["details"] == []


def test_method_not_allowed_returns_consistent_error_schema(
    client: TestClient,
) -> None:
    response = client.post("/api/v1/health")

    assert response.status_code == 405
    assert "allow" in response.headers
    assert "GET" in response.headers["allow"]
    body = response.json()
    assert body["success"] is False
    assert body["error"]["code"] == "METHOD_NOT_ALLOWED"
    assert body["error"]["details"] == []


def test_http_exception_401_preserves_www_authenticate_header(
    error_client: TestClient,
) -> None:
    response = error_client.get("/__test/http-401")

    assert response.status_code == 401
    assert response.headers.get("www-authenticate") == "Bearer"
    assert response.json() == {
        "success": False,
        "error": {
            "code": "UNAUTHORIZED",
            "message": "Authentication required",
            "details": [],
        },
    }


def test_http_exception_preserves_custom_headers(
    error_client: TestClient,
) -> None:
    response = error_client.get("/__test/http-429")

    assert response.status_code == 429
    assert response.headers.get("retry-after") == "60"
    assert response.json() == {
        "success": False,
        "error": {
            "code": "RATE_LIMITED",
            "message": "Too many requests",
            "details": [],
        },
    }


def test_validation_error_returns_422_without_echoing_raw_input(
    error_client: TestClient,
) -> None:
    secret_input = "raw-secret-user-input-should-not-echo"
    response = error_client.post(
        "/__test/validate",
        json={"target_count": "not-an-int", "label": secret_input},
    )

    assert response.status_code == 422
    body = response.json()
    assert body["success"] is False
    assert body["error"]["code"] == "VALIDATION_ERROR"
    assert body["error"]["message"] == "Request validation failed"
    assert len(body["error"]["details"]) >= 1
    assert secret_input not in response.text


def test_app_exception_returns_custom_status_and_details(
    error_client: TestClient,
) -> None:
    response = error_client.get("/__test/app-error")

    assert response.status_code == 409
    assert response.json() == {
        "success": False,
        "error": {
            "code": "DOMAIN_RULE_VIOLATION",
            "message": "Domain validation failed",
            "details": [
                {
                    "field": "label",
                    "message": "Already exists",
                    "type": "conflict",
                }
            ],
        },
    }


def test_http_exception_403_returns_consistent_response(
    error_client: TestClient,
) -> None:
    response = error_client.get("/__test/http-403")

    assert response.status_code == 403
    assert response.json() == {
        "success": False,
        "error": {
            "code": "FORBIDDEN",
            "message": "Access denied",
            "details": [],
        },
    }


def test_http_exception_500_masks_internal_detail(
    error_client: TestClient,
) -> None:
    response = error_client.get("/__test/http-500")

    assert response.status_code == 500
    body = response.json()
    assert body["success"] is False
    assert body["error"]["code"] == "INTERNAL_SERVER_ERROR"
    assert body["error"]["message"] == "An unexpected internal error occurred."
    assert body["error"]["details"] == []
    assert "sensitive_internal_http_error_detail" not in response.text


def test_unexpected_exception_does_not_leak_internal_details(
    error_client: TestClient,
) -> None:
    response = error_client.get("/__test/boom")

    assert response.status_code == 500
    body = response.json()
    assert body == {
        "success": False,
        "error": {
            "code": "INTERNAL_SERVER_ERROR",
            "message": "An unexpected internal error occurred.",
            "details": [],
        },
    }
    text = response.text
    assert "Traceback" not in text
    assert "DB_PASSWORD" not in text
    assert "supersecret" not in text
    assert "secret_module.py" not in text
