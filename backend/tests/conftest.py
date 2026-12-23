"""Shared Pytest fixtures using isolated in-memory settings."""

from collections.abc import Iterator

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.core.config import Settings, get_settings
from app.main import create_app


@pytest.fixture(autouse=True)
def clear_settings_cache() -> Iterator[None]:
    """Ensure cached settings never bleed across tests."""
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def test_settings() -> Settings:
    """Return isolated Settings independent of any local .env file."""
    return Settings(
        _env_file=None,
        APP_NAME="SafeScope",
        APP_VERSION="1.0.0",
        APP_ENV="testing",
        API_V1_PREFIX="/api/v1",
        DEBUG=False,
        LOG_LEVEL="INFO",
        LOG_FORMAT="json",
    )


@pytest.fixture
def app(test_settings: Settings) -> FastAPI:
    """Create a fresh FastAPI application bound to test settings."""
    return create_app(settings=test_settings)


@pytest.fixture
def client(app: FastAPI) -> Iterator[TestClient]:
    """Provide an HTTPX-backed TestClient exercising application lifespan."""
    with TestClient(app, raise_server_exceptions=False) as test_client:
        yield test_client
