"""Automated tests for centralized Pydantic Settings configuration."""

import json

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.core.config import Settings, get_settings

_ENV_KEYS = (
    "APP_NAME",
    "APP_VERSION",
    "APP_ENV",
    "API_V1_PREFIX",
    "DEBUG",
    "LOG_LEVEL",
    "LOG_FORMAT",
    "DATABASE_URL",
    "DB_POOL_SIZE",
    "DB_MAX_OVERFLOW",
    "DB_ECHO",
    "REDIS_URL",
    "CELERY_BROKER_URL",
    "CELERY_RESULT_BACKEND",
    "CELERY_TASK_ALWAYS_EAGER",
    "CELERY_TASK_TIME_LIMIT_SECONDS",
)


def _clear_app_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in _ENV_KEYS:
        monkeypatch.delenv(key, raising=False)


def test_default_settings_values(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_app_env(monkeypatch)
    settings = Settings(_env_file=None)

    assert settings.APP_NAME == "SafeScope"
    assert settings.APP_VERSION == "1.0.0"
    assert settings.APP_ENV == "development"
    assert settings.API_V1_PREFIX == "/api/v1"
    assert settings.DEBUG is False
    assert settings.LOG_LEVEL == "INFO"
    assert settings.LOG_FORMAT == "json"


def test_environment_variable_overrides(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_app_env(monkeypatch)
    monkeypatch.setenv("APP_NAME", "SafeScopeTest")
    monkeypatch.setenv("APP_VERSION", "1.2.3")
    monkeypatch.setenv("APP_ENV", "TESTING")
    monkeypatch.setenv("API_V1_PREFIX", "/api/v2")
    monkeypatch.setenv("DEBUG", "true")
    monkeypatch.setenv("LOG_LEVEL", "debug")
    monkeypatch.setenv("LOG_FORMAT", "TEXT")

    settings = Settings(_env_file=None)

    assert settings.APP_NAME == "SafeScopeTest"
    assert settings.APP_VERSION == "1.2.3"
    assert settings.APP_ENV == "testing"
    assert settings.API_V1_PREFIX == "/api/v2"
    assert settings.DEBUG is True
    assert settings.LOG_LEVEL == "DEBUG"
    assert settings.LOG_FORMAT == "text"


@pytest.mark.parametrize(
    ("field_name", "bad_value"),
    [
        ("APP_ENV", "staging"),
        ("LOG_LEVEL", "VERBOSE"),
        ("LOG_FORMAT", "xml"),
        ("API_V1_PREFIX", "api/v1"),
        ("API_V1_PREFIX", "/api/v1/"),
        ("API_V1_PREFIX", "/"),
        ("API_V1_PREFIX", "/api/v1 bad"),
        ("APP_NAME", "   "),
        ("APP_VERSION", ""),
    ],
)
def test_invalid_settings_rejected(field_name: str, bad_value: str) -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, **{field_name: bad_value})


def test_debug_rejected_in_production() -> None:
    with pytest.raises(ValidationError, match="DEBUG must be false"):
        Settings(_env_file=None, APP_ENV="production", DEBUG=True)


def test_placeholder_credentials_rejected_in_production() -> None:
    with pytest.raises(ValidationError, match="placeholder credentials in production"):
        Settings(_env_file=None, APP_ENV="production", DEBUG=False)


def test_get_settings_is_cached(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_app_env(monkeypatch)
    first = get_settings()
    second = get_settings()
    assert first is second

    monkeypatch.setenv("APP_VERSION", "9.9.9")
    assert get_settings() is first

    get_settings.cache_clear()
    reloaded = get_settings()
    assert reloaded is not first
    assert reloaded.APP_VERSION == "9.9.9"


def test_sensitive_env_vars_are_not_exposed(
    monkeypatch: pytest.MonkeyPatch, client: TestClient
) -> None:
    secret_db_url = "postgresql+psycopg://user:supersecret@db:5432/safescope"
    secret_redis_url = "redis://:redisSuperSecret@cache:6379/0"
    secret_vt_key = "vt-secret-token-value-12345"
    secret_sandbox = "sandbox-shared-secret-value-999"

    monkeypatch.setenv("DATABASE_URL", secret_db_url)
    monkeypatch.setenv("REDIS_URL", secret_redis_url)
    monkeypatch.setenv("CELERY_BROKER_URL", secret_redis_url)
    monkeypatch.setenv("CELERY_RESULT_BACKEND", secret_redis_url)
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", secret_vt_key)
    monkeypatch.setenv("SANDBOX_SHARED_SECRET", secret_sandbox)

    settings = Settings(_env_file=None)
    dumped = settings.model_dump_json()
    safe_log = json.dumps(settings.safe_log_dict())
    health_text = client.get("/api/v1/health").text

    for output in (dumped, safe_log, health_text):
        assert secret_db_url not in output
        assert secret_redis_url not in output
        assert "supersecret" not in output
        assert "redisSuperSecret" not in output
        assert secret_vt_key not in output
        assert secret_sandbox not in output
