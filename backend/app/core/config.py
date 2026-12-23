"""Centralized application configuration using Pydantic Settings v2."""

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

AppEnvironment = Literal["development", "testing", "production"]
LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
LogFormat = Literal["json", "text"]

DEFAULT_ENV_FILE: Path = Path(__file__).resolve().parents[2] / ".env"
_PLACEHOLDER_SECRET = "CHANGE_ME_LOCAL_DEV_ONLY"


class Settings(BaseSettings):
    """Validated runtime settings for the SafeScope backend API and workers."""

    model_config = SettingsConfigDict(
        env_file=DEFAULT_ENV_FILE,
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # --- Application (Stage 1A) ---
    APP_NAME: str = Field(default="SafeScope", min_length=1, max_length=100)
    APP_VERSION: str = Field(default="1.0.0", min_length=1, max_length=32)
    APP_ENV: AppEnvironment = "development"
    API_V1_PREFIX: str = "/api/v1"
    DEBUG: bool = False
    LOG_LEVEL: LogLevel = "INFO"
    LOG_FORMAT: LogFormat = "json"
    CORS_ALLOWED_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"

    # --- Database (Stage 1B) ---
    DATABASE_URL: SecretStr = Field(
        default=SecretStr(
            "postgresql+psycopg://safescope:CHANGE_ME_LOCAL_DEV_ONLY@localhost:5432/safescope"
        )
    )
    DB_POOL_SIZE: int = Field(default=5, ge=1, le=50)
    DB_MAX_OVERFLOW: int = Field(default=10, ge=0, le=100)
    DB_ECHO: bool = False
    EVIDENCE_RETENTION_DAYS: int = Field(default=30, ge=1, le=365)

    # --- Redis & Celery (Stage 1B) ---
    REDIS_URL: SecretStr = Field(
        default=SecretStr("redis://:CHANGE_ME_LOCAL_DEV_ONLY@localhost:6379/0")
    )
    CELERY_BROKER_URL: SecretStr = Field(
        default=SecretStr("redis://:CHANGE_ME_LOCAL_DEV_ONLY@localhost:6379/1")
    )
    CELERY_RESULT_BACKEND: SecretStr = Field(
        default=SecretStr("redis://:CHANGE_ME_LOCAL_DEV_ONLY@localhost:6379/2")
    )
    CELERY_TASK_ALWAYS_EAGER: bool = False
    CELERY_TASK_TIME_LIMIT_SECONDS: int = Field(default=120, ge=10, le=600)

    # --- Isolated Browser Sandbox (Stage 2) ---
    SANDBOX_ENABLED: bool = True
    SANDBOX_IMAGE: str = "safescope-sandbox:latest"
    SANDBOX_NETWORK: str = "safescope_sandbox_internal"
    SANDBOX_EGRESS_PROXY_URL: str = "http://safescope-egress-proxy:3128"
    SANDBOX_MAX_EXECUTION_SECONDS: int = Field(default=45, ge=5, le=180)
    SANDBOX_NAVIGATION_TIMEOUT_MS: int = Field(default=20000, ge=2000, le=60000)
    SANDBOX_MEMORY_LIMIT: str = "1024m"
    SANDBOX_CPU_LIMIT: str = "1.0"
    SANDBOX_PIDS_LIMIT: int = Field(default=256, ge=64, le=1024)
    SANDBOX_MAX_REDIRECTS: int = Field(default=10, ge=1, le=25)
    SANDBOX_MAX_DOWNLOAD_BYTES: int = Field(default=10485760, ge=1024, le=52428800)
    SANDBOX_ALLOW_TEST_TARGET: str = ""

    # --- Optional Local Threat Intelligence Feed ---
    THREAT_INTEL_BLOCKLIST_PATH: str = ""

    @field_validator("APP_NAME", "APP_VERSION", mode="before")
    @classmethod
    def _strip_non_empty_text(cls, value: object) -> object:
        if isinstance(value, str):
            stripped = value.strip()
            if not stripped:
                raise ValueError("Value must not be empty or whitespace only.")
            return stripped
        return value

    @field_validator("APP_ENV", "LOG_FORMAT", mode="before")
    @classmethod
    def _normalize_lowercase(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip().lower()
        return value

    @field_validator("LOG_LEVEL", mode="before")
    @classmethod
    def _normalize_uppercase(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip().upper()
        return value

    @field_validator("API_V1_PREFIX", mode="before")
    @classmethod
    def _validate_api_prefix(cls, value: object) -> str:
        if not isinstance(value, str):
            raise ValueError("API_V1_PREFIX must be a string.")
        prefix = value.strip()
        if not prefix or not prefix.startswith("/"):
            raise ValueError("API_V1_PREFIX must start with '/'.")
        if len(prefix) > 1 and prefix.endswith("/"):
            raise ValueError("API_V1_PREFIX must not end with '/'.")
        if prefix == "/":
            raise ValueError("API_V1_PREFIX must specify a versioned path prefix.")
        if any(char.isspace() for char in prefix):
            raise ValueError("API_V1_PREFIX must not contain whitespace.")
        return prefix

    def cors_origins_list(self) -> list[str]:
        """Return parsed CORS origins list."""
        return [
            origin.strip().rstrip("/")
            for origin in self.CORS_ALLOWED_ORIGINS.split(",")
            if origin.strip()
        ]

    @model_validator(mode="after")
    def _enforce_production_guards(self) -> "Settings":
        if self.APP_ENV == "production":
            if self.DEBUG:
                raise ValueError("DEBUG must be false when APP_ENV is 'production'.")
            if "*" in self.cors_origins_list():
                raise ValueError(
                    "CORS_ALLOWED_ORIGINS must not contain '*' in production."
                )
            for field_name in (
                "DATABASE_URL",
                "REDIS_URL",
                "CELERY_BROKER_URL",
                "CELERY_RESULT_BACKEND",
            ):
                secret_value = getattr(self, field_name).get_secret_value()
                if _PLACEHOLDER_SECRET in secret_value:
                    raise ValueError(
                        f"{field_name} must not use placeholder credentials in production."
                    )
        return self

    def safe_log_dict(self) -> dict[str, str | bool]:
        """Return non-sensitive operational settings suitable for startup logs."""
        return {
            "application": self.APP_NAME,
            "version": self.APP_VERSION,
            "environment": self.APP_ENV,
            "api_v1_prefix": self.API_V1_PREFIX,
            "debug": self.DEBUG,
            "log_level": self.LOG_LEVEL,
            "log_format": self.LOG_FORMAT,
            "sandbox_enabled": self.SANDBOX_ENABLED,
        }


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the cached Settings instance for the current process."""
    return Settings()
