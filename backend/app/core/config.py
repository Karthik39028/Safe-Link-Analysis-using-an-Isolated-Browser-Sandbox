"""Centralized application configuration using Pydantic Settings v2."""

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

AppEnvironment = Literal["development", "testing", "production"]
LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
LogFormat = Literal["json", "text"]

DEFAULT_ENV_FILE: Path = Path(__file__).resolve().parents[2] / ".env"


class Settings(BaseSettings):
    """Validated runtime settings for the SafeScope backend API."""

    model_config = SettingsConfigDict(
        env_file=DEFAULT_ENV_FILE,
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    APP_NAME: str = Field(default="SafeScope", min_length=1, max_length=100)
    APP_VERSION: str = Field(default="1.0.0", min_length=1, max_length=32)
    APP_ENV: AppEnvironment = "development"
    API_V1_PREFIX: str = "/api/v1"
    DEBUG: bool = False
    LOG_LEVEL: LogLevel = "INFO"
    LOG_FORMAT: LogFormat = "json"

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

    @model_validator(mode="after")
    def _reject_debug_in_production(self) -> "Settings":
        if self.APP_ENV == "production" and self.DEBUG:
            raise ValueError("DEBUG must be false when APP_ENV is 'production'.")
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
        }


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the cached Settings instance for the current process."""
    return Settings()
