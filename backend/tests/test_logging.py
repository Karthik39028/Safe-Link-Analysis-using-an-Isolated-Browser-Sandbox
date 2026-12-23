"""Security regression tests for structured logging and secret redaction."""

import io
import json
import logging

import pytest

from app.core.logging import (
    LOGGER_NAMESPACE,
    REDACTED,
    JsonLogFormatter,
    SensitiveDataFilter,
    configure_logging,
    get_logger,
    redact_sensitive_text,
    sanitize_log_context,
)


def test_quoted_password_redaction() -> None:
    secret = "my-secret-pass-01"
    result = redact_sensitive_text(f'password="{secret}" status=healthy')

    assert secret not in result
    assert "status=healthy" in result


def test_single_quoted_secret_redaction() -> None:
    secret = "top-secret-value-02"
    result = redact_sensitive_text(f"secret='{secret}' mode=safe")

    assert secret not in result
    assert "mode=safe" in result


def test_json_password_redaction_preserves_valid_json() -> None:
    secret = "hunter2-json-secret"
    raw = json.dumps({"password": secret, "status": "healthy"})
    redacted = redact_sensitive_text(raw)

    assert secret not in redacted
    parsed = json.loads(redacted)
    assert parsed["password"] == REDACTED
    assert parsed["status"] == "healthy"


def test_json_api_key_and_token_redaction_preserves_valid_json() -> None:
    api_key = "abc123-live-key"
    token = "secret-value-9988"
    raw = f'{{"api_key": "{api_key}", "token":"{token}", "component": "api"}}'
    redacted = redact_sensitive_text(raw)

    assert api_key not in redacted
    assert token not in redacted
    parsed = json.loads(redacted)
    assert parsed["api_key"] == REDACTED
    assert parsed["token"] == REDACTED
    assert parsed["component"] == "api"


def test_postgresql_uri_redaction() -> None:
    user = "pgadmin_user"
    secret = "PgSuperSecret99"
    result = redact_sensitive_text(
        f"Connecting to postgresql://{user}:{secret}@localhost:5432/safescope"
    )

    assert user not in result
    assert secret not in result
    assert "postgresql://" in result
    assert "localhost:5432/safescope" in result


def test_postgresql_asyncpg_uri_redaction() -> None:
    user = "async_db_user"
    secret = "AsyncSecret42"
    result = redact_sensitive_text(
        f"postgresql+asyncpg://{user}:{secret}@localhost/database"
    )

    assert user not in result
    assert secret not in result
    assert "postgresql+asyncpg://" in result
    assert "localhost/database" in result


def test_redis_uri_redaction() -> None:
    user = "redis_user"
    secret = "RedisSecret77"
    redacted_plain = redact_sensitive_text(f"redis://{user}:{secret}@localhost:6379/0")
    redacted_tls = redact_sensitive_text(f"rediss://{user}:{secret}@cache.local:6380/1")

    for val, host in ((redacted_plain, "localhost:6379/0"), (redacted_tls, "cache.local:6380/1")):
        assert user not in val
        assert secret not in val
        assert host in val


def test_redis_password_only_uri_redaction() -> None:
    secret = "OnlyRedisPass88"
    result = redact_sensitive_text(f"redis://:{secret}@localhost:6379")

    assert secret not in result
    assert "redis://" in result
    assert "localhost:6379" in result


def test_uri_password_containing_at_sign() -> None:
    secret_part = "p@ssword"
    result_http = redact_sensitive_text(
        f"https://appuser:{secret_part}@example.com/path?token=t99&safe=ok"
    )
    result_pg = redact_sensitive_text(
        f"postgresql+asyncpg://appuser:{secret_part}@db.internal:5432/app"
    )

    assert "appuser" not in result_http
    assert secret_part not in result_http
    assert "t99" not in result_http
    assert "example.com/path" in result_http
    assert "safe=ok" in result_http

    assert "appuser" not in result_pg
    assert secret_part not in result_pg
    assert "db.internal:5432/app" in result_pg


def test_cookie_header_redaction() -> None:
    cookie_val = "sid_single_secret_123"
    result = redact_sensitive_text(f"Cookie: session_id={cookie_val}")

    assert cookie_val not in result
    assert "Cookie: " in result


def test_multiple_cookie_pairs_and_headers_redaction() -> None:
    s1 = "first_cookie_secret"
    s2 = "csrf_cookie_secret"
    s3 = "second_header_secret"
    raw = f"Cookie: a={s1}; csrftoken={s2}; theme=dark\nCookie: other={s3}"
    result = redact_sensitive_text(raw)

    assert s1 not in result
    assert s2 not in result
    assert s3 not in result
    assert "theme=dark" not in result


def test_set_cookie_header_redaction() -> None:
    secret = "set_cookie_xyz789"
    result = redact_sensitive_text(f"Set-Cookie: session={secret}; HttpOnly; Secure")

    assert secret not in result
    assert "HttpOnly" not in result


def test_bearer_token_with_punctuation() -> None:
    token = "tok:part1/part2|part3_part4-part5.sig"
    result = redact_sensitive_text(f"Authorization: Bearer {token}")

    assert token not in result
    assert "part1" not in result
    assert "part2" not in result
    assert "part3" not in result
    assert "part4" not in result
    assert "part5" not in result


def test_basic_authentication_redaction() -> None:
    encoded = "dXNlcjpwYXNzMTIz=="
    result = redact_sensitive_text(f"Authorization: Basic {encoded}")

    assert encoded not in result
    assert "Authorization: Basic " in result


def test_nested_dictionaries_and_lists_sanitization() -> None:
    nested = {
        "api_key": "top-level-key-secret",
        "items": [
            {"token": "nested-token-secret", "note": "Bearer abc:def/ghi|jkl"},
            {"component": "health", "detail": 'password="inline-list-secret"'},
        ],
    }
    sanitized = sanitize_log_context(nested)

    assert sanitized["api_key"] == REDACTED
    assert sanitized["items"][0]["token"] == REDACTED
    assert "abc:def/ghi|jkl" not in sanitized["items"][0]["note"]
    assert "inline-list-secret" not in sanitized["items"][1]["detail"]
    assert sanitized["items"][1]["component"] == "health"


def test_tuple_and_set_context_values_sanitization() -> None:
    secret_tuple = "tuple-secret-123"
    secret_set = "set-secret-456"
    sanitized = sanitize_log_context(
        {
            "pair": (f"password={secret_tuple}", "harmless"),
            "tags": {f"token={secret_set}", "normal-tag"},
        }
    )

    serialized = json.dumps(sanitized)
    assert secret_tuple not in serialized
    assert secret_set not in serialized
    assert "harmless" in serialized
    assert "normal-tag" in serialized


def test_exception_and_custom_objects_in_context() -> None:
    class _WeirdObj:
        def __str__(self) -> str:
            return "api_key=custom_obj_secret"

    secret_exc = "exc_password_secret"
    sanitized = sanitize_log_context(
        {
            "err": RuntimeError(f"DB failed password={secret_exc}"),
            "weird": _WeirdObj(),
        }
    )

    serialized = json.dumps(sanitized)
    assert secret_exc not in serialized
    assert "custom_obj_secret" not in serialized
    assert "RuntimeError:" in sanitized["err"]


def test_repeated_redaction_is_idempotent() -> None:
    sample = (
        'Authorization: Bearer tok:1/2|3_4-5 '
        'postgresql+asyncpg://u:p@ss@localhost:5432/db '
        'https://u:p@example.com/?api_key=k1&ok=1 '
        '{"password": "pw1"} '
        "Cookie: sid=c1; csrf=c2"
    )
    once = redact_sensitive_text(sample)
    twice = redact_sensitive_text(once)
    thrice = redact_sensitive_text(twice)

    assert once == twice == thrice
    for secret in ("tok:1/2|3_4-5", "p@ss", "k1", "pw1", "c1", "c2"):
        assert secret not in thrice


def test_malformed_uri_fails_closed() -> None:
    result = redact_sensitive_text("https://user:pass@[::1:8080/path?token=malformedTok")

    assert "user" not in result
    assert "pass" not in result
    assert "malformedTok" not in result
    assert result == REDACTED


def test_json_and_text_formatters_protect_secrets_and_avoid_duplicate_handlers(
    capsys: pytest.CaptureFixture[str],
) -> None:
    configure_logging(level="INFO", log_format="json")
    configure_logging(level="INFO", log_format="json")
    namespace_logger = logging.getLogger(LOGGER_NAMESPACE)
    assert len(namespace_logger.handlers) == 1
    assert namespace_logger.propagate is False

    logger = get_logger("test.redaction")
    logger.info(
        'Request Authorization: Bearer mySecretToken123 '
        'https://user:pass@example.com/path?api_key=abc999&safe=ok '
        '{"password": "jsonSecretVal"}',
        extra={
            "context": {
                "authorization": "Bearer nested-secret",
                "cookie": "session=xyz",
                "db_uri": "postgresql+asyncpg://dbu:dbp@localhost/safescope",
                "component": "health",
            }
        },
    )

    raw_output = capsys.readouterr().out.strip()
    record = json.loads(raw_output)

    for secret in (
        "mySecretToken123",
        "user:pass",
        "abc999",
        "jsonSecretVal",
        "nested-secret",
        "session=xyz",
        "dbu",
        "dbp",
    ):
        assert secret not in raw_output

    assert "timestamp" in record
    assert record["level"] == "INFO"
    assert record["logger"] == f"{LOGGER_NAMESPACE}.test.redaction"
    assert "safe=ok" in record["message"]
    assert record["context"]["authorization"] == REDACTED
    assert record["context"]["cookie"] == REDACTED
    assert record["context"]["component"] == "health"

    # Also verify TextLogFormatter + exception_type-only serialization.
    buf = io.StringIO()
    isolated = logging.getLogger("safescope.test.exc_isolated")
    isolated.handlers.clear()
    isolated.propagate = False
    handler = logging.StreamHandler(buf)
    handler.addFilter(SensitiveDataFilter())
    handler.setFormatter(JsonLogFormatter())
    isolated.addHandler(handler)
    try:
        raise RuntimeError("password=excBodySecret")
    except RuntimeError:
        isolated.exception("Failure calling upstream")
    exc_output = buf.getvalue().strip()
    exc_record = json.loads(exc_output)
    assert "excBodySecret" not in exc_output
    assert exc_record["exception_type"] == "RuntimeError"

    configure_logging(level="DEBUG", log_format="text")
    assert len(namespace_logger.handlers) == 1
    get_logger("test.text").debug("password=topsecretvalue")
    text_output = capsys.readouterr().out.strip()
    assert "DEBUG" in text_output
    assert "safescope.test.text" in text_output
    assert "topsecretvalue" not in text_output
    assert REDACTED in text_output
