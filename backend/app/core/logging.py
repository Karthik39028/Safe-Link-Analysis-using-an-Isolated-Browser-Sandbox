"""Structured standard-library logging with sensitive-data redaction."""

import json
import logging
import re
import sys
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

LOGGER_NAMESPACE = "safescope"
REDACTED = "[REDACTED]"
_HANDLER_MARKER = "_safescope_handler"
_REDACTED_RECORD_MARKER = "_safescope_redacted"

_SENSITIVE_KEY_NAMES = frozenset(
    {
        "authorization",
        "cookie",
        "set_cookie",
        "token",
        "access_token",
        "refresh_token",
        "api_key",
        "apikey",
        "secret",
        "password",
        "passwd",
        "pwd",
        "credential",
        "credentials",
        "private_key",
        "x_api_key",
        "x_auth_token",
        "auth",
        "session",
        "session_id",
        "key",
    }
)

_SENSITIVE_KEY_MARKERS = (
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "credential",
    "private_key",
)

# General URI scheme matcher covering http(s), postgresql(+driver), redis(s), etc.
_URI_PATTERN = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^\s'\"<>]+")
_URI_SPLIT_PATTERN = re.compile(
    r"^([a-zA-Z][a-zA-Z0-9+.-]*://)([^/?#\s]+)([/?#].*)?$"
)

# JSON / dict string key-value secrets (double- and single-quoted).
_SENSITIVE_KEY_ALT = (
    r"(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|"
    r"authorization|cookie|set[-_]cookie|x[-_]api[-_]key|x[-_]auth[-_]token|"
    r"credential|private[_-]?key)"
)
_JSON_DOUBLE_QUOTED_PATTERN = re.compile(
    rf'(?i)"([^"\r\n]*{_SENSITIVE_KEY_ALT}[^"\r\n]*)"(\s*:\s*)"((?:\\.|[^"\\])*)"'
)
_DICT_SINGLE_QUOTED_PATTERN = re.compile(
    rf"(?i)'([^'\r\n]*{_SENSITIVE_KEY_ALT}[^'\r\n]*)'(\s*:\s*)'((?:\\.|[^'\\])*)'"
)

# Full Cookie and Set-Cookie header values (supports multiple pairs & multiline headers).
_COOKIE_HEADER_PATTERN = re.compile(
    r"(?im)(?:^|(?<=[\s;,]))(Set-Cookie|Cookie)(\s*:\s*)([^\r\n]+)"
)

# Bearer and Basic authentication tokens (supports :, /, |, _, -, ., ~, +, =, etc.).
_AUTH_HEADER_PATTERN = re.compile(
    r"(?i)\b(Bearer|Basic)\s+(?!\[REDACTED\])([^\s,;'\"]+)"
)

# Unquoted sensitive keys with double-quoted, single-quoted, or unquoted values.
_INLINE_KEY_ALT = (
    r"(?:password|passwd|pwd|secret|token|access_token|refresh_token|"
    r"api[_-]?key|apikey|authorization|cookie|set[-_]cookie|"
    r"x[-_]api[-_]key|x[-_]auth[-_]token|credential|private_key)"
)
_INLINE_DOUBLE_QUOTED_PATTERN = re.compile(
    rf'(?i)\b({_INLINE_KEY_ALT})(\s*[:=]\s*)"((?:\\.|[^"\\])*)"'
)
_INLINE_SINGLE_QUOTED_PATTERN = re.compile(
    rf"(?i)\b({_INLINE_KEY_ALT})(\s*[:=]\s*)'((?:\\.|[^'\\])*)'"
)
_INLINE_UNQUOTED_PATTERN = re.compile(
    rf"(?i)\b({_INLINE_KEY_ALT})(\s*[:=]\s*)(?!Bearer\b|Basic\b|\[REDACTED\]|['\"])([^\s,;&'\"\]\}}]+)"
)


def _is_sensitive_key(key: str) -> bool:
    normalized = key.strip().lower().replace("-", "_")
    if normalized in _SENSITIVE_KEY_NAMES:
        return True
    return any(marker in normalized for marker in _SENSITIVE_KEY_MARKERS)


def _redact_query_string(raw_query: str) -> str:
    pairs = parse_qsl(raw_query, keep_blank_values=True)
    redacted_pairs = [
        (key, REDACTED if _is_sensitive_key(key) else value) for key, value in pairs
    ]
    return urlencode(redacted_pairs, safe="[]")


def _redact_uri(match: re.Match[str]) -> str:
    raw_uri = match.group(0)
    split_match = _URI_SPLIT_PATTERN.match(raw_uri)
    if split_match is None:
        return REDACTED

    scheme_prefix, authority, rest = (
        split_match.group(1),
        split_match.group(2),
        split_match.group(3) or "",
    )

    has_userinfo = "@" in authority
    if has_userinfo:
        # Split on the LAST '@' so passwords containing literal '@' are fully removed.
        _, host_part = authority.rsplit("@", 1)
    else:
        host_part = authority

    uri_to_parse = f"{scheme_prefix}{host_part}{rest}"
    try:
        parsed = urlsplit(uri_to_parse)
        # Force port validation so malformed URIs fail closed.
        _ = parsed.port
    except ValueError:
        return REDACTED

    netloc = f"{REDACTED}@{parsed.netloc}" if has_userinfo else parsed.netloc
    query = _redact_query_string(parsed.query) if parsed.query else ""
    fragment = parsed.fragment
    if fragment and "=" in fragment:
        fragment = _redact_query_string(fragment)

    return urlunsplit((parsed.scheme, netloc, parsed.path, query, fragment))


def redact_sensitive_text(text: str) -> str:
    """Redact credentials, URIs, cookies, tokens, and quoted/JSON secrets from text."""
    redacted = _URI_PATTERN.sub(_redact_uri, text)
    redacted = _JSON_DOUBLE_QUOTED_PATTERN.sub(
        lambda m: f'"{m.group(1)}"{m.group(2)}"{REDACTED}"', redacted
    )
    redacted = _DICT_SINGLE_QUOTED_PATTERN.sub(
        lambda m: f"'{m.group(1)}'{m.group(2)}'{REDACTED}'", redacted
    )
    redacted = _COOKIE_HEADER_PATTERN.sub(
        lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", redacted
    )
    redacted = _AUTH_HEADER_PATTERN.sub(
        lambda m: f"{m.group(1)} {REDACTED}", redacted
    )
    redacted = _INLINE_DOUBLE_QUOTED_PATTERN.sub(
        lambda m: f'{m.group(1)}{m.group(2)}"{REDACTED}"', redacted
    )
    redacted = _INLINE_SINGLE_QUOTED_PATTERN.sub(
        lambda m: f"{m.group(1)}{m.group(2)}'{REDACTED}'", redacted
    )
    redacted = _INLINE_UNQUOTED_PATTERN.sub(
        lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", redacted
    )
    return redacted


def sanitize_log_context(value: Any) -> Any:
    """Recursively sanitize structured context objects before emission."""
    if isinstance(value, Mapping):
        return {
            str(key): (
                REDACTED if _is_sensitive_key(str(key)) else sanitize_log_context(val)
            )
            for key, val in value.items()
        }
    if isinstance(value, list):
        return [sanitize_log_context(item) for item in value]
    if isinstance(value, tuple):
        return [sanitize_log_context(item) for item in value]
    if isinstance(value, (set, frozenset)):
        sanitized_items = [sanitize_log_context(item) for item in value]
        return sorted(sanitized_items, key=lambda item: repr(item))
    if isinstance(value, BaseException):
        return f"{type(value).__name__}: {redact_sensitive_text(str(value))}"
    if isinstance(value, str):
        return redact_sensitive_text(value)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return redact_sensitive_text(str(value))


def _json_default(obj: Any) -> str:
    return redact_sensitive_text(str(obj))


class SensitiveDataFilter(logging.Filter):
    """Logging filter that scrubs sensitive data from messages and extra context."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            formatted_message = record.getMessage()
        except Exception:
            formatted_message = str(record.msg)
        record.msg = redact_sensitive_text(formatted_message)
        record.args = ()
        setattr(record, _REDACTED_RECORD_MARKER, True)

        context = getattr(record, "context", None)
        if context is not None:
            record.context = sanitize_log_context(context)
        return True


def _safe_record_message(record: logging.LogRecord) -> str:
    message = record.getMessage()
    if getattr(record, _REDACTED_RECORD_MARKER, False):
        return message
    return redact_sensitive_text(message)


class JsonLogFormatter(logging.Formatter):
    """Single-line JSON structured formatter using standard library utilities."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(
                record.created, tz=timezone.utc
            ).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": _safe_record_message(record),
        }

        context = getattr(record, "context", None)
        if isinstance(context, Mapping) and context:
            payload["context"] = sanitize_log_context(context)

        if record.exc_info and record.exc_info[0] is not None:
            payload["exception_type"] = record.exc_info[0].__name__

        return json.dumps(payload, default=_json_default, ensure_ascii=True)


class TextLogFormatter(logging.Formatter):
    """Human-readable structured formatter for local development logs."""

    def format(self, record: logging.LogRecord) -> str:
        timestamp = datetime.fromtimestamp(
            record.created, tz=timezone.utc
        ).isoformat()
        message = _safe_record_message(record)
        line = f"{timestamp} | {record.levelname:<8} | {record.name} | {message}"

        context = getattr(record, "context", None)
        if isinstance(context, Mapping) and context:
            safe_context = json.dumps(
                sanitize_log_context(context),
                default=_json_default,
                ensure_ascii=True,
            )
            line = f"{line} | context={safe_context}"

        if record.exc_info and record.exc_info[0] is not None:
            line = f"{line} | exception_type={record.exc_info[0].__name__}"

        return line


def configure_logging(level: str = "INFO", log_format: str = "json") -> logging.Logger:
    """Configure the SafeScope namespace logger without duplicating handlers."""
    numeric_level = getattr(logging, level.strip().upper(), logging.INFO)
    normalized_format = log_format.strip().lower()

    logger = logging.getLogger(LOGGER_NAMESPACE)
    logger.setLevel(numeric_level)
    logger.propagate = False

    for existing in list(logger.handlers):
        if getattr(existing, _HANDLER_MARKER, False):
            logger.removeHandler(existing)

    handler = logging.StreamHandler(sys.stdout)
    handler.setLevel(numeric_level)
    handler.addFilter(SensitiveDataFilter())
    if normalized_format == "text":
        handler.setFormatter(TextLogFormatter())
    else:
        handler.setFormatter(JsonLogFormatter())
    setattr(handler, _HANDLER_MARKER, True)

    logger.addHandler(handler)
    return logger


def get_logger(name: str) -> logging.Logger:
    """Return a child logger within the SafeScope logging namespace."""
    if name == LOGGER_NAMESPACE or name.startswith(f"{LOGGER_NAMESPACE}."):
        return logging.getLogger(name)
    return logging.getLogger(f"{LOGGER_NAMESPACE}.{name}")
