"""Application exception hierarchy and centralized FastAPI error handlers."""

from collections.abc import Mapping

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.logging import get_logger
from app.schemas.error import ErrorDetail, ErrorPayload, ErrorResponse

logger = get_logger("exceptions")

_HTTP_STATUS_CODES: dict[int, str] = {
    status.HTTP_400_BAD_REQUEST: "BAD_REQUEST",
    status.HTTP_401_UNAUTHORIZED: "UNAUTHORIZED",
    status.HTTP_403_FORBIDDEN: "FORBIDDEN",
    status.HTTP_404_NOT_FOUND: "NOT_FOUND",
    status.HTTP_405_METHOD_NOT_ALLOWED: "METHOD_NOT_ALLOWED",
    status.HTTP_409_CONFLICT: "CONFLICT",
    status.HTTP_422_UNPROCESSABLE_CONTENT: "VALIDATION_ERROR",
    status.HTTP_429_TOO_MANY_REQUESTS: "RATE_LIMITED",
    status.HTTP_500_INTERNAL_SERVER_ERROR: "INTERNAL_SERVER_ERROR",
    status.HTTP_502_BAD_GATEWAY: "BAD_GATEWAY",
    status.HTTP_503_SERVICE_UNAVAILABLE: "SERVICE_UNAVAILABLE",
    status.HTTP_504_GATEWAY_TIMEOUT: "GATEWAY_TIMEOUT",
}


class AppException(Exception):
    """Base exception for expected, client-safe application errors."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "APPLICATION_ERROR",
        status_code: int = status.HTTP_400_BAD_REQUEST,
        details: list[ErrorDetail] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.status_code = status_code
        self.details = details or []


def _build_error_response(
    *,
    status_code: int,
    code: str,
    message: str,
    details: list[ErrorDetail] | None = None,
    headers: Mapping[str, str] | None = None,
) -> JSONResponse:
    payload = ErrorResponse(
        success=False,
        error=ErrorPayload(
            code=code,
            message=message,
            details=details or [],
        ),
    )
    return JSONResponse(
        status_code=status_code,
        content=payload.model_dump(),
        headers=headers,
    )


def _safe_request_context(request: Request, status_code: int, code: str) -> dict[str, object]:
    """Build sanitized request metadata without query strings, headers, or body."""
    return {
        "method": request.method,
        "path": request.url.path,
        "status_code": status_code,
        "error_code": code,
    }


def register_exception_handlers(app: FastAPI) -> None:
    """Register centralized exception handlers on the FastAPI application."""

    @app.exception_handler(AppException)
    async def handle_app_exception(
        request: Request, exc: AppException
    ) -> JSONResponse:
        log_level = logger.error if exc.status_code >= 500 else logger.warning
        log_level(
            "Application exception handled",
            extra={"context": _safe_request_context(request, exc.status_code, exc.code)},
        )
        return _build_error_response(
            status_code=exc.status_code,
            code=exc.code,
            message=exc.message,
            details=exc.details,
        )

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_exception(
        request: Request, exc: StarletteHTTPException
    ) -> JSONResponse:
        code = _HTTP_STATUS_CODES.get(exc.status_code, "HTTP_ERROR")
        if exc.status_code >= 500:
            message = "An unexpected internal error occurred."
            logger.error(
                "HTTP server exception handled",
                extra={"context": _safe_request_context(request, exc.status_code, code)},
            )
        else:
            message = exc.detail if isinstance(exc.detail, str) else "Request failed."
            logger.warning(
                "HTTP client exception handled",
                extra={"context": _safe_request_context(request, exc.status_code, code)},
            )
        return _build_error_response(
            status_code=exc.status_code,
            code=code,
            message=message,
            details=[],
            headers=exc.headers,
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_exception(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        details = [
            ErrorDetail(
                field=".".join(str(part) for part in error.get("loc", ())),
                message=str(error.get("msg", "Invalid value.")),
                type=str(error.get("type")) if error.get("type") is not None else None,
            )
            for error in exc.errors()
        ]
        logger.warning(
            "Request validation failed",
            extra={
                "context": {
                    **_safe_request_context(
                        request,
                        status.HTTP_422_UNPROCESSABLE_CONTENT,
                        "VALIDATION_ERROR",
                    ),
                    "error_count": len(details),
                }
            },
        )
        return _build_error_response(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            code="VALIDATION_ERROR",
            message="Request validation failed",
            details=details,
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_exception(
        request: Request, exc: Exception
    ) -> JSONResponse:
        logger.error(
            "Unhandled internal exception",
            extra={
                "context": {
                    **_safe_request_context(
                        request,
                        status.HTTP_500_INTERNAL_SERVER_ERROR,
                        "INTERNAL_SERVER_ERROR",
                    ),
                    "exception_type": type(exc).__name__,
                }
            },
        )
        return _build_error_response(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            code="INTERNAL_SERVER_ERROR",
            message="An unexpected internal error occurred.",
            details=[],
        )
