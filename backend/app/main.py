"""SafeScope FastAPI application factory and ASGI entrypoint."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1.router import api_router
from app.core.config import Settings, get_settings
from app.core.exceptions import register_exception_handlers
from app.core.logging import configure_logging, get_logger


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build and configure a SafeScope FastAPI application instance."""
    active_settings = settings or get_settings()
    configure_logging(
        level=active_settings.LOG_LEVEL,
        log_format=active_settings.LOG_FORMAT,
    )
    logger = get_logger("app")

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        logger.info(
            "Starting SafeScope backend API",
            extra={"context": active_settings.safe_log_dict()},
        )
        yield
        logger.info(
            "Stopping SafeScope backend API",
            extra={
                "context": {
                    "application": active_settings.APP_NAME,
                    "environment": active_settings.APP_ENV,
                }
            },
        )

    application = FastAPI(
        title=active_settings.APP_NAME,
        version=active_settings.APP_VERSION,
        description=(
            "SafeScope API for safe link analysis using an isolated browser sandbox, "
            "URL intelligence, explainable risk scoring, and PostgreSQL scan history."
        ),
        debug=active_settings.DEBUG,
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url=f"{active_settings.API_V1_PREFIX}/openapi.json",
        lifespan=lifespan,
    )

    allowed_origins = active_settings.cors_origins_list()
    if allowed_origins:
        application.add_middleware(
            CORSMiddleware,
            allow_origins=allowed_origins,
            allow_credentials=False,
            allow_methods=["GET", "POST", "OPTIONS"],
            allow_headers=["Content-Type", "Accept"],
        )

    if settings is not None:
        application.dependency_overrides[get_settings] = lambda: active_settings

    register_exception_handlers(application)
    application.include_router(api_router, prefix=active_settings.API_V1_PREFIX)
    return application


_default_app: FastAPI | None = None


def __getattr__(name: str) -> object:
    """Lazily instantiate the default ASGI app on attribute access (PEP 562)."""
    global _default_app
    if name == "app":
        if _default_app is None:
            _default_app = create_app()
        return _default_app
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
