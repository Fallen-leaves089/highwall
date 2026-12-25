"""FastAPI application factory for the HighWall APT Workbench console API."""

from __future__ import annotations

import logging

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from . import __version__
from .builders import (
    build_audit,
    build_detection_repository,
    build_intel_repository,
    build_repository,
    build_response_executor,
    build_vulnerability_repository,
)
from .config import Settings
from .exception_handlers import register_exception_handlers
from .middleware import (
    BodySizeLimitMiddleware,
    RequestContextMiddleware,
    install_redaction_filter,
)
from .routers import actions as actions_router
from .routers import approvals as approvals_router
from .routers import audit as audit_router
from .routers import cases as cases_router
from .routers import detections as detections_router
from .routers import entities as entities_router
from .routers import health as health_router
from .routers import hunt as hunt_router
from .routers import metrics as metrics_router
from .routers import probes as probes_router
from .routers import session as session_router
from .static_files import SpaStaticFiles

LOGGER = logging.getLogger("highwall_console_api")


def create_app(
    settings: Settings | None = None,
    repository: object | None = None,
) -> FastAPI:
    """Build the console API application."""

    resolved = settings or Settings.from_env()
    store = repository if repository is not None else build_repository(resolved)
    audit = build_audit(resolved)
    detection_repository = build_detection_repository(resolved)
    intel_repository = build_intel_repository(resolved)
    vulnerability_repository = build_vulnerability_repository(resolved)
    install_redaction_filter()

    app = FastAPI(
        title="HighWall APT Workbench Console API",
        version=__version__,
        description="Case, entity, hunt, approval and platform health APIs for the APT workbench.",
        docs_url=None,
        redoc_url=None,
        openapi_url="/api/v1/openapi.json",
    )
    app.state.settings = resolved
    app.state.repository = store
    app.state.audit = audit
    app.state.detection_repository = detection_repository
    app.state.intel_repository = intel_repository
    app.state.vulnerability_repository = vulnerability_repository

    for resource in (
        audit,
        detection_repository,
        intel_repository,
        vulnerability_repository,
    ):
        close = getattr(resource, "close", None)
        if callable(close):
            app.add_event_handler("shutdown", close)

    app.state.replay_executor = None
    app.state.response_executor = build_response_executor(resolved)

    app.add_middleware(
        BodySizeLimitMiddleware,
        max_bytes=resolved.limits.max_request_bytes,
    )
    app.add_middleware(RequestContextMiddleware)
    if resolved.allowed_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=list(resolved.allowed_origins),
            allow_credentials=True,
            allow_methods=["GET", "POST", "PATCH", "OPTIONS"],
            allow_headers=["accept", "content-type", "x-request-id", "x-workbench-role"],
            expose_headers=["x-request-id"],
            max_age=600,
        )

    register_exception_handlers(app)

    app.include_router(probes_router.router)
    app.include_router(metrics_router.router)
    app.include_router(session_router.router, prefix="/api/v1")
    app.include_router(health_router.router, prefix="/api/v1")
    app.include_router(cases_router.router, prefix="/api/v1")
    app.include_router(actions_router.router, prefix="/api/v1")
    app.include_router(detections_router.router, prefix="/api/v1")
    app.include_router(entities_router.router, prefix="/api/v1")
    app.include_router(hunt_router.router, prefix="/api/v1")
    app.include_router(approvals_router.router, prefix="/api/v1")
    app.include_router(audit_router.router, prefix="/api/v1")

    console_dist = resolved.console_dist
    if console_dist is not None and (console_dist / "index.html").is_file():
        app.mount(
            "/",
            SpaStaticFiles(directory=str(console_dist), html=True),
            name="console",
        )

    LOGGER.info("console api ready in %s mode", resolved.mode)
    return app


def build_app() -> FastAPI:
    """Entry point used by uvicorn (``highwall_console_api.app:build_app``)."""

    return create_app()
