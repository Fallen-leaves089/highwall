"""FastAPI application factory for the HighWall APT Workbench console API."""

from __future__ import annotations

import logging
import re
import secrets

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.responses import Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from . import __version__
from .audit import AuditLog
from .audit_postgres import PostgresAuditLog
from .auth import Principal, resolve_principal
from .config import Settings, SettingsError
from .deps import get_request_id
from .detection_repository import DetectionRepository, NullDetectionRepository, SQLiteDetectionRepository
from .errors import ApiError
from .fixtures import load_bundle
from .intel_repository import IntelRepository, NullIntelRepository, SQLiteIntelRepository
from .redaction import redact_text
from .repositories.fixture import FixtureWorkbenchRepository
from .repositories.live import LiveWorkbenchRepository
from .responses import envelope
from .routers import actions as actions_router
from .routers import approvals as approvals_router
from .routers import audit as audit_router
from .routers import cases as cases_router
from .routers import detections as detections_router
from .routers import entities as entities_router
from .routers import health as health_router
from .routers import hunt as hunt_router
from .routers import session as session_router
from .services import SimulatedResponseExecutor
from .vulnerability_repository import (
    NullVulnerabilityRepository,
    SQLiteVulnerabilityRepository,
    VulnerabilityRepository,
)

LOGGER = logging.getLogger("highwall_console_api")

_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

SECURITY_HEADERS: dict[str, str] = {
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
    "cross-origin-opener-policy": "same-origin",
    "cross-origin-resource-policy": "same-origin",
    "permissions-policy": "camera=(), microphone=(), geolocation=(), payment=()",
    "content-security-policy": (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "font-src 'self' data:; "
        "connect-src 'self'; "
        "form-action 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'none'; "
        "object-src 'none'"
    ),
}


class RedactingFilter(logging.Filter):
    """Scrub credential-shaped substrings from log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:  # pragma: no cover - defensive
            return True
        redacted = redact_text(message)
        if redacted != message:
            record.msg = redacted
            record.args = ()
        return True


def install_redaction_filter() -> None:
    """Attach the redaction filter to the loggers that can emit records.

    A logger filter only covers records that are logged through that logger.
    The handlers of the root logger and of the server loggers cover the
    records that are propagated, so the filter is attached to both.
    """

    package_logger = logging.getLogger("highwall_console_api")
    if not any(isinstance(item, RedactingFilter) for item in package_logger.filters):
        package_logger.addFilter(RedactingFilter())

    loggers = [logging.getLogger(), logging.getLogger("uvicorn"), logging.getLogger("uvicorn.error"), logging.getLogger("uvicorn.access")]
    for logger in loggers:
        if not any(isinstance(item, RedactingFilter) for item in logger.filters):
            logger.addFilter(RedactingFilter())
        for handler in logger.handlers:
            if not any(isinstance(item, RedactingFilter) for item in handler.filters):
                handler.addFilter(RedactingFilter())


class RequestContextMiddleware:
    """Attach a request id and the standard security headers."""

    def __init__(self, app: ASGIApp) -> None:
        self._app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        headers = {key.decode("latin-1").lower(): value.decode("latin-1") for key, value in scope.get("headers", [])}
        incoming = headers.get("x-request-id", "")
        request_id = incoming if _REQUEST_ID_RE.fullmatch(incoming) else "req_" + secrets.token_hex(8)
        scope.setdefault("state", {})["request_id"] = request_id

        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                raw_headers = list(message.get("headers", []))
                raw_headers.append((b"x-request-id", request_id.encode("ascii")))
                for name, value in SECURITY_HEADERS.items():
                    raw_headers.append((name.encode("ascii"), value.encode("ascii")))
                message = {**message, "headers": raw_headers}
            await send(message)

        await self._app(scope, receive, send_wrapper)


class BodySizeLimitMiddleware:
    """Reject oversized request bodies.

    The declared ``Content-Length`` is checked first. The body is then
    counted while it is read and the read stops as soon as the budget is
    exceeded, so a chunked request cannot force a large allocation.
    """

    def __init__(self, app: ASGIApp, max_bytes: int) -> None:
        self._app = app
        self._max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        headers = {key.decode("latin-1").lower(): value.decode("latin-1") for key, value in scope.get("headers", [])}
        declared = headers.get("content-length")
        if declared is not None:
            try:
                length = int(declared)
            except ValueError:
                length = 0
            if length > self._max_bytes:
                await self._reject(scope, receive, send)
                return

        buffered: list[Message] = []
        total = 0
        more_body = True
        oversized = False
        while more_body:
            message = await receive()
            if message["type"] == "http.request":
                total += len(message.get("body", b""))
                if total > self._max_bytes:
                    # Stop reading here. The remaining chunks are never
                    # buffered and never allocated.
                    oversized = True
                    break
            buffered.append(message)
            if message["type"] == "http.request":
                more_body = bool(message.get("more_body", False))
            elif message["type"] == "http.disconnect":
                more_body = False

        if oversized:
            await self._reject(scope, receive, send)
            return

        position = 0

        async def replay() -> Message:
            nonlocal position
            if position < len(buffered):
                message = buffered[position]
                position += 1
                return message
            return {"type": "http.disconnect"}

        await self._app(scope, replay, send)

    async def _reject(self, scope: Scope, receive: Receive, send: Send) -> None:
        request_id = scope.get("state", {}).get("request_id", "")
        response = JSONResponse(
            status_code=413,
            content={
                "error": {
                    "code": "payload_too_large",
                    "message": "The request body exceeds the accepted size budget.",
                    "fields": {},
                    "request_id": request_id,
                }
            },
        )
        await response(scope, receive, send)


#: Client side routes of the console. Only these paths fall back to the
#: application shell. The API namespace never does, so a mistyped endpoint
#: keeps the JSON error contract.
CLIENT_ROUTE_PREFIXES: tuple[str, ...] = ("/cases", "/hunt", "/detections", "/approvals", "/system")


class SpaStaticFiles(StaticFiles):
    """Static files with a single page application fallback.

    The console uses client side routes. A direct navigation or a reload on
    ``/cases`` or ``/cases/<id>`` must return the application shell instead of
    a 404. Requests for a real file, for an unknown path or for anything under
    ``/api`` keep their 404.
    """

    async def get_response(self, path: str, scope: Scope) -> Response:
        try:
            return await super().get_response(path, scope)
        except StarletteHTTPException as exc:
            if exc.status_code != 404 or not _is_client_route(path):
                raise
            return await super().get_response("index.html", scope)


def _is_client_route(path: str) -> bool:
    # The static file lookup normalizes the path with the platform separator.
    route = "/" + path.replace("\\", "/").strip("/")
    if route.startswith("/api"):
        return False
    return any(route == prefix or route.startswith(prefix + "/") for prefix in CLIENT_ROUTE_PREFIXES)


def create_app(settings: Settings | None = None, repository: object | None = None) -> FastAPI:
    """Build the console API application.

    ``repository`` allows a deployment or a test to inject a store. Without
    it the repository is selected from the mode: demo uses the fixtures and
    live mode uses the live repository, which never serves fixture data.
    """

    resolved = settings or Settings.from_env()
    store = repository if repository is not None else _build_repository(resolved)
    audit = _build_audit(resolved)
    detection_repository = _build_detection_repository(resolved)
    intel_repository = _build_intel_repository(resolved)
    vulnerability_repository = _build_vulnerability_repository(resolved)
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
    close_audit = getattr(audit, "close", None)
    if callable(close_audit):
        app.add_event_handler("shutdown", close_audit)
    close_detection = getattr(detection_repository, "close", None)
    if callable(close_detection):
        app.add_event_handler("shutdown", close_detection)
    close_intel = getattr(intel_repository, "close", None)
    if callable(close_intel):
        app.add_event_handler("shutdown", close_intel)
    close_vulnerability = getattr(vulnerability_repository, "close", None)
    if callable(close_vulnerability):
        app.add_event_handler("shutdown", close_vulnerability)
    # A replay executor is wired in by a deployment that can actually replay
    # events. v0.1 has none, so every real replay is refused.
    app.state.replay_executor = None
    app.state.response_executor = _build_response_executor(resolved)

    app.add_middleware(BodySizeLimitMiddleware, max_bytes=resolved.limits.max_request_bytes)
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

    _register_exception_handlers(app)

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
        app.mount("/", SpaStaticFiles(directory=str(console_dist), html=True), name="console")

    LOGGER.info("console api ready in %s mode", resolved.mode)
    return app


def _build_repository(settings: Settings):
    """Select the repository for the active mode.

    Live mode never loads the demo fixtures. It uses the live repository,
    which reports the missing storage adapter instead of answering with
    synthetic data.
    """

    if settings.live_mode:
        if settings.clickhouse_endpoint and settings.postgres_dsn:
            from .repositories.live_adapters import build_live_workbench_repository

            return build_live_workbench_repository(settings)
        return LiveWorkbenchRepository()
    bundle = load_bundle(settings.fixture_dir)
    return FixtureWorkbenchRepository(bundle)


def _build_audit(settings: Settings) -> AuditLog | PostgresAuditLog:
    """Keep demo audit in memory and make live audit durable."""

    if settings.live_mode and settings.postgres_dsn and settings.audit_dsn:
        if settings.audit_dsn != settings.postgres_dsn:
            raise SettingsError("atomic live audit requires WORKBENCH_AUDIT_DSN to match WORKBENCH_POSTGRES_DSN")
        return PostgresAuditLog(
            settings.audit_dsn,
            statement_timeout_ms=settings.postgres_statement_timeout_ms,
        )
    if settings.live_mode and settings.postgres_dsn:
        return PostgresAuditLog(
            settings.postgres_dsn,
            statement_timeout_ms=settings.postgres_statement_timeout_ms,
        )
    return AuditLog()


def _build_response_executor(settings: Settings) -> SimulatedResponseExecutor | None:
    """Select only the explicitly configured, side-effect-free demo executor."""

    if settings.response_executor == "simulated":
        if settings.live_mode:
            raise SettingsError("live mode cannot use the simulated response executor")
        return SimulatedResponseExecutor()
    return None


def _build_detection_repository(settings: Settings) -> DetectionRepository:
    """Use an empty detection surface unless a platform DB is configured."""

    if settings.detection_database is not None:
        return SQLiteDetectionRepository(settings.detection_database)
    return NullDetectionRepository()


def _build_intel_repository(settings: Settings) -> IntelRepository:
    """Use an empty intelligence surface unless a platform DB is configured."""

    if settings.intel_database is not None:
        return SQLiteIntelRepository(settings.intel_database)
    return NullIntelRepository()


def _build_vulnerability_repository(settings: Settings) -> VulnerabilityRepository:
    """Use an empty vulnerability surface unless a platform DB is configured."""

    if settings.vulnerability_database is not None:
        return SQLiteVulnerabilityRepository(settings.vulnerability_database)
    return NullVulnerabilityRepository()


def _register_exception_handlers(app: FastAPI) -> None:
    @app.exception_handler(ApiError)
    async def _handle_api_error(request: Request, exc: ApiError) -> JSONResponse:
        request_id = _safe_request_id(request)
        _audit_failure(app, request, exc, request_id)
        return JSONResponse(status_code=exc.status_code, content=exc.to_payload(request_id))

    @app.exception_handler(RequestValidationError)
    async def _handle_validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
        request_id = _safe_request_id(request)
        fields: dict[str, str] = {}
        for error in exc.errors():
            location = ".".join(str(part) for part in error.get("loc", ()) if part not in {"body", "query", "path"})
            message = str(error.get("msg", "invalid value"))
            fields[location or "request"] = message
        payload = {
            "error": {
                "code": "validation_failed",
                "message": "The request did not satisfy the API contract.",
                "fields": fields,
                "request_id": request_id,
            }
        }
        return JSONResponse(status_code=422, content=payload)

    @app.exception_handler(StarletteHTTPException)
    async def _handle_http_error(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        request_id = _safe_request_id(request)
        code = "not_found" if exc.status_code == 404 else "request_failed"
        payload = {
            "error": {
                "code": code,
                "message": str(exc.detail) if exc.detail else "The request could not be completed.",
                "fields": {},
                "request_id": request_id,
            }
        }
        return JSONResponse(status_code=exc.status_code, content=payload)

    @app.exception_handler(Exception)
    async def _handle_unexpected(request: Request, exc: Exception) -> JSONResponse:
        request_id = _safe_request_id(request)
        LOGGER.error("unhandled console api failure request_id=%s", request_id)
        payload = {
            "error": {
                "code": "internal_error",
                "message": "The console API could not complete the request. Retry or contact an administrator.",
                "fields": {},
                "request_id": request_id,
            }
        }
        return JSONResponse(status_code=500, content=payload)


def _safe_request_id(request: Request) -> str:
    try:
        return get_request_id(request)
    except Exception:  # pragma: no cover - defensive
        return "req_unknown"


def _audit_failure(app: FastAPI, request: Request, exc: ApiError, request_id: str) -> None:
    """Record an authorization or validation failure in the audit trail.

    The actor is taken from the resolved principal. A forged, non
    authenticated header is never used as the operator identity.
    """

    if exc.status_code not in {401, 403}:
        return
    audit: AuditLog = app.state.audit
    settings: Settings = app.state.settings
    actor = "unknown"
    role = "unknown"
    try:
        principal: Principal = resolve_principal({key.lower(): value for key, value in request.headers.items()}, settings)
        actor = principal.subject
        role = principal.role
    except ApiError:
        trusted = settings.trusted_identity_header.lower()
        if trusted:
            candidate = request.headers.get(trusted, "").strip()
            if candidate:
                actor = candidate
    audit.record(
        request_id=request_id,
        actor=actor,
        role=role,
        action="authorization.denied",
        scope="security",
        object_id=request.url.path,
        old_summary="",
        new_summary=exc.code,
        result="denied",
    )


def build_app() -> FastAPI:
    """Entry point used by uvicorn (``highwall_console_api.app:build_app``)."""

    return create_app()


__all__ = ["create_app", "build_app", "SECURITY_HEADERS", "envelope"]
