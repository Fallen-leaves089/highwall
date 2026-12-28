"""Consistent JSON error envelopes for the console API."""

from __future__ import annotations

import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from .audit import AuditLog
from .auth import Principal, resolve_principal
from .config import Settings
from .deps import get_request_id
from .errors import ApiError

LOGGER = logging.getLogger("highwall_console_api")


def register_exception_handlers(app: FastAPI) -> None:
    @app.exception_handler(ApiError)
    async def _handle_api_error(request: Request, exc: ApiError) -> JSONResponse:
        request_id = safe_request_id(request)
        _audit_failure(app, request, exc, request_id)
        return JSONResponse(status_code=exc.status_code, content=exc.to_payload(request_id))

    @app.exception_handler(RequestValidationError)
    async def _handle_validation_error(
        request: Request,
        exc: RequestValidationError,
    ) -> JSONResponse:
        request_id = safe_request_id(request)
        fields: dict[str, str] = {}
        for error in exc.errors():
            location = ".".join(
                str(part)
                for part in error.get("loc", ())
                if part not in {"body", "query", "path"}
            )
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
    async def _handle_http_error(
        request: Request,
        exc: StarletteHTTPException,
    ) -> JSONResponse:
        request_id = safe_request_id(request)
        code = "not_found" if exc.status_code == 404 else "request_failed"
        payload = {
            "error": {
                "code": code,
                "message": (
                    str(exc.detail)
                    if exc.detail
                    else "The request could not be completed."
                ),
                "fields": {},
                "request_id": request_id,
            }
        }
        return JSONResponse(status_code=exc.status_code, content=payload)

    @app.exception_handler(Exception)
    async def _handle_unexpected(request: Request, exc: Exception) -> JSONResponse:
        request_id = safe_request_id(request)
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


def safe_request_id(request: Request) -> str:
    try:
        return get_request_id(request)
    except Exception:  # pragma: no cover - defensive
        return "req_unknown"


def _audit_failure(
    app: FastAPI,
    request: Request,
    exc: ApiError,
    request_id: str,
) -> None:
    if exc.status_code not in {401, 403}:
        return
    audit: AuditLog = app.state.audit
    settings: Settings = app.state.settings
    actor = "unknown"
    role = "unknown"
    try:
        principal: Principal = resolve_principal(
            {key.lower(): value for key, value in request.headers.items()},
            settings,
        )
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
