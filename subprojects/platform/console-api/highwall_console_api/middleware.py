"""HTTP middleware and logging redaction for the console API."""

from __future__ import annotations

import logging
import re
import secrets
import time

from fastapi.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .metrics import METRICS
from .redaction import redact_text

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
    """Attach the redaction filter to the loggers that can emit records."""

    package_logger = logging.getLogger("highwall_console_api")
    if not any(isinstance(item, RedactingFilter) for item in package_logger.filters):
        package_logger.addFilter(RedactingFilter())

    loggers = [
        logging.getLogger(),
        logging.getLogger("uvicorn"),
        logging.getLogger("uvicorn.error"),
        logging.getLogger("uvicorn.access"),
    ]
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

        started = time.monotonic()
        METRICS.request_started()
        finished = False
        headers = {
            key.decode("latin-1").lower(): value.decode("latin-1")
            for key, value in scope.get("headers", [])
        }
        incoming = headers.get("x-request-id", "")
        request_id = (
            incoming
            if _REQUEST_ID_RE.fullmatch(incoming)
            else "req_" + secrets.token_hex(8)
        )
        scope.setdefault("state", {})["request_id"] = request_id

        async def send_wrapper(message: Message) -> None:
            nonlocal finished
            if message["type"] == "http.response.start":
                if not finished:
                    METRICS.request_finished(
                        int(message["status"]),
                        time.monotonic() - started,
                    )
                    finished = True
                raw_headers = list(message.get("headers", []))
                raw_headers.append((b"x-request-id", request_id.encode("ascii")))
                for name, value in SECURITY_HEADERS.items():
                    raw_headers.append((name.encode("ascii"), value.encode("ascii")))
                message = {**message, "headers": raw_headers}
            await send(message)

        try:
            await self._app(scope, receive, send_wrapper)
        except BaseException:
            if not finished:
                METRICS.request_finished(500, time.monotonic() - started)
                finished = True
            raise
        finally:
            if not finished:
                METRICS.request_finished(200, time.monotonic() - started)
                finished = True


class BodySizeLimitMiddleware:
    """Reject oversized request bodies while they are being read."""

    def __init__(self, app: ASGIApp, max_bytes: int) -> None:
        self._app = app
        self._max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        headers = {
            key.decode("latin-1").lower(): value.decode("latin-1")
            for key, value in scope.get("headers", [])
        }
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
