"""API error types and the shared error envelope.

The console API never returns stack traces, SQL, absolute file paths or
internal host names. Every error is mapped onto a stable machine readable
code plus a human readable summary.
"""

from __future__ import annotations

from typing import Any


class ApiError(Exception):
    """Base class for errors that are safe to expose to API clients."""

    status_code = 500
    code = "internal_error"

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        code: str | None = None,
        fields: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        if status_code is not None:
            self.status_code = status_code
        if code is not None:
            self.code = code
        self.fields: dict[str, str] = dict(fields or {})

    def to_payload(self, request_id: str) -> dict[str, Any]:
        return {
            "error": {
                "code": self.code,
                "message": self.message,
                "fields": dict(self.fields),
                "request_id": request_id,
            }
        }


class ValidationFailed(ApiError):
    """The caller sent a malformed or out-of-range request."""

    status_code = 422
    code = "validation_failed"


class BadRequest(ApiError):
    """The request is syntactically valid but semantically rejected."""

    status_code = 400
    code = "bad_request"


class NotFound(ApiError):
    """The requested object does not exist."""

    status_code = 404
    code = "not_found"


class Unauthorized(ApiError):
    """Authentication is missing or invalid."""

    status_code = 401
    code = "unauthorized"


class Forbidden(ApiError):
    """The principal is authenticated but lacks the required role."""

    status_code = 403
    code = "forbidden"


class Conflict(ApiError):
    """The object changed or already reached a terminal state."""

    status_code = 409
    code = "conflict"


class FeatureDisabled(ApiError):
    """The requested capability is intentionally not enabled."""

    status_code = 409
    code = "feature_disabled"


class DependencyFailure(ApiError):
    """A backing dependency is unavailable."""

    status_code = 503
    code = "dependency_failure"
