"""Compatibility facade for the console API application entry points."""

from __future__ import annotations

from .factory import build_app, create_app
from .middleware import (
    SECURITY_HEADERS,
    BodySizeLimitMiddleware,
    RedactingFilter,
    RequestContextMiddleware,
    install_redaction_filter,
)
from .responses import envelope
from .static_files import CLIENT_ROUTE_PREFIXES, SpaStaticFiles

__all__ = [
    "BodySizeLimitMiddleware",
    "CLIENT_ROUTE_PREFIXES",
    "RedactingFilter",
    "RequestContextMiddleware",
    "SECURITY_HEADERS",
    "SpaStaticFiles",
    "build_app",
    "create_app",
    "envelope",
    "install_redaction_filter",
]
