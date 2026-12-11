"""Response envelope helpers.

Every successful response uses the same envelope so that the frontend only
needs one client implementation:

``{"data": ..., "meta": {"request_id": ..., "generated_at": ...}}``
"""

from __future__ import annotations

from typing import Any

from .models import utc_now
from .redaction import redact_mapping


def envelope(data: Any, request_id: str, *, extra_meta: dict[str, Any] | None = None) -> dict[str, Any]:
    """Build a single object response envelope."""

    meta: dict[str, Any] = {"request_id": request_id, "generated_at": utc_now()}
    if extra_meta:
        meta.update(extra_meta)
    return {"data": redact_mapping(data), "meta": meta}


def list_envelope(
    items: list[Any],
    request_id: str,
    *,
    page: int,
    page_size: int,
    total: int,
    extra_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a paginated list response envelope."""

    meta: dict[str, Any] = {
        "request_id": request_id,
        "generated_at": utc_now(),
        "page": page,
        "page_size": page_size,
        "total": total,
    }
    if extra_meta:
        meta.update(extra_meta)
    return {"data": redact_mapping(items), "meta": meta}
