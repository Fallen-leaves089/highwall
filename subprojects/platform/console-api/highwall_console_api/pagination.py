"""Pagination helpers with hard upper bounds."""

from __future__ import annotations

from .errors import ValidationFailed


def resolve_page(
    page: int,
    page_size: int,
    *,
    max_page_size: int,
    default_page_size: int,
) -> tuple[int, int]:
    """Validate and normalize pagination parameters."""

    if page < 1:
        raise ValidationFailed("page must be greater than or equal to 1.", fields={"page": "must be >= 1"})
    if page_size < 1:
        raise ValidationFailed(
            "page_size must be greater than or equal to 1.",
            fields={"page_size": "must be >= 1"},
        )
    if page_size > max_page_size:
        raise ValidationFailed(
            f"page_size must not exceed {max_page_size}.",
            fields={"page_size": f"must be <= {max_page_size}"},
        )
    return page, min(page_size, max_page_size)


def default_page_size(requested: int | None, fallback: int) -> int:
    if requested is None:
        return fallback
    return requested
