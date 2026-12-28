"""Small SQL and value-conversion helpers for the PostgreSQL store."""

from __future__ import annotations

import json
import secrets
from datetime import datetime, timezone
from typing import Any


def _load_psycopg() -> Any:
    try:
        import psycopg  # type: ignore[import-not-found,unused-ignore]
        import psycopg.rows  # type: ignore[import-not-found,unused-ignore]
        import psycopg.types.json  # type: ignore[import-not-found,unused-ignore]
    except ImportError as exc:
        from .postgres_base import ControlStoreError

        raise ControlStoreError(
            "psycopg is required for the live workbench control store; install highwall-platform[postgres]"
        ) from exc
    return psycopg


def _tenant_filter(column: str, tenant_ids: tuple[str, ...]) -> tuple[list[str], list[object]]:
    if not tenant_ids:
        return ["FALSE"], []
    placeholders = ", ".join(["%s"] * len(tenant_ids))
    return [f"{column} IN ({placeholders})"], list(tenant_ids)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _timestamp(value: Any) -> str:
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return str(value)


def _json_value(value: Any, default: Any) -> Any:
    if value is None:
        return default
    if isinstance(value, str):
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return default
    return value


def _timestamp_is_stale(value: str, lease_seconds: int) -> bool:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return True
    return (datetime.now(timezone.utc) - parsed.astimezone(timezone.utc)).total_seconds() > lease_seconds


def _token() -> str:
    return secrets.token_hex(6)
