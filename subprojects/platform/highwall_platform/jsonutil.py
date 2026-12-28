"""Strict, bounded JSON helpers shared by platform services."""

from __future__ import annotations

import json
import math
from typing import Any


class JsonValidationError(ValueError):
    """Raised when untrusted JSON is malformed or exceeds structural limits."""


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise JsonValidationError("JSON object contains a duplicate key")
        result[key] = value
    return result


def _reject_non_finite_constant(value: str) -> Any:
    raise JsonValidationError(f"JSON contains unsupported numeric constant {value}")


def loads_strict(data: str | bytes) -> Any:
    try:
        return json.loads(
            data,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_finite_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise JsonValidationError("invalid JSON") from exc


def canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )


def validate_json_value(
    value: Any,
    *,
    field: str,
    max_depth: int = 4,
    max_items: int = 128,
    max_string: int = 2048,
) -> None:
    """Validate a JSON-compatible value without accepting unbounded structures."""

    _validate_json_value(
        value,
        field=field,
        depth=0,
        max_depth=max_depth,
        max_items=max_items,
        max_string=max_string,
    )


def _validate_json_value(
    value: Any,
    *,
    field: str,
    depth: int,
    max_depth: int,
    max_items: int,
    max_string: int,
) -> None:
    if depth > max_depth:
        raise JsonValidationError(f"{field} exceeds maximum nesting depth")
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, int):
        if value < -(2**63) or value > 2**63 - 1:
            raise JsonValidationError(f"{field} contains an out-of-range integer")
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise JsonValidationError(f"{field} contains a non-finite number")
        return
    if isinstance(value, str):
        if len(value) > max_string:
            raise JsonValidationError(f"{field} contains an oversized string")
        if any(ord(char) < 0x20 and char not in "\t\r\n" for char in value):
            raise JsonValidationError(f"{field} contains unsupported control characters")
        return
    if isinstance(value, list):
        if len(value) > max_items:
            raise JsonValidationError(f"{field} contains too many array items")
        for item in value:
            _validate_json_value(
                item,
                field=field,
                depth=depth + 1,
                max_depth=max_depth,
                max_items=max_items,
                max_string=max_string,
            )
        return
    if isinstance(value, dict):
        if len(value) > max_items:
            raise JsonValidationError(f"{field} contains too many object keys")
        for key, item in value.items():
            if not isinstance(key, str) or not key or len(key) > 128:
                raise JsonValidationError(f"{field} contains an invalid object key")
            _validate_json_value(
                item,
                field=field,
                depth=depth + 1,
                max_depth=max_depth,
                max_items=max_items,
                max_string=max_string,
            )
        return
    raise JsonValidationError(f"{field} contains a non-JSON value")
