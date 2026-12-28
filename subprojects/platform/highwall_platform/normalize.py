"""Normalization adapters for HighWall audit records."""

from __future__ import annotations

import hashlib
import ipaddress
import re
from typing import Any, Mapping

from .event import EventEnvelope, EventValidationError, build_event, canonical_timestamp, stable_event_id
from .jsonutil import JsonValidationError, canonical_json, loads_strict

_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.:-]{0,128}$")


def normalize_highwall_audit(
    record: Mapping[str, Any],
    *,
    tenant_id: str,
    source_id: str,
    asset_id: str,
    include_client_ip: bool = True,
    path_mode: str = "hash",
) -> EventEnvelope:
    """Convert one HighWall JSONL audit record into a platform envelope."""

    if not isinstance(record, dict):
        raise EventValidationError("HighWall audit record must be a JSON object")
    if path_mode not in {"hash", "preserve"}:
        raise EventValidationError("path_mode must be hash or preserve")

    event_name = _safe_token(record.get("event"), "event", required=True)
    observed_at = canonical_timestamp(record.get("timestamp"), "timestamp")
    request_id = _safe_token(record.get("request_id"), "request_id")
    rule_id = _safe_token(record.get("rule_id"), "rule_id")
    outcome = _safe_token(record.get("outcome"), "outcome")
    method = _safe_token(record.get("method"), "method")
    path = _normalized_path(record.get("path"), path_mode=path_mode)
    status = _bounded_int(record.get("status"), minimum=0, maximum=599)
    duration_ms = _bounded_int(record.get("duration_ms"), minimum=0, maximum=86_400_000)
    request_bytes = _bounded_int(record.get("request_bytes"), minimum=0, maximum=2**31 - 1)
    response_bytes = _bounded_int(record.get("response_bytes"), minimum=0, maximum=2**31 - 1)
    detail = _safe_text(record.get("detail"), maximum=256)
    client_ip = _safe_ip(record.get("client_ip")) if include_client_ip else ""
    compatibility_mode = record.get("compatibility_mode", "strict")
    if (
        not isinstance(compatibility_mode, str)
        or compatibility_mode not in {"strict", "business_compatible"}
    ):
        raise EventValidationError(
            "HighWall audit compatibility_mode is unsupported"
        )

    event_class = _event_class(event_name, rule_id)
    source_event_id = request_id or stable_event_id("highwall-audit-source", source_id, canonical_json(record))
    event_id = stable_event_id("highwall-audit", tenant_id, source_id, canonical_json(record))
    techniques = _technique_candidates(event_name, rule_id)
    entities: dict[str, Any] = {"asset": asset_id}
    if client_ip:
        entities["network"] = {"client_ip": client_ip}
    extensions = {
        "highwall": {
            "compatibility_mode": compatibility_mode,
            "event": event_name,
            "method": method,
            "path": path,
            "status": status,
            "outcome": outcome,
            "rule_id": rule_id,
            "duration_ms": duration_ms,
            "request_bytes": request_bytes,
            "response_bytes": response_bytes,
            "detail": detail,
        }
    }
    raw_ref = f"highwall-audit://{source_id}/{source_event_id}"
    return build_event(
        tenant_id=tenant_id,
        source_id=source_id,
        source_type="highwall.edge",
        event_class=event_class,
        observed_at=observed_at,
        source_event_id=source_event_id,
        request_id=request_id,
        entities=entities,
        technique_candidates=techniques,
        raw_ref=raw_ref,
        extensions=extensions,
        event_id=event_id,
    )


def normalize_highwall_audit_json(
    value: str | bytes,
    *,
    tenant_id: str,
    source_id: str,
    asset_id: str,
    include_client_ip: bool = True,
    path_mode: str = "hash",
) -> EventEnvelope:
    try:
        record = loads_strict(value)
    except JsonValidationError as exc:
        raise JsonValidationError("invalid HighWall audit JSON") from exc
    if not isinstance(record, dict):
        raise JsonValidationError("HighWall audit record must be a JSON object")
    return normalize_highwall_audit(
        record,
        tenant_id=tenant_id,
        source_id=source_id,
        asset_id=asset_id,
        include_client_ip=include_client_ip,
        path_mode=path_mode,
    )


def _event_class(event_name: str, rule_id: str) -> str:
    lowered = event_name.casefold()
    if "honeypot" in lowered:
        return "deception_hit"
    if "threat" in lowered or "ddos" in lowered:
        return "detection_finding"
    if "blocked" in lowered or "rejected" in lowered or rule_id.startswith("HW-"):
        return "policy_decision"
    if "auth" in lowered or "admin_access" in lowered:
        return "authentication_observation"
    return "http_activity"


def _technique_candidates(event_name: str, rule_id: str) -> tuple[str, ...]:
    techniques: list[str] = []
    if "honeypot" in event_name.casefold():
        techniques.append("T1595")
    if rule_id.startswith("HW-WAF-"):
        techniques.append("T1190")
    return tuple(sorted(dict.fromkeys(techniques)))


def _safe_token(value: Any, field_name: str, *, required: bool = False) -> str:
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise EventValidationError(f"HighWall audit {field_name} must be a string")
    if len(value) > 128 or not _SAFE_TOKEN_RE.fullmatch(value):
        raise EventValidationError(f"HighWall audit {field_name} contains unsupported characters")
    if required and not value:
        raise EventValidationError(f"HighWall audit {field_name} must not be empty")
    return value


def _normalized_path(value: Any, *, path_mode: str) -> str:
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise EventValidationError("HighWall audit path must be a string")
    if len(value) > 1024:
        raise EventValidationError("HighWall audit path is too long")
    if path_mode == "preserve":
        return "".join(char if 0x20 <= ord(char) <= 0x7E else "?" for char in value.split("?", 1)[0])
    return "sha256:" + hashlib.sha256(value.split("?", 1)[0].encode("utf-8", errors="replace")).hexdigest()


def _safe_ip(value: Any) -> str:
    if value is None or value == "":
        return ""
    if not isinstance(value, str):
        return ""
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return ""


def _bounded_int(value: Any, *, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        return minimum
    return max(minimum, min(value, maximum))


def _safe_text(value: Any, *, maximum: int) -> str:
    if not isinstance(value, str):
        return ""
    return "".join(char if 0x20 <= ord(char) <= 0x7E else "?" for char in value)[:maximum]
