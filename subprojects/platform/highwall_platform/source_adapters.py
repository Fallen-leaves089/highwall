"""Strict canonical adapters for the first multi-source attack chain.

Adapters accept a small, documented record shape. They do not accept free-form
extensions, commands, URLs or vendor payloads; a connector is responsible for
mapping its vendor response into this canonical shape.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from typing import Any, Mapping

from .event import EventEnvelope, build_event, canonical_timestamp, stable_event_id
from .jsonutil import canonical_json, validate_json_value

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_SOURCE_EVENT_RE = re.compile(r"^[A-Za-z0-9_.:/@-]{0,256}$")
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
)


class SourceAdapterError(ValueError):
    """Raised when a source record is unsafe or incomplete."""


def normalize_idp_event(
    record: Mapping[str, Any],
    *,
    tenant_id: str,
    source_id: str,
) -> EventEnvelope:
    """Normalize an IdP authentication or session record."""

    _check_record(
        record,
        {
            "source_event_id",
            "observed_at",
            "event_type",
            "result",
            "subject_id",
            "subject_type",
            "source_ip",
            "device_id",
            "mfa_result",
            "session_id_hash",
            "user_agent_hash",
            "technique_candidates",
        },
    )
    event_type = _choice(record.get("event_type"), {"authentication", "session", "identity_risk", "user_inventory"}, "authentication")
    event_class = "session" if event_type == "session" else "authentication_observation"
    subject = _safe_id(record.get("subject_id"), "subject_id")
    subject_type = _optional_token(record.get("subject_type"), "subject_type") or "user"
    entities: dict[str, Any] = {"user": subject}
    if subject_type != "user":
        entities["subject"] = subject
    source_ip = _optional_ip(record.get("source_ip"), "source_ip")
    if source_ip:
        entities["network"] = {"client_ip": source_ip}
    device_id = _optional_id(record.get("device_id"), "device_id")
    if device_id:
        entities["device"] = device_id
    extensions = {
        "idp": _compact(
            {
                "event_type": event_type,
                "result": _optional_text(record.get("result"), "result", 32),
                "subject_id": subject,
                "subject_type": subject_type,
                "source_ip": source_ip,
                "device_id": device_id,
                "mfa_result": _optional_text(record.get("mfa_result"), "mfa_result", 32),
                "session_id_hash": _optional_text(record.get("session_id_hash"), "session_id_hash", 128),
                "user_agent_hash": _optional_text(record.get("user_agent_hash"), "user_agent_hash", 128),
            }
        )
    }
    return _build_source_event(
        record,
        tenant_id=tenant_id,
        source_id=source_id,
        source_type="idp",
        event_class=event_class,
        entities=entities,
        extensions=extensions,
    )


def normalize_edr_event(
    record: Mapping[str, Any],
    *,
    tenant_id: str,
    source_id: str,
) -> EventEnvelope:
    """Normalize an EDR process, file or network record."""

    _check_record(
        record,
        {
            "source_event_id",
            "observed_at",
            "event_type",
            "asset_id",
            "device_id",
            "hostname",
            "user_id",
            "parent_name",
            "process_name",
            "command_line_hash",
            "file_sha256",
            "remote_ip",
            "remote_domain",
            "technique_candidates",
        },
    )
    event_type = _choice(record.get("event_type"), {"process_activity", "file_activity", "network_connection"}, "process_activity")
    asset = _optional_id(record.get("asset_id"), "asset_id") or _optional_id(record.get("device_id"), "device_id") or _optional_id(record.get("hostname"), "hostname")
    if not asset:
        raise SourceAdapterError("EDR record requires asset_id, device_id or hostname")
    user_id = _optional_id(record.get("user_id"), "user_id")
    entities: dict[str, Any] = {"asset": asset}
    if user_id:
        entities["user"] = user_id
    remote_ip = _optional_ip(record.get("remote_ip"), "remote_ip")
    if remote_ip:
        entities["network"] = {"remote_ip": remote_ip}
    extensions = {
        "edr": _compact(
            {
                "event_type": event_type,
                "asset_id": asset,
                "device_id": _optional_id(record.get("device_id"), "device_id"),
                "hostname": _optional_text(record.get("hostname"), "hostname", 128),
                "user_id": user_id,
                "parent_name": _optional_basename(record.get("parent_name"), "parent_name"),
                "process_name": _optional_basename(record.get("process_name"), "process_name"),
                "command_line_hash": _optional_text(record.get("command_line_hash"), "command_line_hash", 128),
                "file_sha256": _optional_text(record.get("file_sha256"), "file_sha256", 64),
                "remote_ip": remote_ip,
                "remote_domain": _optional_domain(record.get("remote_domain")),
            }
        )
    }
    return _build_source_event(
        record,
        tenant_id=tenant_id,
        source_id=source_id,
        source_type="edr",
        event_class=event_type,
        entities=entities,
        extensions=extensions,
    )


def normalize_network_event(
    record: Mapping[str, Any],
    *,
    tenant_id: str,
    source_id: str,
) -> EventEnvelope:
    """Normalize a network flow, DNS or connection record."""

    _check_record(
        record,
        {
            "source_event_id",
            "observed_at",
            "event_type",
            "src_asset_id",
            "dst_asset_id",
            "src_ip",
            "dst_ip",
            "remote_domain",
            "protocol",
            "src_port",
            "dst_port",
            "bytes_in",
            "bytes_out",
            "technique_candidates",
        },
    )
    event_type = _choice(record.get("event_type"), {"network_flow", "network_connection", "dns_activity"}, "network_connection")
    src_asset = _optional_id(record.get("src_asset_id"), "src_asset_id")
    dst_asset = _optional_id(record.get("dst_asset_id"), "dst_asset_id")
    src_ip = _optional_ip(record.get("src_ip"), "src_ip")
    dst_ip = _optional_ip(record.get("dst_ip"), "dst_ip")
    remote_domain = _optional_domain(record.get("remote_domain"))
    if not src_asset and not src_ip:
        raise SourceAdapterError("network record requires src_asset_id or src_ip")
    entities: dict[str, Any] = {}
    if src_asset:
        entities["asset"] = src_asset
    if dst_asset:
        entities["destination_asset"] = dst_asset
    if src_ip or dst_ip or remote_domain:
        entities["network"] = _compact({"src_ip": src_ip, "dst_ip": dst_ip, "remote_domain": remote_domain})
    extensions = {
        "network": _compact(
            {
                "event_type": event_type,
                "src_asset": src_asset,
                "dst_asset": dst_asset,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "remote_domain": remote_domain,
                "protocol": _optional_text(record.get("protocol"), "protocol", 32),
                "src_port": _optional_port(record.get("src_port"), "src_port"),
                "dst_port": _optional_port(record.get("dst_port"), "dst_port"),
                "bytes_in": _optional_nonnegative_int(record.get("bytes_in"), "bytes_in"),
                "bytes_out": _optional_nonnegative_int(record.get("bytes_out"), "bytes_out"),
            }
        )
    }
    return _build_source_event(
        record,
        tenant_id=tenant_id,
        source_id=source_id,
        source_type="network",
        event_class=event_type,
        entities=entities,
        extensions=extensions,
    )


def normalize_cloud_event(
    record: Mapping[str, Any],
    *,
    tenant_id: str,
    source_id: str,
) -> EventEnvelope:
    """Normalize a cloud audit record."""

    _check_record(
        record,
        {
            "source_event_id",
            "observed_at",
            "event_type",
            "provider",
            "account_id",
            "region",
            "resource_id",
            "resource_type",
            "actor_id",
            "api_name",
            "read_only",
            "result",
            "source_ip",
            "technique_candidates",
        },
    )
    event_type = _choice(record.get("event_type"), {"api_activity", "iam_change", "storage_access"}, "api_activity")
    actor = _optional_id(record.get("actor_id"), "actor_id")
    resource = _optional_id(record.get("resource_id"), "resource_id")
    account = _optional_id(record.get("account_id"), "account_id")
    if not actor and not resource:
        raise SourceAdapterError("cloud record requires actor_id or resource_id")
    entities: dict[str, Any] = {}
    if actor:
        entities["user"] = actor
    if resource:
        entities["asset"] = resource
    if account:
        entities["account"] = account
    extensions = {
        "cloud": _compact(
            {
                "event_type": event_type,
                "provider": _optional_text(record.get("provider"), "provider", 32),
                "account_id": account,
                "region": _optional_text(record.get("region"), "region", 64),
                "resource_id": resource,
                "resource_type": _optional_text(record.get("resource_type"), "resource_type", 64),
                "actor_id": actor,
                "api_name": _optional_text(record.get("api_name"), "api_name", 128),
                "read_only": _optional_bool(record.get("read_only"), "read_only"),
                "result": _optional_text(record.get("result"), "result", 32),
                "source_ip": _optional_ip(record.get("source_ip"), "source_ip"),
            }
        )
    }
    return _build_source_event(
        record,
        tenant_id=tenant_id,
        source_id=source_id,
        source_type="cloud",
        event_class=event_type,
        entities=entities,
        extensions=extensions,
    )


def _build_source_event(
    record: Mapping[str, Any],
    *,
    tenant_id: str,
    source_id: str,
    source_type: str,
    event_class: str,
    entities: Mapping[str, Any],
    extensions: Mapping[str, Any],
) -> EventEnvelope:
    observed_at = canonical_timestamp(record.get("observed_at"), "observed_at")
    source_event_id = _optional_source_event_id(record.get("source_event_id"))
    raw_hash = hashlib.sha256(canonical_json(dict(record)).encode("utf-8")).hexdigest()
    event_id = stable_event_id("source", source_type, tenant_id, source_id, source_event_id or raw_hash)
    techniques = record.get("technique_candidates", [])
    if not isinstance(techniques, list):
        raise SourceAdapterError("technique_candidates must be an array")
    try:
        validate_json_value(extensions, field="extensions", max_depth=4, max_items=64, max_string=512)
    except Exception as exc:
        raise SourceAdapterError(str(exc)) from exc
    return build_event(
        event_id=event_id,
        tenant_id=tenant_id,
        source_id=source_id,
        source_type=source_type,
        event_class=event_class,
        observed_at=observed_at,
        source_event_id=source_event_id,
        entities=dict(entities),
        extensions=dict(extensions),
        technique_candidates=techniques,
        raw_ref=f"{source_type}://{source_id}/{source_event_id or raw_hash[:32]}",
    )


def _check_record(record: Mapping[str, Any], allowed: set[str]) -> None:
    if not isinstance(record, Mapping):
        raise SourceAdapterError("source record must be an object")
    unknown = set(record) - allowed
    if unknown:
        raise SourceAdapterError("source record contains unknown fields")


def _optional_text(value: Any, field_name: str, maximum: int) -> str:
    if value in (None, ""):
        return ""
    if not isinstance(value, str) or len(value) > maximum:
        raise SourceAdapterError(f"{field_name} is invalid")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise SourceAdapterError(f"{field_name} contains control characters")
    return value


def _optional_id(value: Any, field_name: str) -> str:
    text = _optional_text(value, field_name, 128)
    if text and not _SAFE_ID_RE.fullmatch(text):
        raise SourceAdapterError(f"{field_name} is invalid")
    return text


def _safe_id(value: Any, field_name: str) -> str:
    text = _optional_id(value, field_name)
    if not text:
        raise SourceAdapterError(f"{field_name} is required")
    return text


def _optional_token(value: Any, field_name: str) -> str:
    text = _optional_text(value, field_name, 64)
    if text and not re.fullmatch(r"[a-z][a-z0-9_.-]{0,63}", text):
        raise SourceAdapterError(f"{field_name} is invalid")
    return text


def _choice(value: Any, allowed: set[str], default: str) -> str:
    text = _optional_text(value, "event_type", 64) or default
    if text not in allowed:
        raise SourceAdapterError("event_type is unsupported")
    return text


def _optional_basename(value: Any, field_name: str) -> str:
    text = _optional_text(value, field_name, 256).replace("\\", "/").rsplit("/", 1)[-1].casefold()
    if text and any(char not in "abcdefghijklmnopqrstuvwxyz0123456789._+-" for char in text):
        raise SourceAdapterError(f"{field_name} is invalid")
    return text


def _optional_ip(value: Any, field_name: str) -> str:
    text = _optional_text(value, field_name, 64)
    if not text:
        return ""
    try:
        return str(ipaddress.ip_address(text))
    except ValueError as exc:
        raise SourceAdapterError(f"{field_name} is invalid") from exc


def _optional_domain(value: Any) -> str:
    text = _optional_text(value, "remote_domain", 256)
    if text and not _DOMAIN_RE.fullmatch(text):
        raise SourceAdapterError("remote_domain is invalid")
    return text


def _optional_port(value: Any, field_name: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 65535:
        raise SourceAdapterError(f"{field_name} is invalid")
    return value


def _optional_nonnegative_int(value: Any, field_name: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > 2**63 - 1:
        raise SourceAdapterError(f"{field_name} is invalid")
    return value


def _optional_bool(value: Any, field_name: str) -> bool | None:
    if value is None:
        return None
    if not isinstance(value, bool):
        raise SourceAdapterError(f"{field_name} is invalid")
    return value


def _optional_source_event_id(value: Any) -> str:
    text = _optional_text(value, "source_event_id", 256)
    if text and not _SOURCE_EVENT_RE.fullmatch(text):
        raise SourceAdapterError("source_event_id is invalid")
    return text


def _compact(values: Mapping[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in values.items() if value not in (None, "")}


__all__ = [
    "SourceAdapterError",
    "normalize_cloud_event",
    "normalize_edr_event",
    "normalize_idp_event",
    "normalize_network_event",
]
