"""Versioned event envelope and integrity checks for the APT platform."""

from __future__ import annotations

import hashlib
import re
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping

from .jsonutil import JsonValidationError, canonical_json, validate_json_value

SCHEMA_VERSION = "highwall.apt.event.v1"

EVENT_CLASSES = frozenset(
    {
        "agent_activity",
        "api_activity",
        "authentication",
        "authentication_observation",
        "cloud_resource",
        "deception_hit",
        "detection_finding",
        "dns_activity",
        "endpoint_isolation",
        "file_activity",
        "group_membership",
        "http_activity",
        "iam_change",
        "identity_risk",
        "network_activity",
        "network_connection",
        "network_detection",
        "network_flow",
        "policy_decision",
        "process_activity",
        "registry_activity",
        "resource_event",
        "security_control",
        "session",
        "storage_access",
        "user_inventory",
    }
)

_REQUIRED_FIELDS = frozenset(
    {
        "schema_version",
        "event_id",
        "tenant_id",
        "source_id",
        "source_type",
        "source_event_id",
        "event_class",
        "observed_at",
        "ingested_at",
        "connection_id",
        "request_id",
        "trace_id",
        "entities",
        "technique_candidates",
        "raw_ref",
        "integrity_digest",
        "extensions",
    }
)
_EVENT_ID_RE = re.compile(r"^evt_[A-Za-z0-9][A-Za-z0-9_-]{7,95}$")
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_SOURCE_TYPE_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_TECHNIQUE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_TRACE_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


class EventValidationError(ValueError):
    """Raised when an event envelope is unsafe, incomplete or tampered."""


@dataclass(frozen=True)
class EventEnvelope:
    schema_version: str
    event_id: str
    tenant_id: str
    source_id: str
    source_type: str
    source_event_id: str
    event_class: str
    observed_at: str
    ingested_at: str
    connection_id: str
    request_id: str
    trace_id: str
    entities: dict[str, Any]
    technique_candidates: tuple[str, ...]
    raw_ref: str
    integrity_digest: str
    extensions: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_mapping(
        cls,
        value: Mapping[str, Any],
        *,
        require_integrity: bool = True,
    ) -> "EventEnvelope":
        if not isinstance(value, dict):
            raise EventValidationError("event must be a JSON object")

        unknown = set(value) - _REQUIRED_FIELDS
        if unknown:
            raise EventValidationError("event contains unknown top-level fields")

        missing = _REQUIRED_FIELDS - set(value)
        if missing:
            raise EventValidationError("event is missing required fields")

        schema_version = _string(value.get("schema_version"), "schema_version", maximum=64)
        if schema_version != SCHEMA_VERSION:
            raise EventValidationError(f"schema_version must be {SCHEMA_VERSION}")

        event_id = _string(value.get("event_id"), "event_id", maximum=128)
        if not _EVENT_ID_RE.fullmatch(event_id):
            raise EventValidationError("event_id is invalid")

        tenant_id = _required_id(value.get("tenant_id"), "tenant_id")
        source_id = _required_id(value.get("source_id"), "source_id")
        source_type = _string(value.get("source_type"), "source_type", maximum=64)
        if not _SOURCE_TYPE_RE.fullmatch(source_type):
            raise EventValidationError("source_type is invalid")

        source_event_id = _string(value.get("source_event_id"), "source_event_id", maximum=256, allow_empty=True)
        event_class = _string(value.get("event_class"), "event_class", maximum=64)
        if event_class not in EVENT_CLASSES:
            raise EventValidationError("event_class is unsupported")

        observed_at = canonical_timestamp(value.get("observed_at"), "observed_at")
        ingested_at = canonical_timestamp(value.get("ingested_at"), "ingested_at")
        connection_id = _optional_id(value.get("connection_id"), "connection_id")
        request_id = _optional_id(value.get("request_id"), "request_id")
        trace_id = _string(value.get("trace_id"), "trace_id", maximum=32, allow_empty=True)
        if trace_id and not _TRACE_ID_RE.fullmatch(trace_id):
            raise EventValidationError("trace_id must be a 32-character lowercase hex value")

        entities_value = value.get("entities")
        if not isinstance(entities_value, dict):
            raise EventValidationError("entities must be a JSON object")
        try:
            validate_json_value(entities_value, field="entities", max_depth=4, max_items=64, max_string=1024)
        except JsonValidationError as exc:
            raise EventValidationError(str(exc)) from exc
        _validate_entity_keys(entities_value)

        techniques_value = value.get("technique_candidates")
        if not isinstance(techniques_value, list):
            raise EventValidationError("technique_candidates must be an array")
        if len(techniques_value) > 64:
            raise EventValidationError("technique_candidates contains too many entries")
        techniques: list[str] = []
        for technique in techniques_value:
            if not isinstance(technique, str) or not _TECHNIQUE_RE.fullmatch(technique):
                raise EventValidationError("technique_candidates contains an invalid technique ID")
            if technique not in techniques:
                techniques.append(technique)

        raw_ref = _string(value.get("raw_ref"), "raw_ref", maximum=2048, allow_empty=True)
        integrity_digest = _string(value.get("integrity_digest"), "integrity_digest", maximum=128)
        if not _DIGEST_RE.fullmatch(integrity_digest):
            raise EventValidationError("integrity_digest is invalid")

        extensions_value = value.get("extensions", {})
        if not isinstance(extensions_value, dict):
            raise EventValidationError("extensions must be a JSON object")
        try:
            validate_json_value(extensions_value, field="extensions", max_depth=4, max_items=64, max_string=2048)
        except JsonValidationError as exc:
            raise EventValidationError(str(exc)) from exc

        normalized = {
            "schema_version": schema_version,
            "event_id": event_id,
            "tenant_id": tenant_id,
            "source_id": source_id,
            "source_type": source_type,
            "source_event_id": source_event_id,
            "event_class": event_class,
            "observed_at": observed_at,
            "ingested_at": ingested_at,
            "connection_id": connection_id,
            "request_id": request_id,
            "trace_id": trace_id,
            "entities": entities_value,
            "technique_candidates": sorted(techniques),
            "raw_ref": raw_ref,
            "integrity_digest": integrity_digest,
            "extensions": extensions_value,
        }
        expected = compute_integrity_digest(normalized)
        if require_integrity and not secrets.compare_digest(expected, integrity_digest):
            raise EventValidationError("integrity_digest does not match event content")

        return cls(
            schema_version=schema_version,
            event_id=event_id,
            tenant_id=tenant_id,
            source_id=source_id,
            source_type=source_type,
            source_event_id=source_event_id,
            event_class=event_class,
            observed_at=observed_at,
            ingested_at=ingested_at,
            connection_id=connection_id,
            request_id=request_id,
            trace_id=trace_id,
            entities=dict(entities_value),
            technique_candidates=tuple(sorted(techniques)),
            raw_ref=raw_ref,
            integrity_digest=integrity_digest,
            extensions=dict(extensions_value),
        )

    def to_mapping(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "event_id": self.event_id,
            "tenant_id": self.tenant_id,
            "source_id": self.source_id,
            "source_type": self.source_type,
            "source_event_id": self.source_event_id,
            "event_class": self.event_class,
            "observed_at": self.observed_at,
            "ingested_at": self.ingested_at,
            "connection_id": self.connection_id,
            "request_id": self.request_id,
            "trace_id": self.trace_id,
            "entities": self.entities,
            "technique_candidates": list(self.technique_candidates),
            "raw_ref": self.raw_ref,
            "integrity_digest": self.integrity_digest,
            "extensions": self.extensions,
        }

    def to_json(self) -> str:
        return canonical_json(self.to_mapping())


def build_event(
    *,
    tenant_id: str,
    source_id: str,
    source_type: str,
    event_class: str,
    observed_at: str | datetime | None = None,
    source_event_id: str = "",
    connection_id: str = "",
    request_id: str = "",
    trace_id: str = "",
    entities: Mapping[str, Any] | None = None,
    technique_candidates: list[str] | tuple[str, ...] = (),
    raw_ref: str = "",
    extensions: Mapping[str, Any] | None = None,
    event_id: str | None = None,
) -> EventEnvelope:
    observed = canonical_timestamp(observed_at, "observed_at") if observed_at is not None else utc_now()
    event_id_value = event_id or new_event_id()
    normalized_techniques = sorted(set(technique_candidates))
    value: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "event_id": event_id_value,
        "tenant_id": tenant_id,
        "source_id": source_id,
        "source_type": source_type,
        "source_event_id": source_event_id,
        "event_class": event_class,
        "observed_at": observed,
        "ingested_at": utc_now(),
        "connection_id": connection_id,
        "request_id": request_id,
        "trace_id": trace_id,
        "entities": dict(entities or {}),
        "technique_candidates": normalized_techniques,
        "raw_ref": raw_ref,
        "extensions": dict(extensions or {}),
    }
    value["integrity_digest"] = compute_integrity_digest(value)
    return EventEnvelope.from_mapping(value)


def stable_event_id(*parts: str) -> str:
    encoded = "\x00".join(parts).encode("utf-8", errors="replace")
    return "evt_" + hashlib.sha256(encoded).hexdigest()[:32]


def new_event_id() -> str:
    return "evt_" + secrets.token_hex(16)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def canonical_timestamp(value: Any, field_name: str) -> str:
    if not isinstance(value, (str, datetime)):
        raise EventValidationError(f"{field_name} must be an ISO-8601 string or datetime")
    if isinstance(value, datetime):
        parsed = value
    else:
        text = value.strip()
        if not text or len(text) > 64:
            raise EventValidationError(f"{field_name} is empty or too long")
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError as exc:
            raise EventValidationError(f"{field_name} is not valid ISO-8601") from exc
    if parsed.tzinfo is None:
        raise EventValidationError(f"{field_name} must include an explicit timezone")
    return parsed.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def compute_integrity_digest(value: Mapping[str, Any]) -> str:
    material = dict(value)
    material.pop("integrity_digest", None)
    try:
        encoded = canonical_json(material).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise EventValidationError("event cannot be serialized canonically") from exc
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def _string(value: Any, field_name: str, *, maximum: int, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise EventValidationError(f"{field_name} must be a string")
    if len(value) > maximum:
        raise EventValidationError(f"{field_name} is too long")
    if not allow_empty and not value:
        raise EventValidationError(f"{field_name} must not be empty")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise EventValidationError(f"{field_name} contains control characters")
    return value


def _required_id(value: Any, field_name: str) -> str:
    text = _string(value, field_name, maximum=128)
    if not _SAFE_ID_RE.fullmatch(text):
        raise EventValidationError(f"{field_name} contains unsupported characters")
    return text


def _optional_id(value: Any, field_name: str) -> str:
    text = _string(value, field_name, maximum=128, allow_empty=True)
    if text and not _SAFE_ID_RE.fullmatch(text):
        raise EventValidationError(f"{field_name} contains unsupported characters")
    return text


def _validate_entity_keys(value: Mapping[str, Any], *, depth: int = 0) -> None:
    if depth > 4:
        raise EventValidationError("entities exceeds maximum nesting depth")
    for key, item in value.items():
        if not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", key):
            raise EventValidationError("entities contains an invalid key")
        if isinstance(item, dict):
            _validate_entity_keys(item, depth=depth + 1)
