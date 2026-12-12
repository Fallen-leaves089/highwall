"""Persistent health state for canonical source connectors."""

from __future__ import annotations

import json
import stat
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from .jsonutil import JsonValidationError, loads_strict

HEALTH_KEY_PREFIX = "connector-health:"
HEALTH_SCHEMA_VERSION = "highwall.connector-health.v1"


class ConnectorHealthError(ValueError):
    """Raised when persisted connector health state is invalid."""


Clock = Callable[[], datetime]


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_timestamp(value: datetime) -> str:
    normalized = value.astimezone(timezone.utc)
    return normalized.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def parse_timestamp(value: str) -> datetime:
    if not value:
        raise ConnectorHealthError("timestamp is empty")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ConnectorHealthError("timestamp is invalid") from exc
    if parsed.tzinfo is None:
        raise ConnectorHealthError("timestamp must include a timezone")
    return parsed.astimezone(timezone.utc)


def health_key(
    *,
    source_type: str,
    tenant_id: str,
    source_id: str,
    source_path: str,
) -> str:
    return f"{HEALTH_KEY_PREFIX}{source_type}:{source_id}:{tenant_id}:{source_path}"


def connector_health_report(
    records: Mapping[str, str],
    *,
    stale_after_seconds: int,
    now: datetime,
    source_type: str | None = None,
    tenant_id: str | None = None,
    source_id: str | None = None,
) -> dict[str, object]:
    if not 1 <= stale_after_seconds <= 86400 * 30:
        raise ConnectorHealthError("stale_after_seconds must be between 1 and 2592000")
    statuses: list[dict[str, object]] = []
    for raw in records.values():
        try:
            value = loads_strict(raw)
            if not isinstance(value, dict):
                raise ConnectorHealthError("connector health state must be an object")
            health = ConnectorHealth.from_mapping(
                value,
                source_type=_required_status_text(value, "source_type"),
                tenant_id=_required_status_text(value, "tenant_id"),
                source_id=_required_status_text(value, "source_id"),
                source_path=_required_status_text(value, "source_path"),
                dead_letter_path=_required_status_text(value, "dead_letter_path"),
            )
            if health.source_transport == "jsonl":
                source_state, source_identity, source_size, source_modified = _source_snapshot(
                    Path(health.source_path)
                )
            else:
                source_state = "external"
                source_identity = f"external:{health.source_path}"
                source_size = None
                source_modified = ""
            status = health.present(
                timestamp=now,
                stale_after_seconds=stale_after_seconds,
                source_state=source_state,
                source_identity=source_identity,
                source_size_bytes=source_size,
                source_modified_timestamp=source_modified,
            )
        except (ConnectorHealthError, JsonValidationError) as exc:
            status = {
                "connector_state": "broken",
                "connector_reasons": ["health_state_corrupt"],
                "connector_last_error_code": "health_state_corrupt",
                "connector_last_error_message": str(exc)[:512],
                "source_type": "",
                "tenant_id": "",
                "source_id": "",
                "source_path": "",
            }
        if (
            (source_type is None or status.get("source_type") == source_type)
            and (tenant_id is None or status.get("tenant_id") == tenant_id)
            and (source_id is None or status.get("source_id") == source_id)
        ):
            statuses.append(status)
    counts = {state: 0 for state in ("healthy", "running", "degraded", "stale", "broken", "disabled")}
    for status in statuses:
        connector_state = str(status.get("connector_state", "broken"))
        counts[connector_state] = counts.get(connector_state, 0) + 1
    overall = next(
        (
            state
            for state in ("broken", "stale", "running", "degraded", "healthy", "disabled")
            if counts.get(state, 0)
        ),
        "broken",
    )
    return {
        "status": overall,
        "counts": counts,
        "connectors": statuses,
    }


@dataclass(frozen=True)
class ConnectorHealth:
    source_type: str
    tenant_id: str
    source_id: str
    source_path: str
    dead_letter_path: str
    source_transport: str = "jsonl"
    connector_enabled: bool = True
    connector_last_attempt_timestamp: str = ""
    connector_run_started_timestamp: str = ""
    connector_run_finished_timestamp: str = ""
    source_last_success_timestamp: str = ""
    source_last_event_timestamp: str = ""
    source_event_identity: str = ""
    source_has_more: bool = False
    connector_last_failure_timestamp: str = ""
    connector_last_error_code: str = ""
    connector_last_error_message: str = ""
    connector_consecutive_failures: int = 0
    cursor_identity: str = ""
    cursor_offset: int = 0
    source_size_bytes: int | None = None
    source_backlog_bytes: int = 0
    source_events_total: int = 0
    source_accepted_total: int = 0
    source_duplicate_total: int = 0
    source_rejected_total: int = 0
    source_dropped_total: int = 0
    source_schema_errors_total: int = 0
    source_json_errors_total: int = 0
    last_batch_records: int = 0
    last_batch_duplicates: int = 0
    last_batch_rejected: int = 0
    last_batch_schema_errors: int = 0
    last_batch_json_errors: int = 0

    def to_mapping(self) -> dict[str, object]:
        return {
            "schema_version": HEALTH_SCHEMA_VERSION,
            "source_type": self.source_type,
            "tenant_id": self.tenant_id,
            "source_id": self.source_id,
            "source_path": self.source_path,
            "dead_letter_path": self.dead_letter_path,
            "source_transport": self.source_transport,
            "connector_enabled": self.connector_enabled,
            "connector_last_attempt_timestamp": self.connector_last_attempt_timestamp,
            "connector_run_started_timestamp": self.connector_run_started_timestamp,
            "connector_run_finished_timestamp": self.connector_run_finished_timestamp,
            "source_last_success_timestamp": self.source_last_success_timestamp,
            "source_last_event_timestamp": self.source_last_event_timestamp,
            "source_event_identity": self.source_event_identity,
            "source_has_more": self.source_has_more,
            "connector_last_failure_timestamp": self.connector_last_failure_timestamp,
            "connector_last_error_code": self.connector_last_error_code,
            "connector_last_error_message": self.connector_last_error_message,
            "connector_consecutive_failures": self.connector_consecutive_failures,
            "cursor_identity": self.cursor_identity,
            "cursor_offset": self.cursor_offset,
            "source_size_bytes": self.source_size_bytes,
            "source_backlog_bytes": self.source_backlog_bytes,
            "source_events_total": self.source_events_total,
            "source_accepted_total": self.source_accepted_total,
            "source_duplicate_total": self.source_duplicate_total,
            "source_rejected_total": self.source_rejected_total,
            "source_dropped_total": self.source_dropped_total,
            "source_schema_errors_total": self.source_schema_errors_total,
            "source_json_errors_total": self.source_json_errors_total,
            "last_batch_records": self.last_batch_records,
            "last_batch_duplicates": self.last_batch_duplicates,
            "last_batch_rejected": self.last_batch_rejected,
            "last_batch_schema_errors": self.last_batch_schema_errors,
            "last_batch_json_errors": self.last_batch_json_errors,
        }

    def to_state_value(self) -> str:
        return json.dumps(self.to_mapping(), ensure_ascii=True, sort_keys=True, separators=(",", ":"))

    def record_success(
        self,
        *,
        timestamp: datetime,
        cursor_identity: str,
        cursor_offset: int,
        source_size_bytes: int,
        records: int,
        accepted: int,
        duplicates: int,
        schema_errors: int,
        json_errors: int,
        event_timestamp: str,
        event_identity: str,
    ) -> "ConnectorHealth":
        rejected = schema_errors + json_errors
        if event_identity != self.source_event_identity:
            stored_event_timestamp = event_timestamp
        else:
            stored_event_timestamp = max(self.source_last_event_timestamp, event_timestamp)
        return replace(
            self,
            connector_enabled=True,
            connector_last_attempt_timestamp=utc_timestamp(timestamp),
            connector_run_finished_timestamp=utc_timestamp(timestamp),
            source_last_success_timestamp=utc_timestamp(timestamp),
            source_last_event_timestamp=stored_event_timestamp,
            source_event_identity=event_identity,
            connector_last_error_code="",
            connector_last_error_message="",
            connector_consecutive_failures=0,
            cursor_identity=cursor_identity,
            cursor_offset=cursor_offset,
            source_size_bytes=source_size_bytes,
            source_backlog_bytes=max(0, source_size_bytes - cursor_offset),
            source_events_total=self.source_events_total + records,
            source_accepted_total=self.source_accepted_total + accepted,
            source_duplicate_total=self.source_duplicate_total + duplicates,
            source_rejected_total=self.source_rejected_total + rejected,
            source_schema_errors_total=self.source_schema_errors_total + schema_errors,
            source_json_errors_total=self.source_json_errors_total + json_errors,
            last_batch_records=records,
            last_batch_duplicates=duplicates,
            last_batch_rejected=rejected,
            last_batch_schema_errors=schema_errors,
            last_batch_json_errors=json_errors,
        )

    def record_failure(
        self,
        *,
        timestamp: datetime,
        error_code: str,
        error_message: str,
        cursor_identity: str | None = None,
        cursor_offset: int | None = None,
        source_size_bytes: int | None = None,
    ) -> "ConnectorHealth":
        normalized_identity = self.cursor_identity if cursor_identity is None else cursor_identity
        normalized_offset = self.cursor_offset if cursor_offset is None else cursor_offset
        normalized_size = self.source_size_bytes if source_size_bytes is None else source_size_bytes
        backlog = (
            max(0, normalized_size - normalized_offset)
            if normalized_size is not None
            else self.source_backlog_bytes
        )
        return replace(
            self,
            connector_enabled=True,
            connector_last_attempt_timestamp=utc_timestamp(timestamp),
            connector_run_finished_timestamp=utc_timestamp(timestamp),
            connector_last_failure_timestamp=utc_timestamp(timestamp),
            connector_last_error_code=error_code[:128],
            connector_last_error_message=error_message[:512],
            connector_consecutive_failures=self.connector_consecutive_failures + 1,
            cursor_identity=normalized_identity,
            cursor_offset=normalized_offset,
            source_size_bytes=normalized_size,
            source_backlog_bytes=backlog,
            last_batch_records=0,
            last_batch_duplicates=0,
            last_batch_rejected=0,
            last_batch_schema_errors=0,
            last_batch_json_errors=0,
        )

    def record_external_success(
        self,
        *,
        timestamp: datetime,
        endpoint: str,
        records: int,
        accepted: int,
        duplicates: int,
        schema_errors: int,
        json_errors: int,
        event_timestamp: str,
        has_more: bool,
    ) -> "ConnectorHealth":
        rejected = schema_errors + json_errors
        return replace(
            self,
            source_transport="http_json",
            connector_enabled=True,
            connector_last_attempt_timestamp=utc_timestamp(timestamp),
            connector_run_finished_timestamp=utc_timestamp(timestamp),
            source_last_success_timestamp=utc_timestamp(timestamp),
            source_last_event_timestamp=event_timestamp,
            source_event_identity=f"external:{endpoint}",
            source_has_more=has_more,
            connector_last_error_code="",
            connector_last_error_message="",
            connector_consecutive_failures=0,
            cursor_identity=f"external:{endpoint}",
            cursor_offset=0,
            source_size_bytes=None,
            source_backlog_bytes=0,
            source_events_total=self.source_events_total + records,
            source_accepted_total=self.source_accepted_total + accepted,
            source_duplicate_total=self.source_duplicate_total + duplicates,
            source_rejected_total=self.source_rejected_total + rejected,
            source_schema_errors_total=self.source_schema_errors_total + schema_errors,
            source_json_errors_total=self.source_json_errors_total + json_errors,
            last_batch_records=records,
            last_batch_duplicates=duplicates,
            last_batch_rejected=rejected,
            last_batch_schema_errors=schema_errors,
            last_batch_json_errors=json_errors,
        )

    def record_started(self, *, timestamp: datetime) -> "ConnectorHealth":
        return replace(
            self,
            connector_enabled=True,
            connector_last_attempt_timestamp=utc_timestamp(timestamp),
            connector_run_started_timestamp=utc_timestamp(timestamp),
            connector_run_finished_timestamp="",
        )

    def set_enabled(self, *, enabled: bool) -> "ConnectorHealth":
        return replace(self, connector_enabled=enabled)

    def present(
        self,
        *,
        timestamp: datetime,
        stale_after_seconds: int,
        source_state: str,
        source_identity: str = "",
        source_size_bytes: int | None = None,
        source_modified_timestamp: str = "",
    ) -> dict[str, object]:
        reasons: list[str] = []
        state = "healthy"

        if not self.connector_enabled:
            mapping = self.to_mapping()
            mapping.update(
                {
                    "connector_state": "disabled",
                    "connector_reasons": ["disabled"],
                    "source_lag_seconds": None,
                    "connector_poll_lag_seconds": None,
                    "source_present": source_state == "present",
                    "source_last_modified_timestamp": source_modified_timestamp,
                    "source_size_bytes": source_size_bytes,
                    "source_backlog_bytes": 0,
                }
            )
            return mapping

        current_size = self.source_size_bytes if source_size_bytes is None else source_size_bytes
        current_backlog = self.source_backlog_bytes
        if source_state == "present" and current_size is not None:
            if source_identity and self.cursor_identity and source_identity != self.cursor_identity:
                current_backlog = current_size
                reasons.append("file_rotated")
            elif self.cursor_offset > current_size:
                current_backlog = current_size
                reasons.append("cursor_reset_required")
            else:
                current_backlog = max(0, current_size - self.cursor_offset)

        if source_state not in {"present", "external"}:
            state = "broken"
            reasons.append("source_missing" if source_state == "missing" else "source_unreadable")

        if not self.connector_last_attempt_timestamp:
            state = "broken"
            reasons.append("never_started")
        elif self.connector_consecutive_failures > 0 or self.connector_last_error_code:
            state = "broken"
            reasons.append(self.connector_last_error_code or "connection_failed")

        poll_lag_seconds: int | None = None
        if self.source_last_success_timestamp:
            try:
                poll_lag_seconds = max(
                    0,
                    int((timestamp.astimezone(timezone.utc) - parse_timestamp(self.source_last_success_timestamp)).total_seconds()),
                )
            except ConnectorHealthError:
                state = "broken"
                reasons.append("last_success_invalid")
        elif (
            self.connector_last_attempt_timestamp
            and state != "broken"
            and not (self.connector_run_started_timestamp and not self.connector_run_finished_timestamp)
        ):
            state = "broken"
            reasons.append("no_successful_poll")

        if self.connector_run_started_timestamp and not self.connector_run_finished_timestamp:
            try:
                run_age = max(
                    0,
                    int((timestamp.astimezone(timezone.utc) - parse_timestamp(self.connector_run_started_timestamp)).total_seconds()),
                )
            except ConnectorHealthError:
                state = "broken"
                reasons.append("run_started_invalid")
            else:
                if run_age > stale_after_seconds:
                    state = "broken"
                    reasons.append("run_interrupted")
                elif state == "healthy":
                    state = "running"
                    reasons.append("run_in_progress")

        lag_seconds: int | None = poll_lag_seconds
        if (
            self.source_last_event_timestamp
            and self.source_event_identity
            and source_identity == self.source_event_identity
        ):
            try:
                lag_seconds = max(
                    0,
                    int(
                        (
                            timestamp.astimezone(timezone.utc)
                            - parse_timestamp(self.source_last_event_timestamp)
                        ).total_seconds()
                    ),
                )
            except ConnectorHealthError:
                state = "broken"
                reasons.append("last_event_invalid")
        elif source_modified_timestamp:
            try:
                lag_seconds = max(
                    0,
                    int((timestamp.astimezone(timezone.utc) - parse_timestamp(source_modified_timestamp)).total_seconds()),
                )
            except ConnectorHealthError:
                state = "broken"
                reasons.append("source_modified_invalid")
        if stale_after_seconds > 0 and lag_seconds is not None and lag_seconds > stale_after_seconds:
            if state != "broken":
                state = "stale"
            reasons.append("stale")

        if state != "broken":
            if self.source_has_more and state == "healthy":
                state = "degraded"
                reasons.append("backlog_pending")
            if current_backlog > 0:
                if state == "healthy":
                    state = "degraded"
                reasons.append("backlog_pending")
            if self.last_batch_rejected > 0:
                if state == "healthy":
                    state = "degraded"
                reasons.append("schema_errors")
            if self.last_batch_duplicates > 0:
                if state == "healthy":
                    state = "degraded"
                reasons.append("duplicates")

        mapping = self.to_mapping()
        mapping.update(
            {
                "connector_state": state,
                "connector_reasons": sorted(set(reasons)),
                "source_lag_seconds": lag_seconds,
                "connector_poll_lag_seconds": poll_lag_seconds,
                "source_present": source_state == "present",
                "source_last_modified_timestamp": source_modified_timestamp,
                "source_last_event_timestamp": self.source_last_event_timestamp,
                "source_size_bytes": current_size,
                "source_backlog_bytes": current_backlog,
            }
        )
        return mapping

    @classmethod
    def from_mapping(
        cls,
        value: Mapping[str, Any],
        *,
        source_type: str,
        tenant_id: str,
        source_id: str,
        source_path: str,
        dead_letter_path: str,
    ) -> "ConnectorHealth":
        if value.get("schema_version") != HEALTH_SCHEMA_VERSION:
            raise ConnectorHealthError("connector health schema version is invalid")
        expected = {
            "source_type": source_type,
            "tenant_id": tenant_id,
            "source_id": source_id,
            "source_path": source_path,
            "dead_letter_path": dead_letter_path,
        }
        for key, expected_value in expected.items():
            if value.get(key) != expected_value:
                raise ConnectorHealthError(f"connector health field {key} does not match")
        return cls(
            **expected,
            source_transport=_optional_text(value, "source_transport") or "jsonl",
            connector_enabled=_optional_boolean(value, "connector_enabled", True),
            connector_last_attempt_timestamp=_text(value, "connector_last_attempt_timestamp"),
            connector_run_started_timestamp=_optional_text(value, "connector_run_started_timestamp"),
            connector_run_finished_timestamp=_optional_text(value, "connector_run_finished_timestamp"),
            source_last_success_timestamp=_text(value, "source_last_success_timestamp"),
            source_last_event_timestamp=_optional_text(value, "source_last_event_timestamp"),
            source_event_identity=_optional_text(value, "source_event_identity"),
            source_has_more=_optional_boolean(value, "source_has_more", False),
            connector_last_failure_timestamp=_text(value, "connector_last_failure_timestamp"),
            connector_last_error_code=_text(value, "connector_last_error_code"),
            connector_last_error_message=_text(value, "connector_last_error_message"),
            connector_consecutive_failures=_integer(value, "connector_consecutive_failures"),
            cursor_identity=_text(value, "cursor_identity"),
            cursor_offset=_integer(value, "cursor_offset"),
            source_size_bytes=_optional_integer(value, "source_size_bytes"),
            source_backlog_bytes=_integer(value, "source_backlog_bytes"),
            source_events_total=_integer(value, "source_events_total"),
            source_accepted_total=_integer(value, "source_accepted_total"),
            source_duplicate_total=_integer(value, "source_duplicate_total"),
            source_rejected_total=_integer(value, "source_rejected_total"),
            source_dropped_total=_integer(value, "source_dropped_total"),
            source_schema_errors_total=_integer(value, "source_schema_errors_total"),
            source_json_errors_total=_integer(value, "source_json_errors_total"),
            last_batch_records=_integer(value, "last_batch_records"),
            last_batch_duplicates=_integer(value, "last_batch_duplicates"),
            last_batch_rejected=_integer(value, "last_batch_rejected"),
            last_batch_schema_errors=_integer(value, "last_batch_schema_errors"),
            last_batch_json_errors=_integer(value, "last_batch_json_errors"),
        )

    @classmethod
    def from_state_value(
        cls,
        raw: str,
        *,
        source_type: str,
        tenant_id: str,
        source_id: str,
        source_path: str,
        dead_letter_path: str,
    ) -> "ConnectorHealth":
        try:
            value = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ConnectorHealthError("connector health state is not valid JSON") from exc
        if not isinstance(value, dict):
            raise ConnectorHealthError("connector health state must be an object")
        return cls.from_mapping(
            value,
            source_type=source_type,
            tenant_id=tenant_id,
            source_id=source_id,
            source_path=source_path,
            dead_letter_path=dead_letter_path,
        )


def _text(value: Mapping[str, Any], key: str) -> str:
    item = value.get(key)
    if not isinstance(item, str) or len(item) > 1024:
        raise ConnectorHealthError(f"connector health field {key} is invalid")
    return item


def _optional_text(value: Mapping[str, Any], key: str) -> str:
    item = value.get(key, "")
    if not isinstance(item, str) or len(item) > 1024:
        raise ConnectorHealthError(f"connector health field {key} is invalid")
    return item


def _integer(value: Mapping[str, Any], key: str) -> int:
    item = value.get(key)
    if isinstance(item, bool) or not isinstance(item, int) or item < 0:
        raise ConnectorHealthError(f"connector health field {key} is invalid")
    return item


def _optional_integer(value: Mapping[str, Any], key: str) -> int | None:
    item = value.get(key)
    if item is None:
        return None
    if isinstance(item, bool) or not isinstance(item, int) or item < 0:
        raise ConnectorHealthError(f"connector health field {key} is invalid")
    return item


def _optional_boolean(value: Mapping[str, Any], key: str, default: bool) -> bool:
    item = value.get(key, default)
    if not isinstance(item, bool):
        raise ConnectorHealthError(f"connector health field {key} is invalid")
    return item


def _required_status_text(value: Mapping[str, Any], key: str) -> str:
    item = value.get(key)
    if not isinstance(item, str) or not item:
        raise ConnectorHealthError(f"connector health field {key} is required")
    return item


def _source_snapshot(path: Path) -> tuple[str, str, int | None, str]:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return "missing", "", None, ""
    except OSError:
        return "unreadable", "", None, ""
    attributes = getattr(info, "st_file_attributes", 0)
    if stat.S_ISLNK(info.st_mode) or attributes & 0x400:
        return "unreadable", "", None, ""
    if not stat.S_ISREG(info.st_mode):
        return "unreadable", "", None, ""
    modified = utc_timestamp(datetime.fromtimestamp(info.st_mtime, timezone.utc))
    return "present", f"{info.st_dev}:{info.st_ino}", info.st_size, modified


__all__ = [
    "Clock",
    "ConnectorHealth",
    "ConnectorHealthError",
    "HEALTH_KEY_PREFIX",
    "HEALTH_SCHEMA_VERSION",
    "connector_health_report",
    "health_key",
    "parse_timestamp",
    "utc_now",
    "utc_timestamp",
]
