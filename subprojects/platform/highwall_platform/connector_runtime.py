"""Strict connector manifests and bounded multi-source runtime supervision."""

from __future__ import annotations

import hashlib
import logging
import re
import stat
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from .canonical_connector import (
    CanonicalConnectorError,
    CanonicalJsonlConnector,
    ConnectorResult,
)
from .connector_health import (
    Clock,
    ConnectorHealth,
    ConnectorHealthError,
    health_key,
    utc_now,
    utc_timestamp,
)
from .jsonutil import JsonValidationError, loads_strict, validate_json_value
from .state import SQLiteStateStore, StateStoreError
from .storage import EventSink, StorageError

MANIFEST_SCHEMA_VERSION = "highwall.connector-manifest.v1"
RUN_REPORT_SCHEMA_VERSION = "highwall.connector-run.v1"
_MAX_MANIFEST_BYTES = 1024 * 1024
_MAX_CONNECTORS = 256
_HEALTH_STATES = {"healthy", "running", "degraded", "stale", "broken", "disabled"}
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_FILE_ATTRIBUTE_REPARSE_POINT = 0x400
_LOG = logging.getLogger(__name__)


class ConnectorManifestError(ValueError):
    """Raised when a connector manifest is invalid or unsafe."""


class ConnectorRuntimeLease:
    """Exclusive runtime ownership for one connector manifest."""

    def __init__(
        self,
        state_store: SQLiteStateStore,
        manifest: ConnectorManifest,
        *,
        owner: str,
        ttl_seconds: int = 120,
    ) -> None:
        digest = hashlib.sha256(str(manifest.path).encode("utf-8")).hexdigest()[:24]
        self.state_store = state_store
        self.name = f"connector-runtime:{digest}"
        self.owner = owner
        self.ttl_seconds = ttl_seconds
        self._held = False

    def acquire(self) -> bool:
        self._held = self.state_store.acquire_lease(
            self.name,
            self.owner,
            ttl_seconds=self.ttl_seconds,
        )
        return self._held

    def renew(self) -> None:
        if not self._held or not self.state_store.renew_lease(
            self.name,
            self.owner,
            ttl_seconds=self.ttl_seconds,
        ):
            self._held = False
            raise ConnectorManifestError("connector runtime lease was lost")

    def release(self) -> None:
        if self._held:
            self.state_store.release_lease(self.name, self.owner)
            self._held = False


@dataclass(frozen=True)
class ConnectorSpec:
    connector_id: str
    source_type: str
    tenant_id: str
    source_id: str
    source_path: Path
    dead_letter_path: Path
    start_at: str
    enabled: bool
    batch_size: int
    max_bytes_per_poll: int
    max_line_bytes: int
    poll_interval_seconds: float


@dataclass(frozen=True)
class ConnectorManifest:
    path: Path
    connectors: tuple[ConnectorSpec, ...]
    startup_jitter_seconds: float = 0.0


@dataclass(frozen=True)
class ConnectorRunEntry:
    spec: ConnectorSpec
    execution_status: str
    health_state: str
    result: ConnectorResult | None = None
    error_code: str = ""
    error_message: str = ""
    health: Mapping[str, object] | None = None

    def to_mapping(self, *, include_health: bool = True) -> dict[str, object]:
        result = self.result
        health = self.health or {}
        mapping: dict[str, object] = {
            "connector_id": self.spec.connector_id,
            "source_type": self.spec.source_type,
            "tenant_id": self.spec.tenant_id,
            "source_id": self.spec.source_id,
            "execution_status": self.execution_status,
            "state": self.health_state,
            "records": result.records if result is not None else 0,
            "accepted": result.accepted if result is not None else 0,
            "duplicates": result.duplicates if result is not None else 0,
            "dead_letters": result.dead_letters if result is not None else 0,
            "bytes_read": result.bytes_read if result is not None else 0,
            "backlog_bytes": result.backlog_bytes if result is not None else 0,
            "error_code": self.error_code,
            "error_message": self.error_message,
        }
        if include_health:
            mapping["health"] = dict(health)
        return mapping


@dataclass(frozen=True)
class ConnectorRunReport:
    started_at: str
    finished_at: str
    entries: tuple[ConnectorRunEntry, ...]

    @property
    def status(self) -> str:
        if any(entry.execution_status == "failed" for entry in self.entries):
            return "failed"
        for state in ("broken", "stale", "running", "degraded"):
            if any(entry.health_state == state for entry in self.entries):
                return state
        if any(entry.health_state == "healthy" for entry in self.entries):
            return "healthy"
        return "disabled"

    def to_mapping(self, *, include_health: bool = True) -> dict[str, object]:
        execution_counts = {"ok": 0, "failed": 0, "disabled": 0}
        health_counts = {
            "healthy": 0,
            "running": 0,
            "degraded": 0,
            "stale": 0,
            "broken": 0,
            "disabled": 0,
        }
        for entry in self.entries:
            execution_counts[entry.execution_status] = execution_counts.get(entry.execution_status, 0) + 1
            health_counts[entry.health_state] = health_counts.get(entry.health_state, 0) + 1
        return {
            "schema_version": RUN_REPORT_SCHEMA_VERSION,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "status": self.status,
            "counts": {
                "execution": execution_counts,
                "health": health_counts,
            },
            "connectors": [
                entry.to_mapping(include_health=include_health)
                for entry in self.entries
            ],
        }


def load_connector_manifest(path: str | Path) -> ConnectorManifest:
    candidate = Path(path).expanduser()
    _check_regular_manifest(candidate)
    try:
        size = candidate.stat().st_size
    except OSError as exc:
        raise ConnectorManifestError("connector manifest cannot be inspected") from exc
    if not 0 < size <= _MAX_MANIFEST_BYTES:
        raise ConnectorManifestError("connector manifest must be between 1 byte and 1 MiB")
    try:
        raw = candidate.read_bytes()
    except OSError as exc:
        raise ConnectorManifestError("connector manifest cannot be read") from exc
    try:
        value = loads_strict(raw)
    except JsonValidationError as exc:
        raise ConnectorManifestError("connector manifest is not valid JSON") from exc
    if not isinstance(value, dict):
        raise ConnectorManifestError("connector manifest must be a JSON object")
    _require_keys(
        value,
        required={"schema_version", "connectors"},
        optional={"startup_jitter_seconds"},
    )
    if value.get("schema_version") != MANIFEST_SCHEMA_VERSION:
        raise ConnectorManifestError("connector manifest schema_version is unsupported")
    connectors = value.get("connectors")
    if not isinstance(connectors, list) or not 1 <= len(connectors) <= _MAX_CONNECTORS:
        raise ConnectorManifestError(f"connectors must contain 1-{_MAX_CONNECTORS} items")

    manifest_path = candidate.resolve(strict=True)
    specs: list[ConnectorSpec] = []
    connector_ids: set[str] = set()
    targets: set[tuple[str, str, str, str]] = set()
    for index, item in enumerate(connectors):
        if not isinstance(item, dict):
            raise ConnectorManifestError(f"connectors[{index}] must be an object")
        try:
            spec = _parse_spec(item, manifest_path.parent, index)
        except ConnectorManifestError as exc:
            raise ConnectorManifestError(f"connectors[{index}]: {exc}") from exc
        if spec.connector_id in connector_ids:
            raise ConnectorManifestError(f"duplicate connector_id: {spec.connector_id}")
        target = (spec.source_type, spec.tenant_id, spec.source_id, str(spec.source_path))
        if target in targets:
            raise ConnectorManifestError(f"duplicate connector target: {spec.connector_id}")
        connector_ids.add(spec.connector_id)
        targets.add(target)
        specs.append(spec)
    startup_jitter = _number(
        value.get("startup_jitter_seconds", 0.0),
        "startup_jitter_seconds",
        0.0,
        300.0,
    )
    return ConnectorManifest(
        path=manifest_path,
        connectors=tuple(specs),
        startup_jitter_seconds=startup_jitter,
    )


class ConnectorSupervisor:
    """Run manifest connectors sequentially with isolated failure and backoff."""

    def __init__(
        self,
        manifest: ConnectorManifest,
        *,
        state_store: SQLiteStateStore,
        event_store: EventSink,
        clock: Clock | None = None,
        monotonic: Callable[[], float] | None = None,
        sleep: Callable[[float], None] | None = None,
    ) -> None:
        self.manifest = manifest
        self.state_store = state_store
        self.event_store = event_store
        self._clock = clock or utc_now
        self._monotonic = monotonic or time.monotonic
        self._sleep = sleep or time.sleep
        self._connectors = {
            spec.connector_id: CanonicalJsonlConnector(
                spec.source_path,
                source_type=spec.source_type,
                tenant_id=spec.tenant_id,
                source_id=spec.source_id,
                state_store=state_store,
                event_store=event_store,
                dead_letter_path=spec.dead_letter_path,
                start_at=spec.start_at,
                max_bytes_per_poll=spec.max_bytes_per_poll,
                max_line_bytes=spec.max_line_bytes,
                clock=self._clock,
            )
            for spec in manifest.connectors
            if spec.enabled
        }
        started = self._monotonic()
        self._next_due: dict[str, float] = {}
        self._failures: dict[str, int] = {}
        for spec in manifest.connectors:
            stored = self._stored_health(spec)
            if not spec.enabled:
                disabled = stored.set_enabled(enabled=False)
                state_store.set(self._health_key(spec), disabled.to_state_value())
                continue
            failures = stored.connector_consecutive_failures
            self._failures[spec.connector_id] = failures
            jitter = _startup_jitter(spec.connector_id, manifest.startup_jitter_seconds)
            delay = jitter
            if failures > 0:
                delay = max(delay, min(300.0, spec.poll_interval_seconds * (2 ** min(failures, 8))))
            self._next_due[spec.connector_id] = started + delay

    def run_all_once(self) -> ConnectorRunReport:
        return self._run_specs(self.manifest.connectors, schedule=False)

    def run_due(self) -> ConnectorRunReport:
        now = self._monotonic()
        due = tuple(
            spec
            for spec in self.manifest.connectors
            if spec.enabled and self._next_due.get(spec.connector_id, now) <= now
        )
        return self._run_specs(due, schedule=True)

    def run_forever(
        self,
        *,
        stop_requested: Callable[[], bool] | None = None,
        on_report: Callable[[ConnectorRunReport], None] | None = None,
        on_tick: Callable[[], None] | None = None,
    ) -> None:
        if not self._connectors:
            raise ConnectorManifestError("manifest contains no enabled connectors")
        while stop_requested is None or not stop_requested():
            if on_tick is not None:
                on_tick()
            report = self.run_due()
            if report.entries and on_report is not None:
                on_report(report)
            wait_seconds = self.seconds_until_due()
            if wait_seconds is None:
                raise ConnectorManifestError("connector schedule became unavailable")
            self._sleep(max(0.05, min(wait_seconds, 1.0)))

    def seconds_until_due(self) -> float | None:
        if not self._next_due:
            return None
        now = self._monotonic()
        return max(0.0, min(self._next_due.values()) - now)

    def _run_specs(
        self,
        specs: Sequence[ConnectorSpec],
        *,
        schedule: bool,
    ) -> ConnectorRunReport:
        started = utc_timestamp(self._clock())
        entries: list[ConnectorRunEntry] = []
        for spec in specs:
            if not spec.enabled:
                entries.append(
                    ConnectorRunEntry(
                        spec=spec,
                        execution_status="disabled",
                        health_state="disabled",
                    )
                )
                continue
            entry = self._run_one(spec)
            entries.append(entry)
            if schedule:
                self._schedule_next(spec, entry)
        return ConnectorRunReport(
            started_at=started,
            finished_at=utc_timestamp(self._clock()),
            entries=tuple(entries),
        )

    def _run_one(self, spec: ConnectorSpec) -> ConnectorRunEntry:
        connector = self._connectors[spec.connector_id]
        try:
            result = connector.run_once(spec.batch_size)
        except (CanonicalConnectorError, StateStoreError, StorageError, OSError, ValueError) as exc:
            health = self._safe_health(connector)
            return ConnectorRunEntry(
                spec=spec,
                execution_status="failed",
                health_state=str(health.get("connector_state", "broken")),
                error_code=getattr(exc, "code", "connector_run_failed"),
                error_message=str(exc)[:512],
                health=health,
            )
        try:
            health = connector.health()
        except (CanonicalConnectorError, ConnectorHealthError, StateStoreError, ValueError) as exc:
            return ConnectorRunEntry(
                spec=spec,
                execution_status="failed",
                health_state="broken",
                result=result,
                error_code="health_read_failed",
                error_message=str(exc)[:512],
            )
        health_state = str(health.get("connector_state", "broken"))
        if health_state not in _HEALTH_STATES:
            return ConnectorRunEntry(
                spec=spec,
                execution_status="failed",
                health_state="broken",
                result=result,
                error_code="health_state_invalid",
                error_message="connector health returned an unsupported state",
                health=health,
            )
        return ConnectorRunEntry(
            spec=spec,
            execution_status="ok",
            health_state=health_state,
            result=result,
            health=health,
        )

    def _safe_health(self, connector: CanonicalJsonlConnector) -> dict[str, object]:
        try:
            return connector.health()
        except (CanonicalConnectorError, StateStoreError, ValueError) as exc:
            _LOG.warning("connector health could not be read after failure: %s", exc)
            return {
                "connector_state": "broken",
                "connector_reasons": ["health_read_failed"],
            }

    def _stored_health(self, spec: ConnectorSpec) -> ConnectorHealth:
        raw = self.state_store.get(self._health_key(spec))
        if raw is None:
            return ConnectorHealth(
                source_type=spec.source_type,
                tenant_id=spec.tenant_id,
                source_id=spec.source_id,
                source_path=str(spec.source_path),
                dead_letter_path=str(spec.dead_letter_path),
            )
        try:
            return ConnectorHealth.from_state_value(
                raw,
                source_type=spec.source_type,
                tenant_id=spec.tenant_id,
                source_id=spec.source_id,
                source_path=str(spec.source_path),
                dead_letter_path=str(spec.dead_letter_path),
            )
        except ConnectorHealthError:
            return ConnectorHealth(
                source_type=spec.source_type,
                tenant_id=spec.tenant_id,
                source_id=spec.source_id,
                source_path=str(spec.source_path),
                dead_letter_path=str(spec.dead_letter_path),
            )

    def _health_key(self, spec: ConnectorSpec) -> str:
        return health_key(
            source_type=spec.source_type,
            tenant_id=spec.tenant_id,
            source_id=spec.source_id,
            source_path=str(spec.source_path),
        )

    def _schedule_next(self, spec: ConnectorSpec, entry: ConnectorRunEntry) -> None:
        connector_id = spec.connector_id
        if entry.execution_status == "failed" or entry.health_state == "broken":
            failures = self._failures.get(connector_id, 0) + 1
            self._failures[connector_id] = failures
            delay = min(300.0, spec.poll_interval_seconds * (2 ** min(failures, 8)))
        else:
            self._failures[connector_id] = 0
            delay = spec.poll_interval_seconds
        self._next_due[connector_id] = self._monotonic() + delay


def _startup_jitter(connector_id: str, maximum_seconds: float) -> float:
    if maximum_seconds <= 0:
        return 0.0
    value = int(hashlib.sha256(connector_id.encode("utf-8")).hexdigest()[:8], 16)
    return (value % int(maximum_seconds * 1000 + 1)) / 1000.0


def _parse_spec(value: Mapping[str, Any], base_directory: Path, index: int) -> ConnectorSpec:
    try:
        validate_json_value(value, field=f"connectors[{index}]", max_depth=2, max_items=32, max_string=4096)
    except JsonValidationError as exc:
        raise ConnectorManifestError(str(exc)) from exc
    _require_keys(
        value,
        required={"connector_id", "source_type", "tenant_id", "source_id", "input"},
        optional={
            "dead_letter",
            "start_at",
            "enabled",
            "batch_size",
            "max_bytes_per_poll",
            "max_line_bytes",
            "poll_interval_seconds",
        },
    )
    connector_id = _safe_identifier(value.get("connector_id"), "connector_id")
    source_type = _choice(
        value.get("source_type"),
        {"agent", "idp", "edr", "network", "cloud"},
        "source_type",
    )
    tenant_id = _safe_identifier(value.get("tenant_id"), "tenant_id")
    source_id = _safe_identifier(value.get("source_id"), "source_id")
    source_path = _resolve_data_path(value.get("input"), base_directory, "input")
    dead_letter_value = value.get("dead_letter")
    dead_letter_path = (
        _resolve_data_path(dead_letter_value, base_directory, "dead_letter")
        if dead_letter_value is not None
        else source_path.with_name(source_path.name + ".dlq")
    )
    if source_path == dead_letter_path:
        raise ConnectorManifestError("input and dead_letter must be different paths")
    cursor_key = f"canonical-source:{source_type}:{source_id}:{tenant_id}:{source_path}"
    status_key = health_key(
        source_type=source_type,
        tenant_id=tenant_id,
        source_id=source_id,
        source_path=str(source_path),
    )
    if len(cursor_key) > 512 or len(status_key) > 512:
        raise ConnectorManifestError("resolved source path and identifiers exceed state key limits")
    start_at = _choice(value.get("start_at", "end"), {"end", "beginning"}, "start_at")
    enabled = _boolean(value.get("enabled", True), "enabled")
    batch_size = _integer(value.get("batch_size", 1000), "batch_size", 1, 10000)
    max_bytes = _integer(
        value.get("max_bytes_per_poll", 1024 * 1024),
        "max_bytes_per_poll",
        1024,
        64 * 1024 * 1024,
    )
    max_line = _integer(
        value.get("max_line_bytes", 256 * 1024),
        "max_line_bytes",
        1024,
        4 * 1024 * 1024,
    )
    if max_line > max_bytes:
        raise ConnectorManifestError("max_line_bytes must not exceed max_bytes_per_poll")
    poll_interval = _number(
        value.get("poll_interval_seconds", 5.0),
        "poll_interval_seconds",
        0.5,
        3600.0,
    )
    return ConnectorSpec(
        connector_id=connector_id,
        source_type=source_type,
        tenant_id=tenant_id,
        source_id=source_id,
        source_path=source_path,
        dead_letter_path=dead_letter_path,
        start_at=start_at,
        enabled=enabled,
        batch_size=batch_size,
        max_bytes_per_poll=max_bytes,
        max_line_bytes=max_line,
        poll_interval_seconds=poll_interval,
    )


def _resolve_data_path(value: Any, base_directory: Path, field: str) -> Path:
    if not isinstance(value, str) or not value or len(value) > 4096:
        raise ConnectorManifestError(f"{field} must be a non-empty path string")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise ConnectorManifestError(f"{field} contains control characters")
    path = Path(value).expanduser()
    if not path.is_absolute():
        path = base_directory / path
    resolved = path.resolve(strict=False)
    if len(str(resolved)) > 4096:
        raise ConnectorManifestError(f"{field} resolved path is too long")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in str(resolved)):
        raise ConnectorManifestError(f"{field} resolved path contains control characters")
    return resolved


def _check_regular_manifest(path: Path) -> None:
    try:
        info = path.lstat()
    except FileNotFoundError as exc:
        raise ConnectorManifestError("connector manifest does not exist") from exc
    except OSError as exc:
        raise ConnectorManifestError("connector manifest cannot be inspected") from exc
    attributes = getattr(info, "st_file_attributes", 0)
    if stat.S_ISLNK(info.st_mode) or attributes & _FILE_ATTRIBUTE_REPARSE_POINT:
        raise ConnectorManifestError("connector manifest must not be a symlink or reparse point")
    if not stat.S_ISREG(info.st_mode):
        raise ConnectorManifestError("connector manifest must be a regular file")


def _require_keys(
    value: Mapping[str, Any],
    *,
    required: set[str],
    optional: set[str] | None = None,
) -> None:
    allowed = required | (optional or set())
    unknown = set(value) - allowed
    if unknown:
        raise ConnectorManifestError("connector manifest contains unknown fields")
    missing = required - set(value)
    if missing:
        raise ConnectorManifestError("connector manifest is missing required fields")


def _safe_identifier(value: Any, field: str) -> str:
    if not isinstance(value, str) or not _SAFE_ID_RE.fullmatch(value):
        raise ConnectorManifestError(f"{field} is invalid")
    return value


def _choice(value: Any, allowed: set[str], field: str) -> str:
    if not isinstance(value, str) or value not in allowed:
        raise ConnectorManifestError(f"{field} is invalid")
    return value


def _boolean(value: Any, field: str) -> bool:
    if not isinstance(value, bool):
        raise ConnectorManifestError(f"{field} must be a boolean")
    return value


def _integer(value: Any, field: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise ConnectorManifestError(f"{field} must be between {minimum} and {maximum}")
    return value


def _number(value: Any, field: str, minimum: float, maximum: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not minimum <= value <= maximum:
        raise ConnectorManifestError(f"{field} must be between {minimum} and {maximum}")
    return float(value)


__all__ = [
    "ConnectorManifest",
    "ConnectorManifestError",
    "ConnectorRunEntry",
    "ConnectorRunReport",
    "ConnectorRuntimeLease",
    "ConnectorSpec",
    "ConnectorSupervisor",
    "MANIFEST_SCHEMA_VERSION",
    "RUN_REPORT_SCHEMA_VERSION",
    "load_connector_manifest",
]
