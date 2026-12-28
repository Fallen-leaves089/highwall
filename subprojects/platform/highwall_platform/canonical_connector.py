"""Restart-safe local JSONL connector for canonical source adapters."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import stat
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Sequence

from .connector_health import (
    Clock,
    ConnectorHealth,
    ConnectorHealthError,
    health_key,
    utc_now,
    utc_timestamp,
)
from .event import EventEnvelope
from .jsonutil import JsonValidationError, loads_strict
from .source_adapters import (
    SourceAdapterError,
    normalize_agent_event,
    normalize_cloud_event,
    normalize_edr_event,
    normalize_idp_event,
    normalize_network_event,
)
from .state import SQLiteStateStore, StateStoreError
from .storage import EventSink, StorageError

_FILE_ATTRIBUTE_REPARSE_POINT = 0x400
_DEFAULT_MAX_LINE_BYTES = 256 * 1024
_LOG = logging.getLogger(__name__)


class CanonicalConnectorError(RuntimeError):
    """Raised when canonical source ingestion cannot complete safely."""

    def __init__(self, message: str, *, code: str = "connector_error") -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class CanonicalRecord:
    record: dict[str, Any]
    source_file: Path
    line_number: int


@dataclass(frozen=True)
class DeadLetter:
    source_file: Path
    line_number: int
    error: str
    kind: str
    raw_sha256: str
    raw_length: int


@dataclass(frozen=True)
class CursorUpdate:
    key: str
    identity: str
    offset: int

    def to_state_value(self) -> str:
        return json.dumps(
            {"identity": self.identity, "offset": self.offset},
            ensure_ascii=True,
            separators=(",", ":"),
        )


@dataclass(frozen=True)
class ConnectorBatch:
    records: tuple[CanonicalRecord, ...]
    dead_letters: tuple[DeadLetter, ...]
    updates: tuple[CursorUpdate, ...]
    bytes_read: int
    cursor_identity: str
    cursor_offset: int
    source_size_bytes: int | None


@dataclass(frozen=True)
class ConnectorResult:
    records: int
    accepted: int
    duplicates: int
    dead_letters: int
    bytes_read: int
    source_present: bool
    backlog_bytes: int


class CanonicalJsonlConnector:
    """Read one canonical source file with a durable file/offset cursor.

    The connector intentionally accepts one source type per instance. Vendor
    connectors should write canonical records to the file and let this class
    handle normalization, idempotency, cursor recovery and dead letters.
    """

    _ADAPTERS = {
        "agent": normalize_agent_event,
        "idp": normalize_idp_event,
        "edr": normalize_edr_event,
        "network": normalize_network_event,
        "cloud": normalize_cloud_event,
    }

    def __init__(
        self,
        source_path: str | Path,
        *,
        source_type: str,
        tenant_id: str,
        source_id: str,
        state_store: SQLiteStateStore,
        event_store: EventSink,
        dead_letter_path: str | Path | None = None,
        start_at: str = "end",
        max_bytes_per_poll: int = 1024 * 1024,
        max_line_bytes: int = _DEFAULT_MAX_LINE_BYTES,
        clock: Clock | None = None,
    ) -> None:
        if source_type not in self._ADAPTERS:
            raise CanonicalConnectorError(
                "source_type must be agent, idp, edr, network or cloud"
            )
        if not tenant_id or len(tenant_id) > 128 or not source_id or len(source_id) > 128:
            raise CanonicalConnectorError("tenant_id and source_id are required and bounded")
        if start_at not in {"end", "beginning"}:
            raise CanonicalConnectorError("start_at must be end or beginning")
        if not 1024 <= max_bytes_per_poll <= 64 * 1024 * 1024:
            raise CanonicalConnectorError("max_bytes_per_poll must be between 1 KiB and 64 MiB")
        if not 1024 <= max_line_bytes <= 4 * 1024 * 1024 or max_line_bytes > max_bytes_per_poll:
            raise CanonicalConnectorError("max_line_bytes must be between 1 KiB and max_bytes_per_poll")
        self.path = Path(source_path).expanduser().resolve()
        self.source_type = source_type
        self.tenant_id = tenant_id
        self.source_id = source_id
        self.state_store = state_store
        self.event_store = event_store
        self.dead_letter_path = (
            Path(dead_letter_path).expanduser().resolve()
            if dead_letter_path is not None
            else self.path.with_name(self.path.name + ".dlq")
        )
        self.start_at = start_at
        self.max_bytes_per_poll = max_bytes_per_poll
        self.max_line_bytes = max_line_bytes
        self._adapter = self._ADAPTERS[source_type]
        self._clock = clock or utc_now

    def run_once(self, max_records: int = 1000) -> ConnectorResult:
        if not 1 <= max_records <= 10000:
            raise CanonicalConnectorError("max_records must be between 1 and 10000")
        attempted_at = self._now()
        self._record_started(attempted_at)
        try:
            batch = self._read_batch(max_records)
        except CanonicalConnectorError as exc:
            self._record_failure(exc.code, str(exc), timestamp=attempted_at)
            raise
        if batch.source_size_bytes is None:
            self._record_failure("source_missing", "source file is missing", timestamp=attempted_at)
            return ConnectorResult(
                records=0,
                accepted=0,
                duplicates=0,
                dead_letters=0,
                bytes_read=0,
                source_present=False,
                backlog_bytes=0,
            )
        source_size_bytes = batch.source_size_bytes
        events: list[EventEnvelope] = []
        for item in batch.records:
            try:
                events.append(
                    self._adapter(
                        item.record,
                        tenant_id=self.tenant_id,
                        source_id=self.source_id,
                    )
                )
            except SourceAdapterError as exc:
                batch = _with_dead_letter(batch, _dead_letter(item, str(exc)))
        accepted = 0
        duplicates = 0
        if events:
            try:
                accepted, duplicates = self.event_store.put_many(events)
            except StorageError as exc:
                error = CanonicalConnectorError(
                    "event store write failed; cursor was not advanced",
                    code="event_store_write_failed",
                )
                self._record_failure(
                    error.code,
                    str(error),
                    timestamp=attempted_at,
                    source_size_bytes=batch.source_size_bytes,
                )
                raise error from exc
        if batch.dead_letters:
            try:
                self._append_dead_letters(batch.dead_letters)
            except CanonicalConnectorError as exc:
                self._record_failure(
                    exc.code,
                    str(exc),
                    timestamp=attempted_at,
                    source_size_bytes=batch.source_size_bytes,
                )
                raise
        schema_errors = sum(1 for item in batch.dead_letters if item.kind == "schema")
        json_errors = sum(1 for item in batch.dead_letters if item.kind == "json")
        source_records = len(batch.records) + json_errors
        event_timestamp = max((event.observed_at for event in events), default="")
        backlog_bytes = max(0, (batch.source_size_bytes or 0) - batch.cursor_offset)
        health = self._load_health().record_success(
            timestamp=attempted_at,
            cursor_identity=batch.cursor_identity,
            cursor_offset=batch.cursor_offset,
            source_size_bytes=source_size_bytes,
            records=source_records,
            accepted=accepted,
            duplicates=duplicates,
            schema_errors=schema_errors,
            json_errors=json_errors,
            event_timestamp=event_timestamp,
            event_identity=batch.cursor_identity,
        )
        updates = {update.key: update.to_state_value() for update in batch.updates}
        updates[self._health_key()] = health.to_state_value()
        try:
            self.state_store.set_many(updates)
        except StateStoreError as exc:
            raise CanonicalConnectorError(
                "cursor and health state write failed; records will be retried",
                code="state_write_failed",
            ) from exc
        return ConnectorResult(
            records=source_records,
            accepted=accepted,
            duplicates=duplicates,
            dead_letters=len(batch.dead_letters),
            bytes_read=batch.bytes_read,
            source_present=True,
            backlog_bytes=backlog_bytes,
        )

    def health(self, *, stale_after_seconds: int = 300) -> dict[str, object]:
        if not 1 <= stale_after_seconds <= 86400 * 30:
            raise CanonicalConnectorError("stale_after_seconds must be between 1 and 2592000")
        source_state, source_identity, source_size, source_modified = self._source_status()
        return self._load_health().present(
            timestamp=self._now(),
            stale_after_seconds=stale_after_seconds,
            source_state=source_state,
            source_identity=source_identity,
            source_size_bytes=source_size,
            source_modified_timestamp=source_modified,
        )

    def run_forever(
        self,
        *,
        max_records: int = 1000,
        poll_interval_seconds: float = 5.0,
        stop_requested: Callable[[], bool] | None = None,
        on_result: Callable[[ConnectorResult], None] | None = None,
    ) -> None:
        if not 0.5 <= poll_interval_seconds <= 3600:
            raise CanonicalConnectorError("poll_interval_seconds must be between 0.5 and 3600")
        import time

        while stop_requested is None or not stop_requested():
            result = self.run_once(max_records)
            if on_result is not None:
                on_result(result)
            time.sleep(poll_interval_seconds)

    def _read_batch(self, max_records: int) -> ConnectorBatch:
        info = self._inspect_file()
        if info is None:
            return ConnectorBatch((), (), (), 0, "", 0, None)
        identity = f"{info.st_dev}:{info.st_ino}"
        key = self._cursor_key()
        offset, initialized = self._load_offset(key, identity=identity, size=info.st_size)
        if offset >= info.st_size:
            updates = () if initialized else (CursorUpdate(key=key, identity=identity, offset=offset),)
            return ConnectorBatch((), (), updates, 0, identity, offset, info.st_size)
        to_read = min(info.st_size - offset, self.max_bytes_per_poll)
        try:
            with self.path.open("rb") as handle:
                handle.seek(offset)
                data = handle.read(to_read)
        except OSError as exc:
            raise CanonicalConnectorError("source file cannot be read", code="source_unreadable") from exc
        if not data:
            return ConnectorBatch((), (), (), 0, identity, offset, info.st_size)
        newline = data.rfind(b"\n")
        if newline < 0:
            if len(data) >= self.max_line_bytes:
                raise CanonicalConnectorError(
                    "source record exceeds max_line_bytes",
                    code="record_too_large",
                )
            return ConnectorBatch((), (), (), len(data), identity, offset, info.st_size)
        complete = data[: newline + 1]
        records: list[CanonicalRecord] = []
        dead_letters: list[DeadLetter] = []
        consumed = 0
        line_number = self._line_number_at(offset)
        for line in complete.splitlines(keepends=True):
            if len(records) + len(dead_letters) >= max_records:
                break
            if len(line) > self.max_line_bytes:
                raise CanonicalConnectorError(
                    "source record exceeds max_line_bytes",
                    code="record_too_large",
                )
            consumed += len(line)
            line_number += 1
            if not line.strip():
                continue
            try:
                value = loads_strict(line)
                if not isinstance(value, dict):
                    raise JsonValidationError("record must be a JSON object")
                records.append(CanonicalRecord(value, self.path, line_number))
            except JsonValidationError as exc:
                dead_letters.append(_dead_letter_from_line(line, self.path, line_number, str(exc)))
        if consumed <= 0:
            return ConnectorBatch((), (), (), len(data), identity, offset, info.st_size)
        update = CursorUpdate(key=key, identity=identity, offset=offset + consumed)
        return ConnectorBatch(
            tuple(records),
            tuple(dead_letters),
            (update,),
            len(data),
            identity,
            offset + consumed,
            info.st_size,
        )

    def _append_dead_letters(self, entries: Sequence[DeadLetter]) -> None:
        if not entries:
            return
        parent = self.dead_letter_path.parent
        try:
            parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            self._check_regular_target(self.dead_letter_path)
            existing_ids = self._existing_dead_letter_ids()
            with self.dead_letter_path.open("a", encoding="utf-8", newline="\n") as handle:
                appended = 0
                for entry in entries:
                    dead_letter_id = _dead_letter_id(self.source_type, self.tenant_id, self.source_id, entry)
                    if dead_letter_id in existing_ids:
                        continue
                    handle.write(
                        json.dumps(
                            {
                                "dead_letter_id": dead_letter_id,
                                "source_type": self.source_type,
                                "tenant_id": self.tenant_id,
                                "source_id": self.source_id,
                                "source_file": str(entry.source_file),
                                "line_number": entry.line_number,
                                "error": entry.error[:256],
                                "raw_sha256": entry.raw_sha256,
                                "raw_length": entry.raw_length,
                            },
                            ensure_ascii=True,
                            separators=(",", ":"),
                        )
                        + "\n"
                    )
                    existing_ids.add(dead_letter_id)
                    appended += 1
                if appended:
                    handle.flush()
                    os.fsync(handle.fileno())
        except CanonicalConnectorError as exc:
            raise CanonicalConnectorError(
                "dead-letter write failed; cursor was not advanced",
                code="dead_letter_write_failed",
            ) from exc
        except OSError as exc:
            raise CanonicalConnectorError(
                "dead-letter write failed; cursor was not advanced",
                code="dead_letter_write_failed",
            ) from exc

    def _existing_dead_letter_ids(self) -> set[str]:
        if not self.dead_letter_path.exists():
            return set()
        result: set[str] = set()
        try:
            with self.dead_letter_path.open("r", encoding="utf-8") as handle:
                for line in handle:
                    if not line.strip():
                        continue
                    value = loads_strict(line)
                    if not isinstance(value, dict):
                        raise JsonValidationError("dead-letter record must be an object")
                    item = value.get("dead_letter_id")
                    if isinstance(item, str) and item.startswith("sha256:"):
                        result.add(item)
        except (OSError, JsonValidationError) as exc:
            raise CanonicalConnectorError(
                "existing dead-letter file is invalid; cursor was not advanced",
                code="dead_letter_invalid",
            ) from exc
        return result

    def _inspect_file(self) -> Any:
        try:
            info = self.path.lstat()
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise CanonicalConnectorError("source file cannot be inspected", code="source_unreadable") from exc
        self._check_regular_info(self.path, info)
        return info

    def _load_offset(self, key: str, *, identity: str, size: int) -> tuple[int, bool]:
        raw = self.state_store.get(key)
        if raw is None:
            return (size if self.start_at == "end" else 0), False
        try:
            value = loads_strict(raw)
        except JsonValidationError as exc:
            raise CanonicalConnectorError("source cursor is invalid", code="cursor_invalid") from exc
        if not isinstance(value, dict):
            raise CanonicalConnectorError("source cursor is not an object", code="cursor_invalid")
        saved_identity = value.get("identity")
        saved_offset = value.get("offset")
        if (
            not isinstance(saved_identity, str)
            or isinstance(saved_offset, bool)
            or not isinstance(saved_offset, int)
        ):
            raise CanonicalConnectorError("source cursor has invalid fields", code="cursor_invalid")
        if saved_identity != identity or saved_offset < 0 or saved_offset > size:
            return 0, False
        return saved_offset, True

    def _cursor_key(self) -> str:
        return f"canonical-source:{self.source_type}:{self.source_id}:{self.tenant_id}:{self.path}"

    def _health_key(self) -> str:
        return health_key(
            source_type=self.source_type,
            tenant_id=self.tenant_id,
            source_id=self.source_id,
            source_path=str(self.path),
        )

    def _new_health(self) -> ConnectorHealth:
        return ConnectorHealth(
            source_type=self.source_type,
            tenant_id=self.tenant_id,
            source_id=self.source_id,
            source_path=str(self.path),
            dead_letter_path=str(self.dead_letter_path),
        )

    def _load_health(self) -> ConnectorHealth:
        raw = self.state_store.get(self._health_key())
        if raw is None:
            return self._new_health()
        try:
            return ConnectorHealth.from_state_value(
                raw,
                source_type=self.source_type,
                tenant_id=self.tenant_id,
                source_id=self.source_id,
                source_path=str(self.path),
                dead_letter_path=str(self.dead_letter_path),
            )
        except ConnectorHealthError as exc:
            _LOG.warning("connector health state was reset after validation failure: %s", exc)
            return self._new_health()

    def _record_failure(
        self,
        error_code: str,
        error_message: str,
        *,
        timestamp: datetime,
        source_size_bytes: int | None = None,
    ) -> None:
        health = self._load_health().record_failure(
            timestamp=timestamp,
            error_code=error_code,
            error_message=error_message,
            source_size_bytes=source_size_bytes,
        )
        self.state_store.set(self._health_key(), health.to_state_value())

    def _record_started(self, timestamp: datetime) -> None:
        health = self._load_health().record_started(timestamp=timestamp)
        try:
            self.state_store.set(self._health_key(), health.to_state_value())
        except StateStoreError as exc:
            raise CanonicalConnectorError(
                "connector run state write failed; ingestion was not started",
                code="state_write_failed",
            ) from exc

    def _source_status(self) -> tuple[str, str, int | None, str]:
        try:
            info = self.path.lstat()
        except FileNotFoundError:
            return "missing", "", None, ""
        except OSError:
            return "unreadable", "", None, ""
        try:
            self._check_regular_info(self.path, info)
        except CanonicalConnectorError:
            return "unreadable", "", None, ""
        modified = utc_timestamp(datetime.fromtimestamp(info.st_mtime, timezone.utc))
        return "present", f"{info.st_dev}:{info.st_ino}", info.st_size, modified

    def _now(self) -> datetime:
        value = self._clock()
        if value.tzinfo is None:
            raise CanonicalConnectorError("connector clock must return a timezone-aware datetime")
        return value

    def _check_regular_target(self, path: Path) -> None:
        try:
            info = path.lstat()
        except FileNotFoundError:
            return
        except OSError as exc:
            raise CanonicalConnectorError("canonical output path cannot be inspected") from exc
        self._check_regular_info(path, info)

    @staticmethod
    def _check_regular_info(path: Path, info: os.stat_result) -> None:
        attributes = getattr(info, "st_file_attributes", 0)
        if stat.S_ISLNK(info.st_mode) or attributes & _FILE_ATTRIBUTE_REPARSE_POINT:
            raise CanonicalConnectorError(f"canonical path must not be a symlink or reparse point: {path}")
        if not stat.S_ISREG(info.st_mode):
            raise CanonicalConnectorError(f"canonical path must be a regular file: {path}")

    def _line_number_at(self, offset: int) -> int:
        if offset <= 0:
            return 0
        try:
            with self.path.open("rb") as handle:
                return handle.read(offset).count(b"\n")
        except OSError as exc:
            raise CanonicalConnectorError("source line number cannot be calculated") from exc


def _dead_letter(item: CanonicalRecord, error: str) -> DeadLetter:
    raw = json.dumps(item.record, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
    return DeadLetter(
        source_file=item.source_file,
        line_number=item.line_number,
        error=error,
        kind="schema",
        raw_sha256="sha256:" + hashlib.sha256(raw).hexdigest(),
        raw_length=len(raw),
    )


def _dead_letter_from_line(line: bytes, source_file: Path, line_number: int, error: str) -> DeadLetter:
    return DeadLetter(
        source_file=source_file,
        line_number=line_number,
        error=error,
        kind="json",
        raw_sha256="sha256:" + hashlib.sha256(line).hexdigest(),
        raw_length=len(line),
    )


def _dead_letter_id(
    source_type: str,
    tenant_id: str,
    source_id: str,
    entry: DeadLetter,
) -> str:
    value = "\x00".join(
        (
            source_type,
            tenant_id,
            source_id,
            str(entry.source_file),
            str(entry.line_number),
            entry.kind,
            entry.raw_sha256,
        )
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(value).hexdigest()


def _with_dead_letter(batch: ConnectorBatch, entry: DeadLetter) -> ConnectorBatch:
    return ConnectorBatch(
        records=batch.records,
        dead_letters=(*batch.dead_letters, entry),
        updates=batch.updates,
        bytes_read=batch.bytes_read,
        cursor_identity=batch.cursor_identity,
        cursor_offset=batch.cursor_offset,
        source_size_bytes=batch.source_size_bytes,
    )


__all__ = [
    "CanonicalConnectorError",
    "CanonicalJsonlConnector",
    "ConnectorBatch",
    "ConnectorResult",
    "DeadLetter",
]
