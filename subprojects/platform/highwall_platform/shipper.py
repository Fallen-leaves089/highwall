"""Restart-safe HighWall audit tailing and collector delivery."""

from __future__ import annotations

import http.client
import ipaddress
import json
import socket
import ssl
import stat
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

from .event import EventEnvelope, EventValidationError
from .jsonutil import JsonValidationError, loads_strict
from .normalize import normalize_highwall_audit
from .state import SQLiteStateStore

_FILE_ATTRIBUTE_REPARSE_POINT = 0x400
_DEFAULT_MAX_LINE_BYTES = 256 * 1024


class AuditShipperError(RuntimeError):
    """Raised when audit tailing or delivery cannot complete safely."""


class CollectorDeliveryError(AuditShipperError):
    """Raised when the collector does not fully accept a batch."""


@dataclass(frozen=True)
class AuditRecordRef:
    record: dict[str, Any]
    source_file: Path
    slot: str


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
class TailBatch:
    records: tuple[AuditRecordRef, ...]
    updates: tuple[CursorUpdate, ...]
    bytes_read: int


@dataclass(frozen=True)
class DeliveryResult:
    received: int
    accepted: int
    duplicates: int


@dataclass(frozen=True)
class ShipResult:
    records: int
    bytes_read: int
    accepted: int
    duplicates: int


class AuditFileTailer:
    def __init__(
        self,
        audit_path: str | Path,
        *,
        state_store: SQLiteStateStore,
        backup_count: int = 5,
        start_at: str = "end",
        max_bytes_per_poll: int = 1024 * 1024,
        max_line_bytes: int = _DEFAULT_MAX_LINE_BYTES,
    ) -> None:
        self.audit_path = Path(audit_path).expanduser().resolve()
        self.state_store = state_store
        if not 0 <= backup_count <= 50:
            raise ValueError("backup_count must be between 0 and 50")
        if start_at not in {"end", "beginning"}:
            raise ValueError("start_at must be end or beginning")
        if not 1024 <= max_bytes_per_poll <= 64 * 1024 * 1024:
            raise ValueError("max_bytes_per_poll must be between 1 KiB and 64 MiB")
        if not 1024 <= max_line_bytes <= 4 * 1024 * 1024:
            raise ValueError("max_line_bytes must be between 1 KiB and 4 MiB")
        if max_line_bytes > max_bytes_per_poll:
            raise ValueError("max_line_bytes must not exceed max_bytes_per_poll")
        self.backup_count = backup_count
        self.start_at = start_at
        self.max_bytes_per_poll = max_bytes_per_poll
        self.max_line_bytes = max_line_bytes

    def read_batch(self, max_records: int) -> TailBatch:
        if not 1 <= max_records <= 10_000:
            raise ValueError("max_records must be between 1 and 10000")
        records: list[AuditRecordRef] = []
        updates: list[CursorUpdate] = []
        bytes_read = 0
        for slot, path in self._candidate_paths():
            if len(records) >= max_records or bytes_read >= self.max_bytes_per_poll:
                break
            read = self._read_file(
                slot,
                path,
                remaining_records=max_records - len(records),
                remaining_bytes=self.max_bytes_per_poll - bytes_read,
            )
            records.extend(read[0])
            bytes_read += read[1]
            if read[2] is not None:
                updates.append(read[2])
            if read[3]:
                break
        return TailBatch(tuple(records), tuple(updates), bytes_read)

    def commit(self, updates: Sequence[CursorUpdate]) -> None:
        if updates:
            self.state_store.set_many({update.key: update.to_state_value() for update in updates})

    def _candidate_paths(self) -> list[tuple[str, Path]]:
        result: list[tuple[str, Path]] = []
        for index in range(self.backup_count, 0, -1):
            result.append((str(index), self.audit_path.with_name(f"{self.audit_path.name}.{index}")))
        result.append(("current", self.audit_path))
        return result

    def _read_file(
        self,
        slot: str,
        path: Path,
        *,
        remaining_records: int,
        remaining_bytes: int,
    ) -> tuple[list[AuditRecordRef], int, CursorUpdate | None, bool]:
        try:
            info = path.lstat()
        except FileNotFoundError:
            return [], 0, None, False
        except OSError as exc:
            raise AuditShipperError(f"cannot inspect audit file {path}") from exc
        attributes = getattr(info, "st_file_attributes", 0)
        if stat.S_ISLNK(info.st_mode) or attributes & _FILE_ATTRIBUTE_REPARSE_POINT:
            raise AuditShipperError(f"audit file must not be a symbolic link or reparse point: {path}")
        if not stat.S_ISREG(info.st_mode):
            raise AuditShipperError(f"audit path is not a regular file: {path}")

        identity = f"{info.st_dev}:{info.st_ino}"
        key = self._cursor_key(slot)
        offset, initialized = self._load_offset(key, identity=identity, size=info.st_size)
        if offset >= info.st_size:
            update = None if initialized else CursorUpdate(key=key, identity=identity, offset=offset)
            return [], 0, update, False

        to_read = min(info.st_size - offset, remaining_bytes)
        try:
            with path.open("rb") as handle:
                handle.seek(offset)
                data = handle.read(to_read)
        except OSError as exc:
            raise AuditShipperError(f"cannot read audit file {path}") from exc
        if not data:
            return [], 0, None, False
        newline = data.rfind(b"\n")
        if newline < 0:
            if len(data) >= self.max_line_bytes:
                raise AuditShipperError(f"audit record exceeds max_line_bytes in {path}")
            return [], len(data), None, False

        complete = data[: newline + 1]
        records: list[AuditRecordRef] = []
        consumed = 0
        for line in complete.splitlines(keepends=True):
            if len(records) >= remaining_records:
                break
            consumed += len(line)
            if not line.strip():
                continue
            try:
                record = loads_strict(line)
            except JsonValidationError as exc:
                raise AuditShipperError(f"invalid JSON in audit file {path}") from exc
            if not isinstance(record, dict):
                raise AuditShipperError(f"audit record is not a JSON object in {path}")
            records.append(AuditRecordRef(record=record, source_file=path, slot=slot))
        if consumed <= 0:
            return [], len(data), None, False
        update = CursorUpdate(key=key, identity=identity, offset=offset + consumed)
        return records, len(data), update, len(records) >= remaining_records

    def _cursor_key(self, slot: str) -> str:
        return f"audit-tailer:{self.audit_path}:{slot}"

    def _load_offset(self, key: str, *, identity: str, size: int) -> tuple[int, bool]:
        raw = self.state_store.get(key)
        if raw is None:
            return (size if self.start_at == "end" else 0), False
        try:
            value = loads_strict(raw)
        except JsonValidationError as exc:
            raise AuditShipperError("audit cursor state is invalid") from exc
        if not isinstance(value, dict):
            raise AuditShipperError("audit cursor state is not an object")
        saved_identity = value.get("identity")
        saved_offset = value.get("offset")
        if not isinstance(saved_identity, str) or isinstance(saved_offset, bool) or not isinstance(saved_offset, int):
            raise AuditShipperError("audit cursor state has invalid fields")
        if saved_identity != identity or saved_offset < 0 or saved_offset > size:
            return 0, False
        return saved_offset, True


class CollectorClient:
    def __init__(
        self,
        endpoint: str,
        *,
        token: str,
        timeout_seconds: float = 10.0,
        max_body_bytes: int = 1024 * 1024,
    ) -> None:
        parsed = urllib.parse.urlsplit(endpoint)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("collector endpoint must be an http(s) URL with a host")
        if parsed.username or parsed.password:
            raise ValueError("collector endpoint must not contain credentials")
        if parsed.query or parsed.fragment or parsed.path not in {"", "/"}:
            raise ValueError("collector endpoint must be a base URL without path, query or fragment")
        if parsed.scheme == "http":
            host = parsed.hostname.casefold()
            if host != "localhost":
                try:
                    address = ipaddress.ip_address(host)
                except ValueError as exc:
                    raise ValueError("remote collector endpoint must use HTTPS") from exc
                if not address.is_loopback:
                    raise ValueError("remote collector endpoint must use HTTPS")
        if not isinstance(token, str) or not 16 <= len(token) <= 512:
            raise ValueError("collector token must contain 16-512 characters")
        if any(ord(char) < 0x21 or ord(char) > 0x7E for char in token):
            raise ValueError("collector token must contain printable non-space ASCII characters")
        if not 0.1 <= timeout_seconds <= 60:
            raise ValueError("collector timeout must be between 0.1 and 60 seconds")
        if not 1024 <= max_body_bytes <= 16 * 1024 * 1024:
            raise ValueError("max_body_bytes must be between 1 KiB and 16 MiB")
        self.scheme = parsed.scheme
        self.host = parsed.hostname
        try:
            self.port = parsed.port
        except ValueError as exc:
            raise ValueError("collector endpoint contains an invalid port") from exc
        self.token = token
        self.timeout_seconds = timeout_seconds
        self.max_body_bytes = max_body_bytes

    def send(self, events: Sequence[EventEnvelope]) -> DeliveryResult:
        if not events:
            return DeliveryResult(received=0, accepted=0, duplicates=0)
        payload = json.dumps(
            {"events": [event.to_mapping() for event in events]},
            ensure_ascii=True,
            separators=(",", ":"),
        ).encode("utf-8")
        if len(payload) > self.max_body_bytes:
            raise CollectorDeliveryError("collector batch exceeds max_body_bytes")
        connection: http.client.HTTPConnection
        if self.scheme == "https":
            connection = http.client.HTTPSConnection(
                self.host,
                self.port,
                timeout=self.timeout_seconds,
                context=ssl.create_default_context(),
            )
        else:
            connection = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout_seconds)
        try:
            connection.request(
                "POST",
                "/v1/events/json",
                body=payload,
                headers={
                    "Authorization": f"Bearer {self.token}",
                    "Content-Type": "application/json",
                    "Content-Length": str(len(payload)),
                    "Connection": "close",
                },
            )
            response = connection.getresponse()
            body = response.read(64 * 1024 + 1)
        except (OSError, http.client.HTTPException, socket.timeout) as exc:
            raise CollectorDeliveryError("collector delivery failed") from exc
        finally:
            connection.close()
        if len(body) > 64 * 1024:
            raise CollectorDeliveryError("collector response is too large")
        try:
            result = loads_strict(body)
        except JsonValidationError as exc:
            raise CollectorDeliveryError("collector response is not valid JSON") from exc
        if response.status != 202 or not isinstance(result, dict):
            raise CollectorDeliveryError(f"collector did not accept the batch (status {response.status})")
        received = _response_count(result, "received")
        accepted = _response_count(result, "accepted")
        duplicates = _response_count(result, "duplicates")
        if received != len(events) or accepted + duplicates != received:
            raise CollectorDeliveryError("collector response counts do not match the batch")
        return DeliveryResult(received=received, accepted=accepted, duplicates=duplicates)


class AuditShipper:
    def __init__(
        self,
        tailer: AuditFileTailer,
        client: CollectorClient,
        *,
        tenant_id: str,
        source_id: str,
        asset_id: str,
        include_client_ip: bool = True,
        path_mode: str = "hash",
    ) -> None:
        self.tailer = tailer
        self.client = client
        self.tenant_id = tenant_id
        self.source_id = source_id
        self.asset_id = asset_id
        self.include_client_ip = include_client_ip
        self.path_mode = path_mode

    def run_once(self, max_records: int) -> ShipResult:
        batch = self.tailer.read_batch(max_records)
        if not batch.records:
            self.tailer.commit(batch.updates)
            return ShipResult(records=0, bytes_read=batch.bytes_read, accepted=0, duplicates=0)
        events: list[EventEnvelope] = []
        for reference in batch.records:
            try:
                events.append(
                    normalize_highwall_audit(
                        reference.record,
                        tenant_id=self.tenant_id,
                        source_id=self.source_id,
                        asset_id=self.asset_id,
                        include_client_ip=self.include_client_ip,
                        path_mode=self.path_mode,
                    )
                )
            except (EventValidationError, ValueError) as exc:
                raise AuditShipperError(
                    f"cannot normalize audit record from {reference.source_file}"
                ) from exc
        delivery = self.client.send(events)
        self.tailer.commit(batch.updates)
        return ShipResult(
            records=len(events),
            bytes_read=batch.bytes_read,
            accepted=delivery.accepted,
            duplicates=delivery.duplicates,
        )


def _response_count(value: Mapping[str, Any], key: str) -> int:
    count = value.get(key)
    if isinstance(count, bool) or not isinstance(count, int) or count < 0:
        raise CollectorDeliveryError(f"collector response field {key} is invalid")
    return count
