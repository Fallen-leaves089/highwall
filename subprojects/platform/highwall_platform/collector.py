"""Bounded JSON event collector for the M1 platform reference profile."""

from __future__ import annotations

import logging
import secrets
import socket
import urllib.parse
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .bus import EventBus, EventBusError
from .connector_health import (
    HEALTH_KEY_PREFIX,
    ConnectorHealthError,
    connector_health_report,
    utc_now,
)
from .event import EventEnvelope, EventValidationError
from .jsonutil import JsonValidationError, loads_strict
from .state import SQLiteStateStore, StateStoreError
from .storage import EventSink, StorageError

_LOG = logging.getLogger(__name__)


class CollectorConfigError(ValueError):
    """Raised when collector configuration is unsafe or incomplete."""


@dataclass(frozen=True)
class CollectorConfig:
    source_id: str
    tenant_id: str
    token: str = field(repr=False)
    max_body_bytes: int = 1024 * 1024
    max_events_per_batch: int = 1000
    request_timeout_seconds: float = 5.0
    connector_stale_after_seconds: int = 300

    def __post_init__(self) -> None:
        for field_name, value, maximum in (
            ("source_id", self.source_id, 128),
            ("tenant_id", self.tenant_id, 128),
        ):
            if not isinstance(value, str) or not value or len(value) > maximum:
                raise CollectorConfigError(f"{field_name} must be a non-empty string")
            if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
                raise CollectorConfigError(f"{field_name} contains control characters")
        if not isinstance(self.token, str) or not 16 <= len(self.token) <= 512:
            raise CollectorConfigError("token must contain 16-512 characters")
        if any(ord(char) < 0x21 or ord(char) > 0x7E for char in self.token):
            raise CollectorConfigError("token must contain printable non-space ASCII characters")
        if not 1024 <= self.max_body_bytes <= 16 * 1024 * 1024:
            raise CollectorConfigError("max_body_bytes must be between 1 KiB and 16 MiB")
        if not 1 <= self.max_events_per_batch <= 10_000:
            raise CollectorConfigError("max_events_per_batch must be between 1 and 10000")
        if not 0.1 <= self.request_timeout_seconds <= 60:
            raise CollectorConfigError("request_timeout_seconds must be between 0.1 and 60")
        if not 1 <= self.connector_stale_after_seconds <= 86400 * 30:
            raise CollectorConfigError("connector_stale_after_seconds must be between 1 and 2592000")


class CollectorServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        address: tuple[str, int],
        config: CollectorConfig,
        store: EventSink,
        *,
        bus: EventBus | None = None,
        connector_state_store: SQLiteStateStore | None = None,
    ) -> None:
        self.config = config
        self.store = store
        self.bus = bus
        self.connector_state_store = connector_state_store
        super().__init__(address, CollectorHandler)


class CollectorHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "HighWallPlatform/0.1"
    sys_version = ""

    server: CollectorServer

    def setup(self) -> None:
        super().setup()
        self.connection.settimeout(self.server.config.request_timeout_seconds)

    def do_GET(self) -> None:
        if not self._authorized():
            self._send_json(401, {"status": "unauthorized"})
            return
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.query:
            self._send_json(400, {"status": "query_parameters_not_supported"})
            return
        if parsed.path != "/healthz":
            self._send_json(404, {"status": "not_found"})
            return
        try:
            health = self.server.store.health()
        except StorageError:
            self._send_json(503, {"status": "store_unavailable"})
            return
        if self.server.bus is not None:
            try:
                health["bus"] = self.server.bus.health()
            except EventBusError:
                self._send_json(503, {"status": "bus_unavailable"})
                return
        if self.server.connector_state_store is not None:
            try:
                records = self.server.connector_state_store.list_prefix(HEALTH_KEY_PREFIX)
                health["connectors"] = connector_health_report(
                    records,
                    stale_after_seconds=self.server.config.connector_stale_after_seconds,
                    now=utc_now(),
                )
            except (ConnectorHealthError, StateStoreError):
                self._send_json(503, {"status": "connector_state_unavailable"})
                return
        health.update(
            {
                "source_id": self.server.config.source_id,
                "tenant_id": self.server.config.tenant_id,
            }
        )
        self._send_json(200, health)

    def do_POST(self) -> None:
        if not self._authorized():
            self._send_json(401, {"status": "unauthorized"})
            return
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.query:
            self._send_json(400, {"status": "query_parameters_not_supported"})
            return
        if parsed.path != "/v1/events/json":
            self._send_json(404, {"status": "not_found"})
            return

        body = self._read_json_body()
        if body is None:
            return
        try:
            payload = loads_strict(body)
            candidates = _event_candidates(payload, self.server.config.max_events_per_batch)
        except JsonValidationError as exc:
            self._send_json(400, {"status": "invalid_json", "error": str(exc)[:256]})
            return

        valid: list[EventEnvelope] = []
        rejected: list[dict[str, Any]] = []
        for index, candidate in enumerate(candidates):
            try:
                event = EventEnvelope.from_mapping(candidate, require_integrity=True)
                if event.source_id != self.server.config.source_id:
                    raise EventValidationError("event source_id does not match collector source")
                if event.tenant_id != self.server.config.tenant_id:
                    raise EventValidationError("event tenant_id does not match collector tenant")
                valid.append(event)
            except EventValidationError as exc:
                rejected.append({"index": index, "error": str(exc)[:256]})

        inserted = 0
        duplicates = 0
        if valid:
            if self.server.bus is not None:
                try:
                    bus_result = self.server.bus.publish(valid)
                except EventBusError:
                    self._send_json(503, {"status": "bus_unavailable"})
                    return
            else:
                bus_result = None
            try:
                inserted, duplicates = self.server.store.put_many(valid)
            except StorageError:
                self._send_json(503, {"status": "store_unavailable"})
                return
        else:
            bus_result = None

        received = len(candidates)
        result: dict[str, Any] = {
            "status": "accepted" if not rejected else "partially_accepted",
            "received": received,
            "accepted": inserted,
            "duplicates": duplicates,
            "rejected": len(rejected),
        }
        if bus_result is not None:
            result["bus_published"] = bus_result.published
        if rejected:
            result["errors"] = rejected[:100]
            self._send_json(207 if inserted or duplicates else 400, result)
        else:
            self._send_json(202, result)

    def do_PUT(self) -> None:
        self._send_json(405, {"status": "method_not_allowed"})

    do_DELETE = do_PUT
    do_PATCH = do_PUT

    def _authorized(self) -> bool:
        values = self.headers.get_all("Authorization", failobj=[])
        if len(values) != 1:
            return False
        scheme, separator, token = values[0].partition(" ")
        if not separator or scheme.casefold() != "bearer":
            return False
        return secrets.compare_digest(token, self.server.config.token)

    def _read_json_body(self) -> bytes | None:
        transfer_encoding = self.headers.get_all("Transfer-Encoding", failobj=[])
        if transfer_encoding:
            self._send_json(400, {"status": "transfer_encoding_not_supported"})
            return None
        content_lengths = self.headers.get_all("Content-Length", failobj=[])
        if len(content_lengths) != 1:
            self._send_json(411, {"status": "single_content_length_required"})
            return None
        try:
            content_length = int(content_lengths[0], 10)
        except ValueError:
            self._send_json(400, {"status": "invalid_content_length"})
            return None
        if content_length <= 0:
            self._send_json(400, {"status": "empty_body"})
            return None
        if content_length > self.server.config.max_body_bytes:
            self._send_json(413, {"status": "body_too_large"})
            return None
        try:
            body = self.rfile.read(content_length)
        except (OSError, socket.timeout):
            self._send_json(408, {"status": "request_timeout"})
            return None
        if len(body) != content_length:
            self._send_json(400, {"status": "incomplete_body"})
            return None
        content_type = self.headers.get("Content-Type", "")
        if content_type.split(";", 1)[0].strip().casefold() != "application/json":
            self._send_json(415, {"status": "application_json_required"})
            return None
        return body

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        import json

        body = (json.dumps(payload, ensure_ascii=True, separators=(",", ":")) + "\n").encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            self.wfile.write(body)
            self.wfile.flush()
        except OSError:
            pass
        self.close_connection = True

    def log_message(self, format: str, *args: object) -> None:
        _LOG.info("%s %s", self.client_address[0], format % args)


def _event_candidates(value: Any, maximum: int) -> list[dict[str, Any]]:
    if not isinstance(value, dict):
        raise JsonValidationError("request body must be a JSON object")
    if "events" in value:
        if set(value) != {"events"}:
            raise JsonValidationError("batch contains unknown top-level fields")
        events = value["events"]
        if not isinstance(events, list):
            raise JsonValidationError("events must be an array")
    else:
        events = [value]
    if not events:
        raise JsonValidationError("events must not be empty")
    if len(events) > maximum:
        raise JsonValidationError("batch contains too many events")
    if any(not isinstance(event, dict) for event in events):
        raise JsonValidationError("each event must be a JSON object")
    return events
