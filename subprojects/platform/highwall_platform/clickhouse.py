"""Dependency-free ClickHouse HTTP storage adapter."""

from __future__ import annotations

import http.client
import ipaddress
import json
import re
import socket
import ssl
import time
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING, Any, Iterable, Mapping

from .event import EventEnvelope
from .jsonutil import JsonValidationError, loads_strict
from .storage import StorageError

if TYPE_CHECKING:
    from .query import EventFilter

_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_BACKUP_PATH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}(?:/[A-Za-z0-9][A-Za-z0-9_.-]{0,127})*$")
_MAX_RESPONSE_BYTES = 1024 * 1024
_USE_CONFIG_DATABASE = object()


class ClickHouseStoreError(StorageError):
    """Raised when the ClickHouse HTTP adapter fails safely."""


@dataclass(frozen=True)
class ClickHouseConfig:
    endpoint: str
    database: str = "highwall"
    table: str = "events"
    user: str = "default"
    password: str = field(default="", repr=False)
    timeout_seconds: float = 10.0
    max_body_bytes: int = 16 * 1024 * 1024
    ttl_days: int = 90
    ensure_schema: bool = True
    allow_insecure_http: bool = False
    endpoint_scheme: str = field(init=False, repr=False)
    endpoint_host: str = field(init=False, repr=False)
    endpoint_port: int | None = field(init=False, repr=False)

    def __post_init__(self) -> None:
        parsed = _parse_endpoint(
            self.endpoint,
            allow_insecure_http=self.allow_insecure_http,
        )
        for name, value in (("database", self.database), ("table", self.table)):
            if not isinstance(value, str) or not _IDENTIFIER_RE.fullmatch(value):
                raise ValueError(f"{name} must be a safe ClickHouse identifier")
        if not isinstance(self.user, str) or not self.user or len(self.user) > 256:
            raise ValueError("ClickHouse user must be a non-empty string up to 256 characters")
        if any(ord(char) < 0x20 for char in self.user):
            raise ValueError("ClickHouse user contains control characters")
        if not isinstance(self.password, str) or len(self.password) > 1024:
            raise ValueError("ClickHouse password must be a string up to 1024 characters")
        if not 0.1 <= self.timeout_seconds <= 60:
            raise ValueError("ClickHouse timeout must be between 0.1 and 60 seconds")
        if not 1024 <= self.max_body_bytes <= 128 * 1024 * 1024:
            raise ValueError("ClickHouse max_body_bytes must be between 1 KiB and 128 MiB")
        if not 0 <= self.ttl_days <= 3650:
            raise ValueError("ClickHouse ttl_days must be between 0 and 3650")
        object.__setattr__(self, "endpoint_host", parsed[1])
        object.__setattr__(self, "endpoint_port", parsed[2])
        object.__setattr__(self, "endpoint_scheme", parsed[0])


class ClickHouseEventSink:
    def __init__(self, config: ClickHouseConfig) -> None:
        self.config = config
        if config.ensure_schema:
            self._execute(
                f"CREATE DATABASE IF NOT EXISTS {config.database}",
                database=None,
            )
            self._execute(self._schema_sql())

    def put(self, event: EventEnvelope) -> bool:
        inserted, _duplicates = self.put_many([event])
        return inserted == 1

    def put_many(self, events: Iterable[EventEnvelope]) -> tuple[int, int]:
        materialized = list(events)
        if not materialized:
            return 0, 0
        lines = [json.dumps(_clickhouse_row(event), ensure_ascii=True, separators=(",", ":")) for event in materialized]
        body = ("\n".join(lines) + "\n").encode("utf-8")
        if len(body) > self.config.max_body_bytes:
            raise ClickHouseStoreError("ClickHouse batch exceeds max_body_bytes")
        query = (
            f"INSERT INTO {self._qualified_table()} "
            "(event_id, tenant_id, source_id, source_type, event_class, observed_at, "
            "ingested_at, integrity_digest, payload, version) FORMAT JSONEachRow"
        )
        self._execute(query, body=body, content_type="application/x-ndjson")
        # ReplacingMergeTree deduplicates asynchronously by (tenant_id, event_id).
        return len(materialized), 0

    def count(self) -> int:
        count = self.health()["count"]
        if isinstance(count, bool) or not isinstance(count, int):
            raise ClickHouseStoreError("ClickHouse health count is invalid")
        return count

    def health(self) -> dict[str, object]:
        query = (
            "SELECT uniqExact(event_id) AS event_count, "
            "ifNull(toString(max(observed_at)), '') AS latest_observed_at "
            f"FROM {self._qualified_table()} FORMAT JSONEachRow"
        )
        response = self._execute(query)
        try:
            value = loads_strict(response)
        except JsonValidationError as exc:
            raise ClickHouseStoreError("ClickHouse health response is invalid JSON") from exc
        if not isinstance(value, dict):
            raise ClickHouseStoreError("ClickHouse health response is not an object")
        count = value.get("event_count")
        latest = value.get("latest_observed_at", "")
        if isinstance(count, str) and count.isdigit():
            count = int(count)
        if isinstance(count, bool) or not isinstance(count, int) or count < 0:
            raise ClickHouseStoreError("ClickHouse health response has an invalid count")
        if not isinstance(latest, str):
            raise ClickHouseStoreError("ClickHouse health response has an invalid latest timestamp")
        return {
            "status": "ok",
            "count": count,
            "latest_observed_at": latest,
            "backend": "clickhouse",
        }

    def query_events(self, query: "EventFilter") -> list[EventEnvelope]:
        clauses = ["tenant_id = {tenant:String}"]
        parameters = {"tenant": query.tenant_id}
        if query.source_id:
            clauses.append("source_id = {source:String}")
            parameters["source"] = query.source_id
        if query.event_class:
            clauses.append("event_class = {event_class:String}")
            parameters["event_class"] = query.event_class
        if query.compatibility_mode:
            clauses.append(
                "JSONExtractString(payload, 'extensions', 'highwall', "
                "'compatibility_mode') = {compatibility_mode:String}"
            )
            parameters["compatibility_mode"] = query.compatibility_mode
        if query.agent_id:
            clauses.append(
                "JSONExtractString(payload, 'extensions', 'agent', 'agent_id') "
                "= {agent_id:String}"
            )
            parameters["agent_id"] = query.agent_id
        if query.tool_id:
            clauses.append(
                "JSONExtractString(payload, 'extensions', 'agent', 'tool_id') "
                "= {tool_id:String}"
            )
            parameters["tool_id"] = query.tool_id
        if query.agent_decision:
            clauses.append(
                "JSONExtractString(payload, 'extensions', 'agent', 'decision') "
                "= {agent_decision:String}"
            )
            parameters["agent_decision"] = query.agent_decision
        if query.entity_id:
            clauses.append("position(payload, {entity:String}) > 0")
            parameters["entity"] = query.entity_id
        if query.keyword:
            clauses.append("positionCaseInsensitiveUTF8(payload, {keyword:String}) > 0")
            parameters["keyword"] = query.keyword
        if query.start_time:
            clauses.append("observed_at >= parseDateTime64BestEffort({start:String}, 3)")
            parameters["start"] = query.start_time
        if query.end_time:
            clauses.append("observed_at <= parseDateTime64BestEffort({end:String}, 3)")
            parameters["end"] = query.end_time
        sql = (
            "SELECT payload FROM "
            f"{self._qualified_table()} WHERE "
            + " AND ".join(clauses)
            + " ORDER BY observed_at, event_id LIMIT {limit:UInt32} FORMAT JSONEachRow"
        )
        parameters["limit"] = str(query.limit)
        request_timeout = self.config.timeout_seconds
        execution_timeout: float | None = None
        if query.deadline is not None:
            remaining = query.deadline - time.monotonic()
            if remaining <= 0:
                raise ClickHouseStoreError("ClickHouse query deadline exceeded")
            request_timeout = min(request_timeout, remaining)
            execution_timeout = remaining
        try:
            response = self._execute(
                sql,
                query_parameters=parameters,
                timeout_seconds=request_timeout,
                execution_timeout_seconds=execution_timeout,
            )
            events: list[EventEnvelope] = []
            for line in response.decode("utf-8").splitlines():
                if not line.strip():
                    continue
                row = loads_strict(line)
                if not isinstance(row, dict) or not isinstance(row.get("payload"), str):
                    raise ClickHouseStoreError("ClickHouse query row has an invalid payload")
                value = loads_strict(str(row["payload"]))
                if not isinstance(value, dict):
                    raise ClickHouseStoreError("ClickHouse payload is not an event object")
                events.append(EventEnvelope.from_mapping(value))
            return events
        except (ClickHouseStoreError, JsonValidationError, ValueError) as exc:
            if isinstance(exc, ClickHouseStoreError):
                raise
            raise ClickHouseStoreError("ClickHouse event query failed") from exc

    def close(self) -> None:
        return None

    def backup_to_disk(self, disk: str, backup_path: str) -> str:
        """Create one native ClickHouse backup on a configured backup disk."""

        self._validate_backup_target(disk, backup_path)
        response = self._execute(
            f"BACKUP TABLE {self._qualified_table()} "
            f"TO Disk('{disk}', '{backup_path}')"
        )
        return response.decode("utf-8", errors="replace").strip()

    def restore_from_disk(
        self,
        disk: str,
        backup_path: str,
        *,
        allow_non_empty: bool = False,
    ) -> str:
        """Restore a native ClickHouse backup into this configured table."""

        self._validate_backup_target(disk, backup_path)
        settings = " SETTINGS allow_non_empty_tables=1" if allow_non_empty else ""
        response = self._execute(
            f"RESTORE TABLE {self._qualified_table()} "
            f"FROM Disk('{disk}', '{backup_path}'){settings}"
        )
        return response.decode("utf-8", errors="replace").strip()

    def _validate_backup_target(self, disk: str, backup_path: str) -> None:
        if not _IDENTIFIER_RE.fullmatch(disk):
            raise ValueError("ClickHouse backup disk must be a safe identifier")
        if not _BACKUP_PATH_RE.fullmatch(backup_path) or ".." in backup_path.split("/"):
            raise ValueError("ClickHouse backup path is invalid")

    def _schema_sql(self) -> str:
        ttl = ""
        if self.config.ttl_days:
            ttl = f" TTL toDateTime(observed_at) + INTERVAL {self.config.ttl_days} DAY DELETE"
        return (
            f"CREATE TABLE IF NOT EXISTS {self._qualified_table()} ("
            "event_id String, "
            "tenant_id LowCardinality(String), "
            "source_id LowCardinality(String), "
            "source_type LowCardinality(String), "
            "event_class LowCardinality(String), "
            "observed_at DateTime64(3, 'UTC'), "
            "ingested_at DateTime64(3, 'UTC'), "
            "integrity_digest String, "
            "payload String, "
            "version UInt64"
            ") ENGINE = ReplacingMergeTree(version) "
            "PARTITION BY toYYYYMM(observed_at) "
            "ORDER BY (tenant_id, event_id)"
            f"{ttl}"
        )

    def _qualified_table(self) -> str:
        return f"{self.config.database}.{self.config.table}"

    def _execute(
        self,
        query: str,
        *,
        body: bytes = b"",
        content_type: str = "text/plain; charset=utf-8",
        database: str | None | object = _USE_CONFIG_DATABASE,
        query_parameters: Mapping[str, str] | None = None,
        timeout_seconds: float | None = None,
        execution_timeout_seconds: float | None = None,
    ) -> bytes:
        if not query or len(query) > 128 * 1024:
            raise ClickHouseStoreError("ClickHouse query is empty or too large")
        values = {
            "query": query,
            "output_format_json_quote_64bit_integers": "0",
        }
        selected_database = self.config.database if database is _USE_CONFIG_DATABASE else database
        if selected_database is not None:
            values["database"] = str(selected_database)
        for key, value in (query_parameters or {}).items():
            if not key or not key.replace("_", "").isalnum():
                raise ClickHouseStoreError("ClickHouse query parameter name is invalid")
            values[f"param_{key}"] = value
        if execution_timeout_seconds is not None:
            values["max_execution_time"] = f"{max(0.1, execution_timeout_seconds):.3f}"
        parameters = urllib.parse.urlencode(values)
        effective_timeout = self.config.timeout_seconds if timeout_seconds is None else timeout_seconds
        if self.config.endpoint_scheme == "https":
            connection: http.client.HTTPConnection = http.client.HTTPSConnection(
                self.config.endpoint_host,
                self.config.endpoint_port,
                timeout=effective_timeout,
                context=ssl.create_default_context(),
            )
        else:
            connection = http.client.HTTPConnection(
                self.config.endpoint_host,
                self.config.endpoint_port,
                timeout=effective_timeout,
            )
        headers = {
            "Content-Type": content_type,
            "Content-Length": str(len(body)),
            "X-ClickHouse-User": self.config.user,
            "X-ClickHouse-Key": self.config.password,
        }
        try:
            connection.request("POST", f"/?{parameters}", body=body, headers=headers)
            response = connection.getresponse()
            response_body = response.read(_MAX_RESPONSE_BYTES + 1)
        except (OSError, http.client.HTTPException, socket.timeout) as exc:
            raise ClickHouseStoreError("ClickHouse request failed") from exc
        finally:
            connection.close()
        if response.status != 200:
            detail = response_body[:256].decode("utf-8", errors="replace")
            raise ClickHouseStoreError(f"ClickHouse returned status {response.status}: {detail}")
        if len(response_body) > _MAX_RESPONSE_BYTES:
            raise ClickHouseStoreError("ClickHouse response is too large")
        return response_body


def _clickhouse_row(event: EventEnvelope) -> dict[str, Any]:
    observed = _clickhouse_timestamp(event.observed_at)
    ingested = _clickhouse_timestamp(event.ingested_at)
    return {
        "event_id": event.event_id,
        "tenant_id": event.tenant_id,
        "source_id": event.source_id,
        "source_type": event.source_type,
        "event_class": event.event_class,
        "observed_at": observed.text,
        "ingested_at": ingested.text,
        "integrity_digest": event.integrity_digest,
        "payload": event.to_json(),
        "version": ingested.unix_millis,
    }


@dataclass(frozen=True)
class _ClickHouseTimestamp:
    text: str
    unix_millis: int


def _clickhouse_timestamp(value: str) -> _ClickHouseTimestamp:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return _ClickHouseTimestamp(
        text=parsed.strftime("%Y-%m-%d %H:%M:%S.%f")[:23],
        unix_millis=int(parsed.timestamp() * 1000),
    )


def _parse_endpoint(
    endpoint: str,
    *,
    allow_insecure_http: bool = False,
) -> tuple[str, str, int | None]:
    if not isinstance(endpoint, str) or not endpoint:
        raise ValueError("ClickHouse endpoint must be a non-empty URL")
    parsed = urllib.parse.urlsplit(endpoint)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("ClickHouse endpoint must be an http(s) URL with a host")
    if parsed.username or parsed.password:
        raise ValueError("ClickHouse endpoint must not contain credentials")
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise ValueError("ClickHouse endpoint must be a base URL without path, query or fragment")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("ClickHouse endpoint contains an invalid port") from exc
    if parsed.scheme == "http" and not allow_insecure_http:
        host = parsed.hostname.casefold()
        if host != "localhost":
            try:
                address = ipaddress.ip_address(host)
            except ValueError as exc:
                raise ValueError("remote ClickHouse endpoint must use HTTPS") from exc
            if not address.is_loopback:
                raise ValueError("remote ClickHouse endpoint must use HTTPS")
    return parsed.scheme, parsed.hostname, port
