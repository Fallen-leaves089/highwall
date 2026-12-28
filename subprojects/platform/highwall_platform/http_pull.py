"""Bounded HTTP JSON pull connector for canonical security records."""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import os
import re
import ssl
import stat
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Mapping

from .connector_health import (
    Clock,
    ConnectorHealth,
    ConnectorHealthError,
    health_key,
    utc_now,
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

_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
_PARAMETER_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")
_MAX_PAGE_RECORDS = 10000


class HttpPullError(RuntimeError):
    """Raised when an HTTP pull request or response cannot be processed."""

    def __init__(
        self,
        message: str,
        *,
        code: str,
        retryable: bool = False,
        status: int | None = None,
        retry_after_seconds: int | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.retryable = retryable
        self.status = status
        self.retry_after_seconds = retry_after_seconds


@dataclass(frozen=True)
class HttpPage:
    records: tuple[dict[str, Any], ...]
    checkpoint: str
    has_more: bool
    bytes_read: int


@dataclass(frozen=True)
class HttpPullResult:
    pages: int
    records: int
    accepted: int
    duplicates: int
    dead_letters: int
    bytes_read: int
    checkpoint: str
    has_more: bool


class HttpJsonTransport:
    """Fetch the bounded canonical HTTP pull response contract."""

    def __init__(
        self,
        endpoint: str,
        *,
        allowed_hosts: set[str],
        credential_env: str = "",
        cursor_parameter: str = "cursor",
        page_size_parameter: str = "limit",
        page_size: int = 500,
        timeout_seconds: float = 10.0,
        max_response_bytes: int = 2 * 1024 * 1024,
    ) -> None:
        self.endpoint = _validate_endpoint(endpoint, allowed_hosts)
        if credential_env and not _ENV_NAME_RE.fullmatch(credential_env):
            raise HttpPullError("credential environment name is invalid", code="credential_env_invalid")
        if not _PARAMETER_RE.fullmatch(cursor_parameter):
            raise HttpPullError("cursor_parameter is invalid", code="cursor_parameter_invalid")
        if not _PARAMETER_RE.fullmatch(page_size_parameter):
            raise HttpPullError("page_size_parameter is invalid", code="page_size_parameter_invalid")
        if cursor_parameter == page_size_parameter:
            raise HttpPullError("cursor and page size parameters must differ", code="parameter_collision")
        if not 1 <= page_size <= _MAX_PAGE_RECORDS:
            raise HttpPullError("page_size must be between 1 and 10000", code="page_size_invalid")
        if not 0.5 <= timeout_seconds <= 60:
            raise HttpPullError("timeout_seconds must be between 0.5 and 60", code="timeout_invalid")
        if not 1024 <= max_response_bytes <= 16 * 1024 * 1024:
            raise HttpPullError(
                "max_response_bytes must be between 1 KiB and 16 MiB",
                code="response_limit_invalid",
            )
        self.credential_env = credential_env
        self.cursor_parameter = cursor_parameter
        self.page_size_parameter = page_size_parameter
        self.page_size = page_size
        self.timeout_seconds = timeout_seconds
        self.max_response_bytes = max_response_bytes
        self._opener = urllib.request.build_opener(_NoRedirectHandler())

    def fetch(self, checkpoint: str) -> HttpPage:
        query = {self.page_size_parameter: str(self.page_size)}
        if checkpoint:
            query[self.cursor_parameter] = checkpoint
        parsed = urllib.parse.urlsplit(self.endpoint)
        url = urllib.parse.urlunsplit(
            (
                parsed.scheme,
                parsed.netloc,
                parsed.path,
                urllib.parse.urlencode(query),
                "",
            )
        )
        headers = {
            "Accept": "application/json",
            "User-Agent": "highwall-platform-http-pull/0.1",
        }
        token = self._credential()
        if token:
            headers["Authorization"] = f"Bearer {token}"
        request = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with self._opener.open(request, timeout=self.timeout_seconds) as response:
                status = int(response.getcode() or 0)
                if status != 200:
                    raise HttpPullError(
                        f"HTTP pull returned status {status}",
                        code="http_status_invalid",
                        status=status,
                    )
                content_type = response.headers.get_content_type()
                if content_type != "application/json" and not content_type.endswith("+json"):
                    raise HttpPullError("HTTP pull response is not application/json", code="content_type_invalid")
                content_length = response.headers.get("Content-Length")
                if content_length is not None:
                    try:
                        declared = int(content_length, 10)
                    except ValueError as exc:
                        raise HttpPullError("response Content-Length is invalid", code="content_length_invalid") from exc
                    if declared < 0 or declared > self.max_response_bytes:
                        raise HttpPullError("HTTP response exceeds size limit", code="response_too_large")
                body = response.read(self.max_response_bytes + 1)
        except urllib.error.HTTPError as exc:
            retry_after = _retry_after(exc.headers.get("Retry-After"))
            retryable = exc.code == 429 or 500 <= exc.code <= 599
            exc.close()
            raise HttpPullError(
                f"HTTP pull returned status {exc.code}",
                code="http_retryable_status" if retryable else "http_status_rejected",
                retryable=retryable,
                status=exc.code,
                retry_after_seconds=retry_after,
            ) from exc
        except urllib.error.URLError as exc:
            raise HttpPullError("HTTP pull connection failed", code="http_connection_failed", retryable=True) from exc
        except TimeoutError as exc:
            raise HttpPullError("HTTP pull timed out", code="http_timeout", retryable=True) from exc
        except ssl.SSLError as exc:
            raise HttpPullError("HTTP pull TLS validation failed", code="tls_validation_failed") from exc
        except http.client.HTTPException as exc:
            raise HttpPullError(
                "HTTP pull response was incomplete",
                code="http_response_incomplete",
                retryable=True,
            ) from exc
        except OSError as exc:
            raise HttpPullError("HTTP pull connection failed", code="http_connection_failed", retryable=True) from exc
        if len(body) > self.max_response_bytes:
            raise HttpPullError("HTTP response exceeds size limit", code="response_too_large")
        return _parse_page(body)

    def _credential(self) -> str:
        if not self.credential_env:
            return ""
        value = os.environ.get(self.credential_env, "")
        if not value:
            raise HttpPullError("HTTP credential environment variable is empty", code="credential_missing")
        if len(value) > 4096 or any(ord(char) < 0x21 or ord(char) > 0x7E for char in value):
            raise HttpPullError("HTTP credential contains invalid characters", code="credential_invalid")
        return value


class HttpJsonPullConnector:
    _ADAPTERS = {
        "agent": normalize_agent_event,
        "idp": normalize_idp_event,
        "edr": normalize_edr_event,
        "network": normalize_network_event,
        "cloud": normalize_cloud_event,
    }

    def __init__(
        self,
        endpoint: str,
        *,
        source_type: str,
        tenant_id: str,
        source_id: str,
        allowed_hosts: set[str],
        state_store: SQLiteStateStore,
        event_store: EventSink,
        dead_letter_path: str | Path,
        credential_env: str = "",
        cursor_parameter: str = "cursor",
        page_size_parameter: str = "limit",
        page_size: int = 500,
        timeout_seconds: float = 10.0,
        max_response_bytes: int = 2 * 1024 * 1024,
        max_pages_per_run: int = 10,
        clock: Clock | None = None,
    ) -> None:
        if source_type not in self._ADAPTERS:
            raise HttpPullError(
                "source_type must be agent, idp, edr, network or cloud",
                code="source_type_invalid",
            )
        if not tenant_id or len(tenant_id) > 128 or not source_id or len(source_id) > 128:
            raise HttpPullError("tenant_id and source_id are required and bounded", code="identity_invalid")
        if not 1 <= max_pages_per_run <= 100:
            raise HttpPullError("max_pages_per_run must be between 1 and 100", code="page_limit_invalid")
        self.transport = HttpJsonTransport(
            endpoint,
            allowed_hosts=allowed_hosts,
            credential_env=credential_env,
            cursor_parameter=cursor_parameter,
            page_size_parameter=page_size_parameter,
            page_size=page_size,
            timeout_seconds=timeout_seconds,
            max_response_bytes=max_response_bytes,
        )
        self.endpoint = endpoint
        self.source_type = source_type
        self.tenant_id = tenant_id
        self.source_id = source_id
        self.state_store = state_store
        self.event_store = event_store
        self.dead_letter_path = Path(dead_letter_path).expanduser().resolve()
        self.max_pages_per_run = max_pages_per_run
        self._adapter = self._ADAPTERS[source_type]
        self._clock = clock or utc_now
        if len(self._health_key()) > 512:
            raise HttpPullError("endpoint and identifiers exceed state key limits", code="identity_invalid")

    def run_once(self) -> HttpPullResult:
        started = self._clock()
        self._record_started(started)
        checkpoint = self._load_checkpoint()
        total_records = 0
        total_accepted = 0
        total_duplicates = 0
        total_dead_letters = 0
        total_bytes = 0
        pages = 0
        has_more = False
        try:
            for _ in range(self.max_pages_per_run):
                page = self.transport.fetch(checkpoint)
                pages += 1
                total_bytes += page.bytes_read
                page_result = self._ingest_page(page, checkpoint)
                total_records += page_result[0]
                total_accepted += page_result[1]
                total_duplicates += page_result[2]
                total_dead_letters += page_result[3]
                checkpoint = page.checkpoint
                has_more = page.has_more
                if not has_more:
                    break
        except (HttpPullError, StateStoreError, StorageError, OSError, ValueError) as exc:
            self._record_failure(
                getattr(exc, "code", "http_pull_failed"),
                str(exc),
                timestamp=self._clock(),
            )
            raise
        return HttpPullResult(
            pages=pages,
            records=total_records,
            accepted=total_accepted,
            duplicates=total_duplicates,
            dead_letters=total_dead_letters,
            bytes_read=total_bytes,
            checkpoint=checkpoint,
            has_more=has_more,
        )

    def health(self, *, stale_after_seconds: int = 300) -> dict[str, object]:
        if not 1 <= stale_after_seconds <= 86400 * 30:
            raise HttpPullError("stale_after_seconds is invalid", code="stale_threshold_invalid")
        return self._load_health().present(
            timestamp=self._clock(),
            stale_after_seconds=stale_after_seconds,
            source_state="external",
            source_identity=f"external:{self.endpoint}",
        )

    def _ingest_page(self, page: HttpPage, previous_checkpoint: str) -> tuple[int, int, int, int]:
        if not page.checkpoint or page.checkpoint == previous_checkpoint:
            raise HttpPullError(
                "HTTP pull checkpoint did not advance",
                code="checkpoint_not_advanced",
            )
        events: list[EventEnvelope] = []
        dead_letters: list[dict[str, object]] = []
        for item in page.records:
            try:
                events.append(
                    self._adapter(item, tenant_id=self.tenant_id, source_id=self.source_id)
                )
            except SourceAdapterError as exc:
                dead_letters.append(self._dead_letter(item, str(exc)))
        accepted = 0
        duplicates = 0
        if events:
            accepted, duplicates = self.event_store.put_many(events)
        if dead_letters:
            self._append_dead_letters(dead_letters)
        schema_errors = sum(1 for item in dead_letters if item["kind"] == "schema")
        json_errors = 0
        event_timestamp = max((event.observed_at for event in events), default="")
        health = self._load_health().record_external_success(
            timestamp=self._clock(),
            endpoint=self.endpoint,
            records=len(page.records),
            accepted=accepted,
            duplicates=duplicates,
            schema_errors=schema_errors,
            json_errors=json_errors,
            event_timestamp=event_timestamp,
            has_more=page.has_more,
        )
        try:
            self.state_store.set_many(
                {
                    self._checkpoint_key(): page.checkpoint,
                    self._health_key(): health.to_state_value(),
                }
            )
        except StateStoreError as exc:
            raise HttpPullError(
                "checkpoint state write failed; page will be retried",
                code="state_write_failed",
                retryable=True,
            ) from exc
        return len(page.records), accepted, duplicates, len(dead_letters)

    def _record_started(self, timestamp: datetime) -> None:
        health = self._load_health().record_started(timestamp=timestamp)
        try:
            self.state_store.set(self._health_key(), health.to_state_value())
        except StateStoreError as exc:
            raise HttpPullError(
                "HTTP connector run state write failed",
                code="state_write_failed",
                retryable=True,
            ) from exc

    def _record_failure(self, code: str, message: str, *, timestamp: datetime) -> None:
        health = self._load_health().record_failure(
            timestamp=timestamp,
            error_code=code,
            error_message=message,
        )
        self.state_store.set(self._health_key(), health.to_state_value())

    def _load_checkpoint(self) -> str:
        raw = self.state_store.get(self._checkpoint_key())
        return "" if raw is None else raw

    def _checkpoint_key(self) -> str:
        digest = hashlib.sha256(self.endpoint.encode("utf-8")).hexdigest()
        return f"http-source-checkpoint:{self.source_type}:{self.tenant_id}:{self.source_id}:{digest}"

    def _health_key(self) -> str:
        return health_key(
            source_type=self.source_type,
            tenant_id=self.tenant_id,
            source_id=self.source_id,
            source_path=self.endpoint,
        )

    def _new_health(self) -> ConnectorHealth:
        return ConnectorHealth(
            source_type=self.source_type,
            tenant_id=self.tenant_id,
            source_id=self.source_id,
            source_path=self.endpoint,
            dead_letter_path=str(self.dead_letter_path),
            source_transport="http_json",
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
                source_path=self.endpoint,
                dead_letter_path=str(self.dead_letter_path),
            )
        except ConnectorHealthError:
            return self._new_health()

    def _dead_letter(self, item: Mapping[str, Any], error: str) -> dict[str, object]:
        raw = json.dumps(item, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
        return {
            "kind": "schema",
            "error": error[:256],
            "raw_sha256": "sha256:" + hashlib.sha256(raw).hexdigest(),
            "raw_length": len(raw),
        }

    def _append_dead_letters(self, entries: list[dict[str, object]]) -> None:
        parent = self.dead_letter_path.parent
        parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        _check_regular_target(self.dead_letter_path)
        existing = self._existing_dead_letter_ids()
        with self.dead_letter_path.open("a", encoding="utf-8", newline="\n") as handle:
            appended = 0
            for entry in entries:
                item = {
                    "source_type": self.source_type,
                    "tenant_id": self.tenant_id,
                    "source_id": self.source_id,
                    "source_file": self.endpoint,
                    **entry,
                }
                dead_letter_id = _dead_letter_id(item)
                if dead_letter_id in existing:
                    continue
                item["dead_letter_id"] = dead_letter_id
                handle.write(json.dumps(item, ensure_ascii=True, separators=(",", ":")) + "\n")
                existing.add(dead_letter_id)
                appended += 1
            if appended:
                handle.flush()
                os.fsync(handle.fileno())

    def _existing_dead_letter_ids(self) -> set[str]:
        if not self.dead_letter_path.exists():
            return set()
        result: set[str] = set()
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
        return result


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        raise urllib.error.HTTPError(req.full_url, code, "redirects are not allowed", headers, fp)


def _validate_endpoint(endpoint: str, allowed_hosts: set[str]) -> str:
    if not isinstance(endpoint, str) or not endpoint or len(endpoint) > 2048:
        raise HttpPullError("endpoint is invalid", code="endpoint_invalid")
    parsed = urllib.parse.urlsplit(endpoint)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise HttpPullError("endpoint must be an HTTP(S) URL", code="endpoint_invalid")
    if parsed.username is not None or parsed.password is not None:
        raise HttpPullError("endpoint must not contain credentials", code="endpoint_credentials")
    if parsed.fragment or parsed.query:
        raise HttpPullError("endpoint must not contain query or fragment", code="endpoint_invalid")
    try:
        port = parsed.port
    except ValueError as exc:
        raise HttpPullError("endpoint port is invalid", code="endpoint_invalid") from exc
    host = parsed.hostname.casefold().rstrip(".")
    normalized_allowed = {item.casefold().rstrip(".") for item in allowed_hosts}
    if not normalized_allowed or host not in normalized_allowed:
        raise HttpPullError("endpoint host is not allowlisted", code="host_not_allowed")
    if parsed.scheme != "https":
        loopback = host == "localhost"
        if not loopback:
            try:
                loopback = ipaddress.ip_address(host).is_loopback
            except ValueError:
                loopback = False
        if not loopback:
            raise HttpPullError("non-loopback HTTP endpoints require TLS", code="tls_required")
    if port is not None and not 1 <= port <= 65535:
        raise HttpPullError("endpoint port is invalid", code="endpoint_invalid")
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", "", ""))


def _parse_page(body: bytes) -> HttpPage:
    try:
        value = loads_strict(body)
    except JsonValidationError as exc:
        raise HttpPullError("HTTP response is not valid JSON", code="response_json_invalid") from exc
    if not isinstance(value, dict):
        raise HttpPullError("HTTP response must be a JSON object", code="response_shape_invalid")
    if set(value) != {"records", "checkpoint", "has_more"}:
        raise HttpPullError("HTTP response fields are invalid", code="response_shape_invalid")
    records = value.get("records")
    checkpoint = value.get("checkpoint")
    has_more = value.get("has_more")
    if not isinstance(records, list) or len(records) > _MAX_PAGE_RECORDS:
        raise HttpPullError("HTTP response records are invalid", code="response_records_invalid")
    if any(not isinstance(item, dict) for item in records):
        raise HttpPullError("HTTP response records must be objects", code="response_records_invalid")
    if not isinstance(checkpoint, str) or not checkpoint or len(checkpoint) > 4096:
        raise HttpPullError("HTTP response checkpoint is invalid", code="response_checkpoint_invalid")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in checkpoint):
        raise HttpPullError("HTTP response checkpoint contains control characters", code="response_checkpoint_invalid")
    if not isinstance(has_more, bool):
        raise HttpPullError("HTTP response has_more is invalid", code="response_has_more_invalid")
    return HttpPage(
        records=tuple(records),
        checkpoint=checkpoint,
        has_more=has_more,
        bytes_read=len(body),
    )


def _retry_after(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        parsed = int(value, 10)
    except ValueError:
        return None
    return parsed if 0 <= parsed <= 3600 else None


def _check_regular_target(path: Path) -> None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    except OSError as exc:
        raise HttpPullError("dead-letter path cannot be inspected", code="dead_letter_path_invalid") from exc
    attributes = getattr(info, "st_file_attributes", 0)
    if stat.S_ISLNK(info.st_mode) or attributes & 0x400:
        raise HttpPullError("dead-letter path must not be a symlink", code="dead_letter_path_invalid")
    if not stat.S_ISREG(info.st_mode):
        raise HttpPullError("dead-letter path must be a regular file", code="dead_letter_path_invalid")


def _dead_letter_id(item: Mapping[str, object]) -> str:
    value = "\x00".join(
        (
            str(item.get("source_type", "")),
            str(item.get("tenant_id", "")),
            str(item.get("source_id", "")),
            str(item.get("source_file", "")),
            str(item.get("kind", "")),
            str(item.get("raw_sha256", "")),
        )
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(value).hexdigest()


__all__ = [
    "HttpJsonPullConnector",
    "HttpJsonTransport",
    "HttpPage",
    "HttpPullError",
    "HttpPullResult",
]
