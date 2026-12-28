"""Tenant-scoped threat intelligence indicator storage."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import sqlite3
import stat
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Mapping

from .event import canonical_timestamp, utc_now
from .jsonutil import JsonValidationError

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])$"
)
_SHA256_RE = re.compile(r"^[a-f0-9]{64}$")
_SEVERITIES = frozenset({"low", "medium", "high", "critical"})
_TYPES = frozenset({"ip", "domain", "sha256"})


class IntelStoreError(RuntimeError):
    """Raised when threat intelligence storage cannot complete safely."""


@dataclass(frozen=True)
class IntelIndicator:
    tenant_id: str
    indicator_type: str
    value: str
    severity: str
    confidence: float
    source: str
    first_seen: str
    last_seen: str
    expires_at: str = ""
    description: str = ""
    tags: tuple[str, ...] = ()
    indicator_id: str = field(init=False)
    created_at: str = field(default_factory=utc_now)

    def __post_init__(self) -> None:
        _safe_id(self.tenant_id, "tenant_id")
        if self.indicator_type not in _TYPES:
            raise IntelStoreError("indicator_type is unsupported")
        normalized = normalize_indicator(self.indicator_type, self.value)
        object.__setattr__(self, "value", normalized)
        if self.severity not in _SEVERITIES:
            raise IntelStoreError("indicator severity is unsupported")
        if isinstance(self.confidence, bool) or not 0 <= self.confidence <= 1:
            raise IntelStoreError("indicator confidence must be between 0 and 1")
        _safe_text(self.source, "source", maximum=256)
        canonical_timestamp(self.first_seen, "first_seen")
        canonical_timestamp(self.last_seen, "last_seen")
        if self.first_seen > self.last_seen:
            raise IntelStoreError("first_seen must not be after last_seen")
        if self.expires_at:
            canonical_timestamp(self.expires_at, "expires_at")
            if self.expires_at < self.first_seen:
                raise IntelStoreError("expires_at must not be before first_seen")
        if len(self.description) > 2000 or any(ord(char) < 0x20 for char in self.description):
            raise IntelStoreError("description is invalid")
        if len(self.tags) > 32:
            raise IntelStoreError("too many indicator tags")
        for tag in self.tags:
            _safe_text(tag, "tag", maximum=64)
        canonical_timestamp(self.created_at, "created_at")
        digest = hashlib.sha256(
            json.dumps(
                {
                    "tenant_id": self.tenant_id,
                    "indicator_type": self.indicator_type,
                    "value": self.value,
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()
        object.__setattr__(self, "indicator_id", "intel_" + digest[:32])

    def to_mapping(self) -> dict[str, object]:
        return {
            "indicator_id": self.indicator_id,
            "tenant_id": self.tenant_id,
            "indicator_type": self.indicator_type,
            "value": self.value,
            "severity": self.severity,
            "confidence": self.confidence,
            "source": self.source,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "expires_at": self.expires_at,
            "description": self.description,
            "tags": list(self.tags),
            "created_at": self.created_at,
        }

    def is_active(self, at: str) -> bool:
        if not self.expires_at:
            return True
        return canonical_timestamp(at, "at") <= self.expires_at


class IntelStore:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path).expanduser().resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        _check_regular_target(self.path)
        self._lock = threading.Lock()
        try:
            self._connection = sqlite3.connect(
                str(self.path),
                timeout=10,
                isolation_level=None,
                check_same_thread=False,
            )
            self._connection.row_factory = sqlite3.Row
            self._connection.execute("PRAGMA journal_mode=WAL")
            self._connection.execute("PRAGMA synchronous=FULL")
            self._connection.execute("PRAGMA trusted_schema=OFF")
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS intel_indicators (
                    indicator_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    indicator_type TEXT NOT NULL,
                    value TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    source TEXT NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(tenant_id, indicator_type, value)
                )
                """
            )
            self._connection.execute(
                "CREATE INDEX IF NOT EXISTS intel_lookup_idx "
                "ON intel_indicators(tenant_id, indicator_type, value)"
            )
        except sqlite3.Error as exc:
            raise IntelStoreError("cannot initialize intel store") from exc

    def put_many(self, indicators: Iterable[IntelIndicator]) -> int:
        materialized = list(indicators)
        if not materialized:
            return 0
        try:
            with self._lock:
                self._connection.execute("BEGIN IMMEDIATE")
                try:
                    for indicator in materialized:
                        self._connection.execute(
                            """
                            INSERT INTO intel_indicators(
                                indicator_id, tenant_id, indicator_type, value,
                                severity, confidence, source, first_seen, last_seen,
                                expires_at, payload, updated_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            ON CONFLICT(indicator_id) DO UPDATE SET
                                severity = excluded.severity,
                                confidence = excluded.confidence,
                                source = excluded.source,
                                first_seen = MIN(first_seen, excluded.first_seen),
                                last_seen = MAX(last_seen, excluded.last_seen),
                                expires_at = excluded.expires_at,
                                payload = excluded.payload,
                                updated_at = excluded.updated_at
                            """,
                            (
                                indicator.indicator_id,
                                indicator.tenant_id,
                                indicator.indicator_type,
                                indicator.value,
                                indicator.severity,
                                indicator.confidence,
                                indicator.source,
                                indicator.first_seen,
                                indicator.last_seen,
                                indicator.expires_at,
                                _json_string(indicator.to_mapping()),
                                indicator.created_at,
                            ),
                        )
                    self._connection.execute("COMMIT")
                except Exception:
                    self._connection.execute("ROLLBACK")
                    raise
        except sqlite3.Error as exc:
            raise IntelStoreError("intel indicator write failed") from exc
        return len(materialized)

    def match(
        self,
        *,
        tenant_id: str,
        values: Mapping[str, Iterable[str]],
        at: str,
    ) -> list[IntelIndicator]:
        _safe_id(tenant_id, "tenant_id")
        canonical_timestamp(at, "at")
        normalized: list[tuple[str, str]] = []
        for indicator_type, items in values.items():
            if indicator_type not in _TYPES:
                continue
            for value in items:
                try:
                    normalized.append((indicator_type, normalize_indicator(indicator_type, value)))
                except IntelStoreError:
                    continue
        if not normalized:
            return []
        clauses = " OR ".join("(indicator_type = ? AND value = ?)" for _ in normalized)
        parameters: list[object] = [tenant_id]
        for item in normalized:
            parameters.extend(item)
        parameters.append(at)
        try:
            with self._lock:
                rows = self._connection.execute(
                    "SELECT payload FROM intel_indicators WHERE tenant_id = ? AND ("
                    + clauses
                    + ") AND (expires_at = '' OR expires_at >= ?)"
                    " ORDER BY severity DESC, confidence DESC, indicator_id",
                    parameters,
                ).fetchall()
            return [_from_payload(str(row["payload"])) for row in rows]
        except (sqlite3.Error, KeyError, TypeError, ValueError, JsonValidationError) as exc:
            raise IntelStoreError("intel indicator match failed") from exc

    def health(self) -> dict[str, object]:
        try:
            with self._lock:
                count = int(self._connection.execute("SELECT COUNT(*) FROM intel_indicators").fetchone()[0])
            return {"status": "ok", "backend": "sqlite", "indicators": count}
        except sqlite3.Error as exc:
            raise IntelStoreError("intel store health check failed") from exc

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def __enter__(self) -> "IntelStore":
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.close()


def normalize_indicator(indicator_type: str, value: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 2048:
        raise IntelStoreError("indicator value is invalid")
    text = value.strip()
    if indicator_type == "ip":
        try:
            return str(ipaddress.ip_address(text))
        except ValueError as exc:
            raise IntelStoreError("IP indicator is invalid") from exc
    if indicator_type == "domain":
        normalized = text.casefold().rstrip(".")
        if not _DOMAIN_RE.fullmatch(normalized):
            raise IntelStoreError("domain indicator is invalid")
        return normalized
    if indicator_type == "sha256":
        normalized = text.casefold()
        if not _SHA256_RE.fullmatch(normalized):
            raise IntelStoreError("sha256 indicator is invalid")
        return normalized
    raise IntelStoreError("indicator type is unsupported")


def indicator_values_from_aliases(aliases: Iterable[Mapping[str, object]]) -> dict[str, set[str]]:
    values: dict[str, set[str]] = {"ip": set(), "domain": set(), "sha256": set()}
    for alias in aliases:
        alias_type = str(alias.get("alias_type", "")).casefold()
        alias_value = str(alias.get("alias_value", ""))
        if alias_type == "address":
            values["ip"].add(alias_value)
        elif alias_type == "domain":
            values["domain"].add(alias_value)
        elif alias_type in {"sha256", "file_hash"}:
            values["sha256"].add(alias_value)
    return {key: value for key, value in values.items() if value}


def _from_payload(payload: str) -> IntelIndicator:
    from .jsonutil import loads_strict

    value = loads_strict(payload)
    if not isinstance(value, dict):
        raise IntelStoreError("stored indicator is not an object")
    return IntelIndicator(
        tenant_id=str(value["tenant_id"]),
        indicator_type=str(value["indicator_type"]),
        value=str(value["value"]),
        severity=str(value["severity"]),
        confidence=float(value["confidence"]),
        source=str(value["source"]),
        first_seen=str(value["first_seen"]),
        last_seen=str(value["last_seen"]),
        expires_at=str(value.get("expires_at", "")),
        description=str(value.get("description", "")),
        tags=tuple(str(item) for item in value.get("tags", [])),
        created_at=str(value.get("created_at", utc_now())),
    )


def _safe_id(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not _ID_RE.fullmatch(value):
        raise IntelStoreError(f"{field_name} is invalid")
    return value


def _safe_text(value: str, field_name: str, *, maximum: int) -> str:
    if not isinstance(value, str) or not value or len(value) > maximum:
        raise IntelStoreError(f"{field_name} must be a non-empty string up to {maximum} characters")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise IntelStoreError(f"{field_name} contains control characters")
    return value


def _check_regular_target(path: Path) -> None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    except OSError as exc:
        raise IntelStoreError("intel store path cannot be inspected") from exc
    attributes = getattr(info, "st_file_attributes", 0)
    if stat.S_ISLNK(info.st_mode) or attributes & 0x400:
        raise IntelStoreError("intel store path must not be a symlink")
    if not stat.S_ISREG(info.st_mode):
        raise IntelStoreError("intel store path must be a regular file")


def _json_string(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


__all__ = [
    "IntelIndicator",
    "IntelStore",
    "IntelStoreError",
    "indicator_values_from_aliases",
    "normalize_indicator",
]
