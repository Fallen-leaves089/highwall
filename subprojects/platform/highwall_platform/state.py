"""SQLite operational state for restart-safe platform workers."""

from __future__ import annotations

import sqlite3
import stat
import threading
import time
from pathlib import Path
from typing import Mapping

_FILE_ATTRIBUTE_REPARSE_POINT = 0x400


class StateStoreError(RuntimeError):
    """Raised when worker state cannot be read or persisted safely."""


class SQLiteStateStore:
    def __init__(self, path: str | Path, *, read_only: bool = False) -> None:
        self.path = Path(path).expanduser().resolve()
        self.read_only = read_only
        if not read_only:
            self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        _check_regular_target(self.path)
        self._lock = threading.Lock()
        try:
            if read_only:
                if not self.path.exists():
                    raise StateStoreError("state store does not exist")
                self._connection = sqlite3.connect(
                    self.path.as_uri() + "?mode=ro",
                    uri=True,
                    timeout=10,
                    isolation_level=None,
                    check_same_thread=False,
                )
            else:
                self._connection = sqlite3.connect(
                    str(self.path),
                    timeout=10,
                    isolation_level=None,
                    check_same_thread=False,
                )
            self._connection.row_factory = sqlite3.Row
            if not read_only:
                self._connection.execute("PRAGMA journal_mode=WAL")
                self._connection.execute("PRAGMA synchronous=FULL")
            self._connection.execute("PRAGMA trusted_schema=OFF")
            if not read_only:
                self._connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS service_state (
                        key TEXT PRIMARY KEY,
                        value TEXT NOT NULL,
                        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                    )
                    """
                )
                self._connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS worker_leases (
                        name TEXT PRIMARY KEY,
                        owner TEXT NOT NULL,
                        expires_at REAL NOT NULL,
                        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                    )
                    """
                )
        except StateStoreError:
            raise
        except sqlite3.Error as exc:
            raise StateStoreError("cannot initialize state store") from exc

    def get(self, key: str) -> str | None:
        _validate_key(key)
        try:
            with self._lock:
                row = self._connection.execute(
                    "SELECT value FROM service_state WHERE key = ?",
                    (key,),
                ).fetchone()
            return None if row is None else str(row["value"])
        except sqlite3.Error as exc:
            raise StateStoreError("state read failed") from exc

    def set(self, key: str, value: str) -> None:
        self.set_many({key: value})

    def set_many(self, values: Mapping[str, str]) -> None:
        if self.read_only:
            raise StateStoreError("state store is read-only")
        if not values:
            return
        for key, value in values.items():
            _validate_key(key)
            _validate_value(value)
        try:
            with self._lock:
                self._connection.execute("BEGIN IMMEDIATE")
                try:
                    for key, value in values.items():
                        self._connection.execute(
                            """
                            INSERT INTO service_state(key, value, updated_at)
                            VALUES (?, ?, CURRENT_TIMESTAMP)
                            ON CONFLICT(key) DO UPDATE SET
                                value = excluded.value,
                                updated_at = CURRENT_TIMESTAMP
                            """,
                            (key, value),
                        )
                    self._connection.execute("COMMIT")
                except Exception:
                    self._connection.execute("ROLLBACK")
                    raise
        except sqlite3.Error as exc:
            raise StateStoreError("state write failed") from exc

    def list_prefix(self, prefix: str, *, limit: int = 1000) -> dict[str, str]:
        _validate_key(prefix)
        if not 1 <= limit <= 10000:
            raise ValueError("state prefix limit must be between 1 and 10000")
        try:
            with self._lock:
                rows = self._connection.execute(
                    """
                    SELECT key, value
                    FROM service_state
                    WHERE substr(key, 1, ?) = ?
                    ORDER BY key
                    LIMIT ?
                    """,
                    (len(prefix), prefix, limit + 1),
                ).fetchall()
        except sqlite3.Error as exc:
            raise StateStoreError("state prefix read failed") from exc
        if len(rows) > limit:
            raise StateStoreError("state prefix result exceeds limit")
        return {str(row["key"]): str(row["value"]) for row in rows}

    def acquire_lease(
        self,
        name: str,
        owner: str,
        *,
        ttl_seconds: int,
        now: float | None = None,
    ) -> bool:
        self._require_writable()
        _validate_lease(name, owner, ttl_seconds)
        current = time.time() if now is None else now
        expires_at = current + ttl_seconds
        try:
            with self._lock:
                self._connection.execute("BEGIN IMMEDIATE")
                try:
                    row = self._connection.execute(
                        "SELECT owner, expires_at FROM worker_leases WHERE name = ?",
                        (name,),
                    ).fetchone()
                    if row is not None and str(row["owner"]) != owner and float(row["expires_at"]) > current:
                        self._connection.execute("ROLLBACK")
                        return False
                    self._connection.execute(
                        """
                        INSERT INTO worker_leases(name, owner, expires_at, updated_at)
                        VALUES (?, ?, ?, CURRENT_TIMESTAMP)
                        ON CONFLICT(name) DO UPDATE SET
                            owner = excluded.owner,
                            expires_at = excluded.expires_at,
                            updated_at = CURRENT_TIMESTAMP
                        """,
                        (name, owner, expires_at),
                    )
                    self._connection.execute("COMMIT")
                    return True
                except Exception:
                    self._connection.execute("ROLLBACK")
                    raise
        except sqlite3.Error as exc:
            raise StateStoreError("worker lease acquisition failed") from exc

    def renew_lease(
        self,
        name: str,
        owner: str,
        *,
        ttl_seconds: int,
        now: float | None = None,
    ) -> bool:
        self._require_writable()
        _validate_lease(name, owner, ttl_seconds)
        current = time.time() if now is None else now
        try:
            with self._lock:
                cursor = self._connection.execute(
                    """
                    UPDATE worker_leases
                    SET expires_at = ?, updated_at = CURRENT_TIMESTAMP
                    WHERE name = ? AND owner = ? AND expires_at > ?
                    """,
                    (current + ttl_seconds, name, owner, current),
                )
                return cursor.rowcount == 1
        except sqlite3.Error as exc:
            raise StateStoreError("worker lease renewal failed") from exc

    def release_lease(self, name: str, owner: str) -> None:
        self._require_writable()
        _validate_lease(name, owner, 1)
        try:
            with self._lock:
                self._connection.execute(
                    "DELETE FROM worker_leases WHERE name = ? AND owner = ?",
                    (name, owner),
                )
        except sqlite3.Error as exc:
            raise StateStoreError("worker lease release failed") from exc

    def _require_writable(self) -> None:
        if self.read_only:
            raise StateStoreError("state store is read-only")

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def __enter__(self) -> "SQLiteStateStore":
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.close()


def _validate_key(key: str) -> None:
    if not isinstance(key, str) or not key or len(key) > 512:
        raise ValueError("state key must be a non-empty string up to 512 characters")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in key):
        raise ValueError("state key contains control characters")


def _validate_value(value: str) -> None:
    if not isinstance(value, str):
        raise ValueError("state value must be a string")
    if len(value.encode("utf-8")) > 1024 * 1024:
        raise ValueError("state value is too large")


def _validate_lease(name: str, owner: str, ttl_seconds: int) -> None:
    for field_name, value, maximum in (
        ("lease name", name, 256),
        ("lease owner", owner, 256),
    ):
        if not isinstance(value, str) or not value or len(value) > maximum:
            raise ValueError(f"{field_name} must be a non-empty string up to {maximum} characters")
        if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
            raise ValueError(f"{field_name} contains control characters")
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or not 1 <= ttl_seconds <= 86400:
        raise ValueError("lease ttl_seconds must be between 1 and 86400")


def _check_regular_target(path: Path) -> None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    except OSError as exc:
        raise StateStoreError("state store path cannot be inspected") from exc
    attributes = getattr(info, "st_file_attributes", 0)
    if stat.S_ISLNK(info.st_mode) or attributes & _FILE_ATTRIBUTE_REPARSE_POINT:
        raise StateStoreError("state store path must not be a symbolic link or reparse point")
    if not stat.S_ISREG(info.st_mode):
        raise StateStoreError("state store path must be a regular file")
