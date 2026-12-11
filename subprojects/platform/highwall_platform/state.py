"""SQLite operational state for restart-safe platform workers."""

from __future__ import annotations

import sqlite3
import stat
import threading
from pathlib import Path
from typing import Mapping

_FILE_ATTRIBUTE_REPARSE_POINT = 0x400


class StateStoreError(RuntimeError):
    """Raised when worker state cannot be read or persisted safely."""


class SQLiteStateStore:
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
                CREATE TABLE IF NOT EXISTS service_state (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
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
