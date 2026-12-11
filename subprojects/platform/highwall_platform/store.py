"""Bounded SQLite event store for the M1 platform reference profile."""

from __future__ import annotations

import os
import secrets
import sqlite3
import stat
import threading
from pathlib import Path
from typing import Iterable

from .event import EventEnvelope
from .storage import StorageError

_FILE_ATTRIBUTE_REPARSE_POINT = 0x400


class EventStoreError(StorageError):
    """Raised when the local event store cannot be used safely."""


class EventStore:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path).expanduser().resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._check_regular_target(self.path)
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
            self._connection.execute("PRAGMA foreign_keys=ON")
            self._connection.execute("PRAGMA trusted_schema=OFF")
            self._connection.execute(
                """
                CREATE TABLE IF NOT EXISTS events (
                    event_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    source_id TEXT NOT NULL,
                    source_type TEXT NOT NULL,
                    event_class TEXT NOT NULL,
                    observed_at TEXT NOT NULL,
                    ingested_at TEXT NOT NULL,
                    integrity_digest TEXT NOT NULL,
                    payload TEXT NOT NULL
                )
                """
            )
            self._connection.execute(
                "CREATE INDEX IF NOT EXISTS events_time_idx ON events(observed_at, event_id)"
            )
            self._connection.execute(
                "CREATE INDEX IF NOT EXISTS events_source_time_idx "
                "ON events(source_id, observed_at, event_id)"
            )
        except sqlite3.Error as exc:
            raise EventStoreError("cannot initialize event store") from exc

    def put(self, event: EventEnvelope) -> bool:
        payload = event.to_json()
        try:
            with self._lock:
                cursor = self._connection.execute(
                    """
                    INSERT OR IGNORE INTO events(
                        event_id, tenant_id, source_id, source_type, event_class,
                        observed_at, ingested_at, integrity_digest, payload
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        event.event_id,
                        event.tenant_id,
                        event.source_id,
                        event.source_type,
                        event.event_class,
                        event.observed_at,
                        event.ingested_at,
                        event.integrity_digest,
                        payload,
                    ),
                )
                return cursor.rowcount == 1
        except sqlite3.Error as exc:
            raise EventStoreError("event store write failed") from exc

    def put_many(self, events: Iterable[EventEnvelope]) -> tuple[int, int]:
        inserted = 0
        duplicates = 0
        try:
            with self._lock:
                self._connection.execute("BEGIN IMMEDIATE")
                try:
                    for event in events:
                        cursor = self._connection.execute(
                            """
                            INSERT OR IGNORE INTO events(
                                event_id, tenant_id, source_id, source_type, event_class,
                                observed_at, ingested_at, integrity_digest, payload
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                event.event_id,
                                event.tenant_id,
                                event.source_id,
                                event.source_type,
                                event.event_class,
                                event.observed_at,
                                event.ingested_at,
                                event.integrity_digest,
                                event.to_json(),
                            ),
                        )
                        if cursor.rowcount == 1:
                            inserted += 1
                        else:
                            duplicates += 1
                    self._connection.execute("COMMIT")
                except Exception:
                    self._connection.execute("ROLLBACK")
                    raise
        except sqlite3.Error as exc:
            raise EventStoreError("event store batch write failed") from exc
        return inserted, duplicates

    def count(self) -> int:
        try:
            with self._lock:
                row = self._connection.execute("SELECT COUNT(*) AS count FROM events").fetchone()
            return int(row["count"])
        except sqlite3.Error as exc:
            raise EventStoreError("event store count failed") from exc

    def health(self) -> dict[str, object]:
        try:
            with self._lock:
                row = self._connection.execute(
                    """
                    SELECT COUNT(*) AS count, MAX(observed_at) AS latest_observed_at
                    FROM events
                    """
                ).fetchone()
            return {
                "status": "ok",
                "count": int(row["count"]),
                "latest_observed_at": row["latest_observed_at"] or "",
            }
        except sqlite3.Error as exc:
            raise EventStoreError("event store health check failed") from exc

    def export_jsonl(self, output: str | Path) -> int:
        output_path = Path(output).expanduser().resolve()
        if output_path == self.path:
            raise EventStoreError("export path must not overwrite the event database")
        output_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._check_regular_target(output_path)
        temporary = output_path.with_name(
            f".{output_path.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
        )
        count = 0
        try:
            with self._lock:
                rows = self._connection.execute(
                    "SELECT payload FROM events ORDER BY observed_at, event_id"
                ).fetchall()
            with temporary.open("x", encoding="utf-8", newline="\n") as handle:
                for row in rows:
                    handle.write(str(row["payload"]))
                    handle.write("\n")
                    count += 1
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, output_path)
            return count
        except (OSError, sqlite3.Error) as exc:
            try:
                temporary.unlink()
            except OSError:
                pass
            raise EventStoreError("event store export failed") from exc

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def __enter__(self) -> "EventStore":
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.close()

    @staticmethod
    def _check_regular_target(path: Path) -> None:
        try:
            info = path.lstat()
        except FileNotFoundError:
            return
        except OSError as exc:
            raise EventStoreError("event store path cannot be inspected") from exc
        attributes = getattr(info, "st_file_attributes", 0)
        if stat.S_ISLNK(info.st_mode) or attributes & _FILE_ATTRIBUTE_REPARSE_POINT:
            raise EventStoreError("event store path must not be a symbolic link or reparse point")
        if not stat.S_ISREG(info.st_mode):
            raise EventStoreError("event store path must be a regular file")
