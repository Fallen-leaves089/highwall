"""Bounded event query and replay services."""

from __future__ import annotations

import sqlite3
import stat
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from .bus import EventBus
from .event import EVENT_CLASSES, EventEnvelope, canonical_timestamp
from .jsonutil import JsonValidationError, loads_strict

_FILE_ATTRIBUTE_REPARSE_POINT = 0x400


class QueryError(RuntimeError):
    """Raised when event query or replay fails."""


@dataclass(frozen=True)
class EventFilter:
    tenant_id: str
    source_id: str = ""
    event_class: str = ""
    entity_id: str = ""
    keyword: str = ""
    start_time: str = ""
    end_time: str = ""
    limit: int = 100
    deadline: float | None = None

    def __post_init__(self) -> None:
        if not self.tenant_id or len(self.tenant_id) > 128:
            raise QueryError("tenant_id is required and must be up to 128 characters")
        if self.source_id and len(self.source_id) > 128:
            raise QueryError("source_id must be up to 128 characters")
        if self.event_class and self.event_class not in EVENT_CLASSES:
            raise QueryError("event_class is unsupported")
        if len(self.entity_id) > 128:
            raise QueryError("entity_id must be up to 128 characters")
        if len(self.keyword) > 256:
            raise QueryError("keyword must be up to 256 characters")
        if not 1 <= self.limit <= 10_000:
            raise QueryError("limit must be between 1 and 10000")
        start = canonical_timestamp(self.start_time, "start_time") if self.start_time else ""
        end = canonical_timestamp(self.end_time, "end_time") if self.end_time else ""
        if start and end and start > end:
            raise QueryError("start_time must not be after end_time")
        object.__setattr__(self, "start_time", start)
        object.__setattr__(self, "end_time", end)


class EventQueryService(Protocol):
    def query_events(self, query: EventFilter) -> list[EventEnvelope]:
        ...


@dataclass(frozen=True)
class ReplayResult:
    matched: int
    replayed: int
    duplicates: int
    dry_run: bool


class SQLiteEventQueryService:
    def __init__(self, database: str | Path) -> None:
        self.path = Path(database).expanduser().resolve()
        if not self.path.is_file():
            raise QueryError("SQLite event database does not exist")
        _check_regular_file(self.path)
        self._lock = threading.Lock()
        try:
            self._connection = sqlite3.connect(
                self.path.as_uri() + "?mode=ro",
                uri=True,
                check_same_thread=False,
            )
            self._connection.row_factory = sqlite3.Row
        except sqlite3.Error as exc:
            raise QueryError("cannot open SQLite event database") from exc

    def query_events(self, query: EventFilter) -> list[EventEnvelope]:
        clauses = ["tenant_id = ?"]
        parameters: list[object] = [query.tenant_id]
        if query.source_id:
            clauses.append("source_id = ?")
            parameters.append(query.source_id)
        if query.event_class:
            clauses.append("event_class = ?")
            parameters.append(query.event_class)
        if query.start_time:
            clauses.append("observed_at >= ?")
            parameters.append(query.start_time)
        if query.end_time:
            clauses.append("observed_at <= ?")
            parameters.append(query.end_time)
        parameters.append(query.limit)
        sql = (
            "SELECT payload FROM events WHERE "
            + " AND ".join(clauses)
            + " ORDER BY observed_at, event_id LIMIT ?"
        )
        try:
            with self._lock:
                rows = self._connection.execute(sql, parameters).fetchall()
            events: list[EventEnvelope] = []
            for row in rows:
                value = loads_strict(str(row["payload"]))
                if not isinstance(value, dict):
                    raise JsonValidationError("stored event payload is not an object")
                events.append(EventEnvelope.from_mapping(value))
            return events
        except (sqlite3.Error, JsonValidationError, ValueError) as exc:
            raise QueryError("SQLite event query failed") from exc

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def __enter__(self) -> "SQLiteEventQueryService":
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.close()


class ReplayService:
    def __init__(self, source: EventQueryService, bus: EventBus) -> None:
        self.source = source
        self.bus = bus

    def replay(self, query: EventFilter, *, dry_run: bool = True) -> ReplayResult:
        events = self.source.query_events(query)
        if dry_run or not events:
            return ReplayResult(
                matched=len(events),
                replayed=0,
                duplicates=0,
                dry_run=dry_run,
            )
        result = self.bus.publish(events)
        return ReplayResult(
            matched=len(events),
            replayed=result.published,
            duplicates=0,
            dry_run=False,
        )


def _check_regular_file(path: Path) -> None:
    try:
        info = path.lstat()
    except OSError as exc:
        raise QueryError("SQLite event database cannot be inspected") from exc
    attributes = getattr(info, "st_file_attributes", 0)
    if stat.S_ISLNK(info.st_mode) or attributes & _FILE_ATTRIBUTE_REPARSE_POINT:
        raise QueryError("SQLite event database must not be a symbolic link or reparse point")
    if not stat.S_ISREG(info.st_mode):
        raise QueryError("SQLite event database must be a regular file")
