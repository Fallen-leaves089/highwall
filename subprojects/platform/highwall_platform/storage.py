"""Storage interfaces shared by collectors and telemetry adapters."""

from __future__ import annotations

from typing import Iterable, Protocol

from .event import EventEnvelope


class StorageError(RuntimeError):
    """Base error for event sink failures."""


class EventSink(Protocol):
    def put(self, event: EventEnvelope) -> bool:
        ...

    def put_many(self, events: Iterable[EventEnvelope]) -> tuple[int, int]:
        ...

    def count(self) -> int:
        ...

    def health(self) -> dict[str, object]:
        ...

    def close(self) -> None:
        ...
