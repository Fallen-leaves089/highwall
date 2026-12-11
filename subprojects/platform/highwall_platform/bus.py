"""Backend-neutral event bus contracts."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, Sequence

from .event import EventEnvelope


class EventBusError(RuntimeError):
    """Base error for event bus operations."""


@dataclass(frozen=True)
class PublishResult:
    published: int
    failed: int = 0


class EventBus(Protocol):
    def publish(self, events: Sequence[EventEnvelope]) -> PublishResult:
        ...

    def health(self) -> dict[str, object]:
        ...

    def close(self) -> None:
        ...
