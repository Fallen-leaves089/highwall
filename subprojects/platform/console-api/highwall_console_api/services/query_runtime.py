"""Bounded worker runtime shared by structured hunt and replay."""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeoutError
from typing import TypeVar

from ..errors import DependencyFailure
from ..metrics import record_query_rejection

LOGGER = logging.getLogger("highwall_console_api")

ResultT = TypeVar("ResultT")

#: Bounded worker pool for the query budget. A blocked adapter cannot hold the
#: event loop; the request still returns once the budget is spent.
_QUERY_WORKERS = 4

#: Admission budget: running plus queued queries. The slot is released by the
#: future completion callback, so completion, failure and queued cancellation
#: each return exactly one slot while blocked adapters stay bounded.
_QUERY_MAX_PENDING = 8
_QUERY_SLOTS = threading.BoundedSemaphore(_QUERY_MAX_PENDING)

_QUERY_EXECUTOR = ThreadPoolExecutor(
    max_workers=_QUERY_WORKERS,
    thread_name_prefix="workbench-query",
)


def _release_query_slot(_future: object) -> None:
    """Return the admission slot of a finished, failed or cancelled query."""

    _QUERY_SLOTS.release()


def query_capacity() -> dict[str, int]:
    """Return the current admission budget state."""

    available = getattr(_QUERY_SLOTS, "_value", _QUERY_MAX_PENDING)
    return {"limit": _QUERY_MAX_PENDING, "available": int(available)}


def run_bounded_query(
    operation: Callable[[float], ResultT],
    *,
    deadline: float,
    budget_seconds: float,
) -> ResultT:
    """Run one storage operation under the shared time and capacity budget."""

    if not _QUERY_SLOTS.acquire(timeout=0.5):
        LOGGER.warning(
            "query capacity exhausted: %s pending queries are already running",
            _QUERY_MAX_PENDING,
        )
        record_query_rejection("capacity")
        raise DependencyFailure(
            "The query service is at capacity. Retry in a moment.",
            code="query_capacity",
        )

    def task() -> ResultT:
        return operation(deadline)

    try:
        future = _QUERY_EXECUTOR.submit(task)
    except RuntimeError as exc:
        _QUERY_SLOTS.release()
        record_query_rejection("capacity")
        raise DependencyFailure(
            "The query service is not accepting work right now.",
            code="query_capacity",
        ) from exc

    future.add_done_callback(_release_query_slot)

    try:
        return future.result(timeout=budget_seconds)
    except FutureTimeoutError as exc:
        future.cancel()
        LOGGER.warning("query exceeded its time budget and was abandoned")
        record_query_rejection("timeout")
        raise DependencyFailure(
            "The query exceeded its time budget. Narrow the filters and retry.",
            code="query_timeout",
        ) from exc
