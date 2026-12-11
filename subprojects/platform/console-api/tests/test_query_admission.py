"""Regression tests for the query admission budget.

The regression that matters: a query that is cancelled while it is still
queued must not lose its admission slot. The slot is released by the
completion callback of the future, so it is returned exactly once.
"""

from __future__ import annotations

import logging
import threading
import time
import unittest
from typing import Any

from fastapi.testclient import TestClient

from highwall_console_api.app import create_app
from highwall_console_api.models import TimelineEvent
from highwall_console_api.services import query_capacity
from tests.helpers import build_settings

BLOCK_SECONDS = 3.0


class _CaptureWarnings(logging.Handler):
    """Collect the log records of the package logger."""

    def __init__(self, sink: list[str]) -> None:
        super().__init__()
        self._sink = sink

    def emit(self, record: logging.LogRecord) -> None:
        self._sink.append(record.getMessage())


def wait_for_free_capacity(timeout: float = 20.0) -> int:
    """Wait until every admission slot is free again."""

    limit = query_capacity()["limit"]
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline and query_capacity()["available"] < limit:
        time.sleep(0.05)
    return query_capacity()["available"]


class BlockingRepository:
    """Repository stub whose query blocks and ignores the deadline."""

    def __init__(self, delay: float = BLOCK_SECONDS) -> None:
        self._delay = delay

    def query_events(self, **kwargs: Any) -> list[TimelineEvent]:
        time.sleep(self._delay)
        return []


class QueryAdmissionTests(unittest.TestCase):
    def setUp(self) -> None:
        wait_for_free_capacity()
        self.client: TestClient = TestClient(create_app(build_settings()), raise_server_exceptions=False)
        self.client.app.state.repository = BlockingRepository()

    def tearDown(self) -> None:
        wait_for_free_capacity()

    def _start_query(self) -> threading.Thread:
        def runner() -> None:
            try:
                self.client.post("/api/v1/query", json={"tenant_id": "tenant-demo", "limit": 5})
            except Exception:  # pragma: no cover - the client may be closed
                pass

        thread = threading.Thread(target=runner, daemon=True)
        thread.start()
        return thread

    def test_the_admission_budget_is_fully_available_at_the_start(self) -> None:
        capacity = query_capacity()
        self.assertEqual(capacity["available"], capacity["limit"])

    def test_a_timed_out_queued_query_returns_its_slot(self) -> None:
        """The timeout path cancels a queued future; the slot must survive.

        Four blocked queries occupy every worker. The next request acquires a
        slot, waits in the queue and is cancelled by the timeout. Without the
        completion callback that slot would be lost for the lifetime of the
        process.
        """

        limit = query_capacity()["limit"]
        workers = 4
        short_timeout = build_settings().limits.__class__(query_timeout_ms=400)
        self.client.app.state.settings = build_settings(limits=short_timeout)

        blockers = [self._start_query() for _ in range(workers)]
        time.sleep(0.4)
        self.assertEqual(query_capacity()["available"], limit - workers)

        warnings: list[str] = []
        handler = _CaptureWarnings(warnings)
        logger = logging.getLogger("highwall_console_api")
        logger.addHandler(handler)
        try:
            timed_out = self.client.post("/api/v1/query", json={"tenant_id": "tenant-demo", "limit": 5})
        finally:
            logger.removeHandler(handler)
        self.assertEqual(timed_out.status_code, 503)
        self.assertEqual(timed_out.json()["error"]["code"], "query_timeout")

        # The cancelled query gave its slot back even though it never ran.
        self.assertEqual(query_capacity()["available"], limit - workers)
        # A timeout is not a capacity problem and must not raise the
        # saturation warning.
        self.assertFalse([item for item in warnings if "capacity exhausted" in item])

        for thread in blockers:
            thread.join(timeout=BLOCK_SECONDS + 10)
        self.assertEqual(wait_for_free_capacity(), limit)

        self.client.app.state.settings = build_settings()
        recovered = self.client.post("/api/v1/query", json={"tenant_id": "tenant-demo", "limit": 5})
        self.assertEqual(recovered.status_code, 200)

    def test_a_saturated_service_refuses_new_work_and_recovers(self) -> None:
        limit = query_capacity()["limit"]
        long_timeout = build_settings().limits.__class__(query_timeout_ms=30000)
        self.client.app.state.settings = build_settings(limits=long_timeout)

        blockers = [self._start_query() for _ in range(limit)]
        time.sleep(0.5)
        self.assertEqual(query_capacity()["available"], 0)

        refused = self.client.post("/api/v1/query", json={"tenant_id": "tenant-demo", "limit": 5})
        self.assertEqual(refused.status_code, 503)
        self.assertEqual(refused.json()["error"]["code"], "query_capacity")

        for thread in blockers:
            thread.join(timeout=BLOCK_SECONDS + 10)
        self.assertEqual(wait_for_free_capacity(), limit)

        recovered = self.client.post("/api/v1/query", json={"tenant_id": "tenant-demo", "limit": 5})
        self.assertEqual(recovered.status_code, 200)

    def test_the_capacity_is_reported(self) -> None:
        payload = self.client.get("/api/v1/session").json()["data"]
        self.assertIn("query_capacity", payload)
        self.assertEqual(payload["query_capacity"]["limit"], payload["query_capacity"]["available"])


if __name__ == "__main__":
    unittest.main()
