from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from highwall_platform.bus import PublishResult
from highwall_platform.event import build_event
from highwall_platform.query import (
    EventFilter,
    QueryError,
    ReplayService,
    SQLiteEventQueryService,
)
from highwall_platform.store import EventStore


def _event(event_id: str, *, source_id: str = "edge-main", event_class: str = "http_activity"):
    return build_event(
        event_id=event_id,
        tenant_id="tenant_demo",
        source_id=source_id,
        source_type="highwall.edge",
        event_class=event_class,
        observed_at="2026-12-09T04:45:00Z",
        entities={"asset": "asset_public_web"},
    )


class QueryAndReplayTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.database = Path(self.temp.name) / "events.sqlite3"
        with EventStore(self.database) as store:
            store.put_many(
                [
                    _event("evt_aaaaaaaa"),
                    _event("evt_bbbbbbbb", source_id="edge-other"),
                    _event("evt_cccccccc", event_class="deception_hit"),
                ]
            )

    def test_sqlite_filtering_and_limit(self) -> None:
        with SQLiteEventQueryService(self.database) as query:
            all_events = query.query_events(EventFilter("tenant_demo"))
            self.assertEqual(len(all_events), 3)
            source_events = query.query_events(EventFilter("tenant_demo", source_id="edge-main"))
            self.assertEqual(
                [event.event_id for event in source_events],
                ["evt_aaaaaaaa", "evt_cccccccc"],
            )
            class_events = query.query_events(
                EventFilter("tenant_demo", event_class="deception_hit")
            )
            self.assertEqual([event.event_id for event in class_events], ["evt_cccccccc"])
            limited = query.query_events(EventFilter("tenant_demo", limit=2))
            self.assertEqual(len(limited), 2)

    def test_invalid_filter_is_rejected(self) -> None:
        with self.assertRaises(QueryError):
            EventFilter("")
        with self.assertRaises(QueryError):
            EventFilter("tenant_demo", event_class="unsupported")
        with self.assertRaises(QueryError):
            EventFilter("tenant_demo", start_time="2026-12-09T05:00:00Z", end_time="2026-12-09T04:00:00Z")

    def test_replay_dry_run_and_publish(self) -> None:
        bus = _FakeBus()
        with SQLiteEventQueryService(self.database) as query:
            service = ReplayService(query, bus)
            dry_run = service.replay(EventFilter("tenant_demo"), dry_run=True)
            self.assertEqual(dry_run.matched, 3)
            self.assertEqual(bus.events, [])
            replayed = service.replay(EventFilter("tenant_demo", limit=2), dry_run=False)
            self.assertEqual(replayed.matched, 2)
            self.assertEqual(replayed.replayed, 2)
            self.assertEqual(len(bus.events), 2)


class _FakeBus:
    def __init__(self) -> None:
        self.events = []

    def publish(self, events):
        self.events.extend(events)
        return PublishResult(published=len(events))

    def health(self):
        return {"status": "ok"}

    def close(self):
        return None


if __name__ == "__main__":
    unittest.main()
