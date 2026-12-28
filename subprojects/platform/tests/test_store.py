from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from highwall_platform.event import build_event
from highwall_platform.store import EventStore, EventStoreError


def _event(event_id: str, observed_at: str = "2026-12-07T10:00:00Z"):
    return build_event(
        event_id=event_id,
        tenant_id="tenant_demo",
        source_id="edge-main",
        source_type="highwall.edge",
        event_class="http_activity",
        observed_at=observed_at,
        request_id="request_123",
        entities={"asset": "asset_public_web"},
    )


class EventStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)

    def test_duplicate_event_is_idempotent(self) -> None:
        event = _event("evt_12345678")
        with EventStore(self.directory / "events.sqlite3") as store:
            self.assertTrue(store.put(event))
            self.assertFalse(store.put(event))
            self.assertEqual(store.count(), 1)
            self.assertEqual(store.health()["count"], 1)

    def test_export_jsonl_is_sorted_and_round_trippable(self) -> None:
        first = _event("evt_aaaaaaaa", "2026-12-07T11:00:00Z")
        second = _event("evt_bbbbbbbb", "2026-12-07T10:00:00Z")
        with EventStore(self.directory / "events.sqlite3") as store:
            store.put_many([first, second])
            output = self.directory / "events.jsonl"
            self.assertEqual(store.export_jsonl(output), 2)
        lines = [json.loads(line) for line in output.read_text(encoding="utf-8").splitlines()]
        self.assertEqual([line["event_id"] for line in lines], ["evt_bbbbbbbb", "evt_aaaaaaaa"])

    def test_export_cannot_overwrite_database(self) -> None:
        path = self.directory / "events.sqlite3"
        with EventStore(path) as store:
            store.put(_event("evt_cccccccc"))
            with self.assertRaises(EventStoreError):
                store.export_jsonl(path)


if __name__ == "__main__":
    unittest.main()
