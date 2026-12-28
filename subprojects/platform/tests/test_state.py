from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from highwall_platform.state import SQLiteStateStore, StateStoreError


class StateStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "state.sqlite3"

    def test_values_persist_across_reopen(self) -> None:
        with SQLiteStateStore(self.path) as store:
            store.set("cursor:a", '{"offset":1}')
            store.set_many({"cursor:b": "2", "cursor:c": "3"})
            self.assertEqual(store.get("cursor:b"), "2")
        with SQLiteStateStore(self.path) as store:
            self.assertEqual(store.get("cursor:a"), '{"offset":1}')
            self.assertEqual(store.get("missing"), None)

    def test_prefix_listing_and_read_only_access(self) -> None:
        with SQLiteStateStore(self.path) as store:
            store.set_many({"health:a": "1", "health:b": "2", "cursor:c": "3"})
        with SQLiteStateStore(self.path, read_only=True) as store:
            self.assertEqual(store.list_prefix("health:"), {"health:a": "1", "health:b": "2"})
            with self.assertRaisesRegex(StateStoreError, "read-only"):
                store.set("health:c", "4")

    def test_read_only_missing_store_is_not_created(self) -> None:
        path = Path(self.temp.name) / "missing.sqlite3"
        with self.assertRaisesRegex(StateStoreError, "does not exist"):
            SQLiteStateStore(path, read_only=True)
        self.assertFalse(path.exists())

    def test_worker_lease_is_exclusive_renewable_and_expires(self) -> None:
        with SQLiteStateStore(self.path) as store:
            self.assertTrue(store.acquire_lease("connector-runtime", "owner-a", ttl_seconds=30, now=100.0))
            self.assertFalse(store.acquire_lease("connector-runtime", "owner-b", ttl_seconds=30, now=110.0))
            self.assertTrue(store.renew_lease("connector-runtime", "owner-a", ttl_seconds=30, now=120.0))
            self.assertFalse(store.renew_lease("connector-runtime", "owner-b", ttl_seconds=30, now=120.0))
            self.assertTrue(store.acquire_lease("connector-runtime", "owner-b", ttl_seconds=30, now=151.0))
            store.release_lease("connector-runtime", "owner-b")
            self.assertTrue(store.acquire_lease("connector-runtime", "owner-c", ttl_seconds=30, now=151.0))

    def test_invalid_keys_and_values_are_rejected(self) -> None:
        with SQLiteStateStore(self.path) as store:
            with self.assertRaisesRegex(ValueError, "key"):
                store.set("", "value")
            with self.assertRaisesRegex(ValueError, "control"):
                store.set("bad\x00key", "value")
            with self.assertRaisesRegex(ValueError, "too large"):
                store.set("key", "x" * (1024 * 1024 + 1))


if __name__ == "__main__":
    unittest.main()
