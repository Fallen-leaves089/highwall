from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from highwall_platform.state import SQLiteStateStore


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
