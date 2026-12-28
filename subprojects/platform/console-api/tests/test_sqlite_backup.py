"""SQLite online backup and atomic restore tests."""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

from highwall_console_api.sqlite_backup import (
    SQLiteBackupError,
    SQLiteRestoreError,
    backup_sqlite,
    restore_sqlite,
    verify_sqlite_backup,
)


class SQLiteBackupTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="workbench-sqlite-backup-")
        self.root = Path(self.temporary.name)
        self.source = self.root / "state.sqlite3"
        self.source_connection = sqlite3.connect(self.source)
        self.source_connection.execute("PRAGMA journal_mode=WAL")
        self.source_connection.execute("PRAGMA wal_autocheckpoint=0")
        self.source_connection.execute(
            "CREATE TABLE checkpoints (tenant_id TEXT, cursor TEXT, PRIMARY KEY (tenant_id))"
        )
        self.source_connection.execute(
            "INSERT INTO checkpoints(tenant_id, cursor) VALUES ('tenant-demo', 'cursor-1')"
        )
        self.source_connection.commit()

    def tearDown(self) -> None:
        self.source_connection.close()
        self.temporary.cleanup()

    def _rows(self, path: Path) -> list[tuple[object, ...]]:
        connection = sqlite3.connect(path)
        try:
            return connection.execute("SELECT tenant_id, cursor FROM checkpoints ORDER BY tenant_id").fetchall()
        finally:
            connection.close()

    def test_online_wal_snapshot_restores_atomically(self) -> None:
        backup = self.root / "state.backup.sqlite3"
        result = backup_sqlite(self.source, backup)
        verified = verify_sqlite_backup(backup)

        self.assertEqual(result.sha256, verified.sha256)
        self.assertGreater(result.page_count, 0)
        self.assertEqual(self._rows(backup), [("tenant-demo", "cursor-1")])

        target = self.root / "restored.sqlite3"
        restored = restore_sqlite(backup, target, confirm=True)
        self.assertEqual(restored.sha256, result.sha256)
        self.assertEqual(self._rows(target), [("tenant-demo", "cursor-1")])

    def test_existing_target_requires_replace_flag(self) -> None:
        backup = self.root / "state.backup.sqlite3"
        backup_sqlite(self.source, backup)
        target = self.root / "target.sqlite3"
        target.write_bytes(b"existing")

        with self.assertRaisesRegex(SQLiteRestoreError, "replace_existing"):
            restore_sqlite(backup, target, confirm=True)

        restore_sqlite(backup, target, confirm=True, replace_existing=True)
        self.assertEqual(self._rows(target), [("tenant-demo", "cursor-1")])

    def test_tampered_backup_is_rejected(self) -> None:
        backup = self.root / "state.backup.sqlite3"
        backup_sqlite(self.source, backup)
        raw = bytearray(backup.read_bytes())
        raw[-1] ^= 0xFF
        backup.write_bytes(bytes(raw))

        with self.assertRaisesRegex(SQLiteRestoreError, "checksum mismatch"):
            verify_sqlite_backup(backup)

    def test_restore_refuses_uncheckpointed_wal_files(self) -> None:
        backup = self.root / "state.backup.sqlite3"
        backup_sqlite(self.source, backup)
        target = self.root / "target.sqlite3"
        Path(str(target) + "-wal").write_bytes(b"stale-wal")

        with self.assertRaisesRegex(SQLiteRestoreError, "WAL files"):
            restore_sqlite(backup, target, confirm=True)

    def test_missing_source_is_rejected_without_creating_target(self) -> None:
        missing = self.root / "missing.sqlite3"
        target = self.root / "backup.sqlite3"

        with self.assertRaises(SQLiteBackupError):
            backup_sqlite(missing, target)

        self.assertFalse(target.exists())
        self.assertFalse(Path(str(target) + ".sha256").exists())


if __name__ == "__main__":
    unittest.main()
