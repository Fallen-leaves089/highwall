"""Real PostgreSQL backup, restore and integrity tests."""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path

try:
    import psycopg
except ImportError:
    psycopg = None  # type: ignore[assignment]

from highwall_console_api.fixtures import load_bundle
from highwall_console_api.models import Severity
from highwall_console_api.postgres_backup import (
    RestoreError,
    backup_postgres,
    read_verified_backup,
    restore_postgres,
)
from highwall_console_api.repositories.control_postgres import PostgresWorkbenchControlStore
from tests.helpers import FIXTURE_DIR

TEST_DSN = os.environ.get("WORKBENCH_TEST_POSTGRES_DSN", "").strip()


@unittest.skipUnless(
    TEST_DSN and psycopg is not None,
    "set WORKBENCH_TEST_POSTGRES_DSN and install the PostgreSQL extra",
)
class PostgresBackupTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="workbench-backup-")
        self.temp_path = Path(self.temporary.name)
        self.store = PostgresWorkbenchControlStore(TEST_DSN)
        self.connection = psycopg.connect(TEST_DSN)
        self._clear_business_rows()
        self._seed()

    def tearDown(self) -> None:
        self._clear_business_rows()
        self.connection.close()
        self.store.close()
        self.temporary.cleanup()

    def _clear_business_rows(self) -> None:
        self.connection.execute(
            """
            TRUNCATE workbench_audit_log, workbench_saved_queries,
                     workbench_response_executions, workbench_approvals,
                     workbench_cases
            """
        )
        self.connection.commit()

    def _seed(self) -> None:
        self.store.create_case(
            case_id="case-backup-1",
            tenant_id="tenant-demo",
            title="Backup case",
            summary="Must survive restore",
            severity=Severity.high,
            owner="analyst",
            affected_entity_ids=["device-1"],
            evidence_count=2,
            tenant_ids=("tenant-demo",),
        )
        bundle = load_bundle(FIXTURE_DIR)
        approval = next(item for item in bundle.approvals if item.approval_id == "apr-2026-0041")
        self.store.create_approval(approval, tenant_ids=("tenant-demo",))
        self.store.save_query(
            name="backup query",
            parameters={"limit": 25},
            actor="analyst",
            tenant_id="tenant-demo",
        )
        self.connection.execute(
            """
            INSERT INTO workbench_audit_log(
                audit_id, request_id, actor, role, action, scope, object_id,
                old_summary, new_summary, result, created_at
            ) VALUES (
                'aud-backup-1', 'req-backup-1', 'analyst', 'analyst',
                'case.created', 'case', 'case-backup-1', '', '', 'success',
                CURRENT_TIMESTAMP
            )
            """
        )
        self.connection.commit()

    def _rewrite_backup(self, path: Path, payload: dict[str, object]) -> None:
        compressed = gzip.compress(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"),
            mtime=0,
        )
        path.write_bytes(compressed)
        digest = hashlib.sha256(compressed).hexdigest()
        path.with_name(path.name + ".sha256").write_text(
            f"{digest}  {path.name}\n",
            encoding="ascii",
            newline="\n",
        )

    def test_backup_restore_round_trip_requires_replace_for_nonempty_target(self) -> None:
        target = self.temp_path / "control.json.gz"
        backup = backup_postgres(TEST_DSN, target)

        self.assertEqual(backup.row_counts["workbench_cases"], 1)
        self.assertEqual(backup.row_counts["workbench_approvals"], 1)
        self.assertEqual(backup.row_counts["workbench_saved_queries"], 1)
        self.assertEqual(backup.row_counts["workbench_audit_log"], 1)
        self.assertTrue(target.with_name(target.name + ".sha256").is_file())

        self.connection.execute("UPDATE workbench_cases SET owner = 'tampered'")
        self.connection.commit()
        with self.assertRaisesRegex(RestoreError, "replace_existing"):
            restore_postgres(TEST_DSN, target, confirm=True)
        self.assertEqual(
            self.connection.execute("SELECT owner FROM workbench_cases").fetchone()[0],
            "tampered",
        )
        self.connection.commit()

    def test_empty_migrated_target_restores_without_replace_flag(self) -> None:
        target = self.temp_path / "empty-target.json.gz"
        backup = backup_postgres(TEST_DSN, target)
        self._clear_business_rows()

        restored = restore_postgres(TEST_DSN, target, confirm=True)

        self.assertEqual(restored.row_counts["workbench_cases"], 1)
        self.assertEqual(
            self.connection.execute("SELECT count(*) FROM workbench_cases").fetchone()[0],
            1,
        )
        self.connection.commit()

        restored = restore_postgres(
            TEST_DSN,
            target,
            confirm=True,
            replace_existing=True,
        )
        self.assertEqual(restored.sha256, backup.sha256)
        self.assertEqual(
            self.connection.execute("SELECT owner FROM workbench_cases").fetchone()[0],
            "analyst",
        )
        self.assertEqual(
            self.connection.execute("SELECT count(*) FROM workbench_audit_log").fetchone()[0],
            1,
        )
        self.connection.commit()

    def test_tampered_backup_is_rejected_before_database_changes(self) -> None:
        target = self.temp_path / "tampered.json.gz"
        backup_postgres(TEST_DSN, target)
        raw = bytearray(target.read_bytes())
        raw[-1] ^= 0xFF
        target.write_bytes(bytes(raw))

        with self.assertRaisesRegex(RestoreError, "checksum mismatch"):
            read_verified_backup(target)

    def test_restore_rolls_back_all_changes_if_an_insert_fails(self) -> None:
        target = self.temp_path / "invalid-rows.json.gz"
        backup_postgres(TEST_DSN, target)
        payload = read_verified_backup(target)
        rows = payload["tables"]["workbench_cases"]
        rows.append(dict(rows[0]))
        self._rewrite_backup(target, payload)
        self.connection.execute("UPDATE workbench_cases SET owner = 'before-failed-restore'")
        self.connection.commit()

        with self.assertRaisesRegex(RestoreError, "rolled back"):
            restore_postgres(
                TEST_DSN,
                target,
                confirm=True,
                replace_existing=True,
            )

        self.assertEqual(
            self.connection.execute("SELECT owner FROM workbench_cases").fetchone()[0],
            "before-failed-restore",
        )
        self.assertEqual(
            self.connection.execute("SELECT count(*) FROM workbench_cases").fetchone()[0],
            1,
        )
        self.connection.commit()

    def test_restore_rejects_a_different_migration_catalog(self) -> None:
        target = self.temp_path / "incompatible.json.gz"
        backup_postgres(TEST_DSN, target)
        payload = read_verified_backup(target)
        payload["migrations"][0]["checksum"] = "0" * 64
        self._rewrite_backup(target, payload)

        with self.assertRaisesRegex(RestoreError, "migration catalog"):
            restore_postgres(
                TEST_DSN,
                target,
                confirm=True,
                replace_existing=True,
            )


if __name__ == "__main__":
    unittest.main()
