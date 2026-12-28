"""Real PostgreSQL migration-ledger tests."""

from __future__ import annotations

import os
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor

try:
    import psycopg
except ImportError:  # Optional PostgreSQL extra is not installed in the default job.
    psycopg = None  # type: ignore[assignment]

from highwall_console_api.migrations import (
    Migration,
    MigrationError,
    apply_postgres_migrations,
    workbench_migrations,
)

TEST_DSN = os.environ.get("WORKBENCH_TEST_POSTGRES_DSN", "").strip()


@unittest.skipUnless(
    TEST_DSN and psycopg is not None,
    "set WORKBENCH_TEST_POSTGRES_DSN and install the PostgreSQL extra",
)
class PostgresMigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.schema = f"migration_{uuid.uuid4().hex[:12]}"
        self.admin = psycopg.connect(TEST_DSN, autocommit=True)
        self.admin.execute(f'CREATE SCHEMA "{self.schema}"')
        self.connection = self._schema_connection()

    def tearDown(self) -> None:
        self.connection.close()
        self.admin.execute(f'DROP SCHEMA IF EXISTS "{self.schema}" CASCADE')
        self.admin.close()

    def _schema_connection(self):
        connection = psycopg.connect(TEST_DSN)
        connection.execute(f'SET search_path TO "{self.schema}"')
        connection.commit()
        return connection

    def _tables(self) -> set[str]:
        rows = self.connection.execute(
            """
            SELECT table_name
            FROM information_schema.tables
            WHERE table_schema = current_schema()
            """
        ).fetchall()
        self.connection.commit()
        return {str(row[0]) for row in rows}

    def test_fresh_database_applies_and_repeats_idempotently(self) -> None:
        first = apply_postgres_migrations(self.connection)
        second = apply_postgres_migrations(self.connection)

        self.assertEqual(
            [migration.label for migration in first],
            ["control@0001:workbench control baseline", "audit@0001:workbench audit baseline"],
        )
        self.assertEqual(second, [])
        self.assertTrue(
            {
                "workbench_schema_migrations",
                "workbench_cases",
                "workbench_approvals",
                "workbench_response_executions",
                "workbench_saved_queries",
                "workbench_audit_log",
            }
            <= self._tables()
        )

    def test_existing_unversioned_schema_is_adopted_without_losing_rows(self) -> None:
        for migration in workbench_migrations():
            for statement in migration.statements:
                self.connection.execute(statement)
        self.connection.execute(
            """
            INSERT INTO workbench_cases(
                tenant_id, case_id, title, summary, advisory, severity, status, owner,
                affected_entity_ids, evidence_count, created_at, updated_at, version
            ) VALUES (
                'tenant-demo', 'case-old', 'Old case', '', '', 'high', 'open', 'analyst',
                '[]'::jsonb, 0, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 1
            )
            """
        )
        self.connection.execute(
            """
            INSERT INTO workbench_audit_log(
                audit_id, request_id, actor, role, action, scope, object_id,
                old_summary, new_summary, result, created_at
            ) VALUES (
                'aud-old', 'req-old', 'analyst', 'analyst', 'case.created', 'case',
                'case-old', '', '', 'success', CURRENT_TIMESTAMP
            )
            """
        )
        self.connection.commit()

        applied = apply_postgres_migrations(self.connection)

        self.assertEqual(len(applied), 2)
        case_count = self.connection.execute("SELECT count(*) FROM workbench_cases").fetchone()[0]
        audit_count = self.connection.execute("SELECT count(*) FROM workbench_audit_log").fetchone()[0]
        self.assertEqual((case_count, audit_count), (1, 1))

    def test_tampered_migration_checksum_fails_closed(self) -> None:
        apply_postgres_migrations(self.connection)
        self.connection.execute(
            "UPDATE workbench_schema_migrations SET checksum = 'tampered' WHERE component = 'control'"
        )
        self.connection.commit()

        with self.assertRaisesRegex(MigrationError, "checksum mismatch"):
            apply_postgres_migrations(self.connection)

    def test_failed_migration_rolls_back_new_objects_and_leaves_applied_rows(self) -> None:
        apply_postgres_migrations(self.connection)
        failing = Migration(
            component="test",
            version=1,
            name="failing migration",
            statements=(
                "CREATE TABLE migration_rollback_probe (id INTEGER PRIMARY KEY)",
                "SELECT * FROM missing_migration_target",
            ),
        )

        with self.assertRaises(psycopg.errors.UndefinedTable):
            apply_postgres_migrations(
                self.connection,
                components=("test",),
                migrations=(failing,),
            )

        self.assertNotIn("migration_rollback_probe", self._tables())
        ledger_count = self.connection.execute(
            "SELECT count(*) FROM workbench_schema_migrations"
        ).fetchone()[0]
        self.connection.commit()
        self.assertEqual(ledger_count, 2)

    def test_concurrent_initializers_apply_each_migration_once(self) -> None:
        def apply_in_new_connection() -> list[Migration]:
            connection = self._schema_connection()
            try:
                return apply_postgres_migrations(connection)
            finally:
                connection.close()

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _index: apply_in_new_connection(), range(2)))

        labels = sorted(migration.label for applied in results for migration in applied)
        self.assertEqual(
            labels,
            ["audit@0001:workbench audit baseline", "control@0001:workbench control baseline"],
        )
        ledger_count = self.connection.execute(
            "SELECT count(*) FROM workbench_schema_migrations"
        ).fetchone()[0]
        self.connection.commit()
        self.assertEqual(ledger_count, 2)


if __name__ == "__main__":
    unittest.main()
