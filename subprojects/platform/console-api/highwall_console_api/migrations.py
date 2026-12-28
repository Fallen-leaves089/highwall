"""Versioned PostgreSQL migrations for the Workbench control plane."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Iterable

WORKBENCH_CONTROL_LOCK_ID = 1_086_340_271
_MIGRATION_STATEMENT_TIMEOUT_MS = 60_000

_MIGRATION_TABLE = """
CREATE TABLE IF NOT EXISTS workbench_schema_migrations (
    component TEXT NOT NULL,
    version INTEGER NOT NULL CHECK (version > 0),
    name TEXT NOT NULL,
    checksum TEXT NOT NULL,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (component, version)
)
"""


class MigrationError(RuntimeError):
    """Raised when a PostgreSQL migration cannot be applied safely."""


@dataclass(frozen=True)
class Migration:
    component: str
    version: int
    name: str
    statements: tuple[str, ...]

    @property
    def checksum(self) -> str:
        material = "\n-- migration --\n".join(statement.strip() for statement in self.statements)
        return hashlib.sha256(material.encode("utf-8")).hexdigest()

    @property
    def label(self) -> str:
        return f"{self.component}@{self.version:04d}:{self.name}"


def workbench_migrations() -> tuple[Migration, ...]:
    """Return the current migration catalog.

    Imports are local so migration callers can be imported before the storage
    package is initialized without creating an import cycle.
    """

    from .audit_postgres import AUDIT_SCHEMA_STATEMENTS
    from .repositories.postgres_schema import CONTROL_SCHEMA_STATEMENTS

    return (
        Migration(
            component="control",
            version=1,
            name="workbench control baseline",
            statements=CONTROL_SCHEMA_STATEMENTS,
        ),
        Migration(
            component="audit",
            version=1,
            name="workbench audit baseline",
            statements=AUDIT_SCHEMA_STATEMENTS,
        ),
    )


def apply_postgres_migrations(
    connection: Any,
    *,
    components: Iterable[str] = ("control", "audit"),
    migrations: Iterable[Migration] | None = None,
) -> list[Migration]:
    """Apply pending migrations in one transaction under a database lock.

    Existing rows are checked against their catalog checksum so an edited
    migration cannot silently diverge from what a database already applied.
    """

    selected = frozenset(components)
    catalog = tuple(workbench_migrations() if migrations is None else migrations)
    applied: list[Migration] = []

    with connection.transaction():
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT pg_advisory_xact_lock(%s)",
                (WORKBENCH_CONTROL_LOCK_ID,),
            )
            cursor.execute(_MIGRATION_TABLE)
            for migration in catalog:
                if migration.component not in selected:
                    continue
                cursor.execute(
                    """
                    SELECT checksum
                    FROM workbench_schema_migrations
                    WHERE component = %s AND version = %s
                    """,
                    (migration.component, migration.version),
                )
                row = cursor.fetchone()
                if row is not None:
                    recorded = row["checksum"] if isinstance(row, dict) else row[0]
                    if recorded != migration.checksum:
                        raise MigrationError(
                            f"migration checksum mismatch for {migration.component}@{migration.version}"
                        )
                    continue
                for statement in migration.statements:
                    cursor.execute(statement)
                cursor.execute(
                    """
                    INSERT INTO workbench_schema_migrations(
                        component, version, name, checksum
                    ) VALUES (%s, %s, %s, %s)
                    """,
                    (
                        migration.component,
                        migration.version,
                        migration.name,
                        migration.checksum,
                    ),
                )
                applied.append(migration)
    return applied


def run_postgres_migrations(dsn: str) -> list[Migration]:
    """Run all Workbench migrations against one PostgreSQL DSN."""

    if not dsn.strip():
        raise MigrationError("WORKBENCH_POSTGRES_DSN is required for migrations")
    try:
        import psycopg  # type: ignore[import-not-found,unused-ignore]
    except ImportError as exc:
        raise MigrationError(
            "psycopg is required for migrations; install highwall-platform[postgres]"
        ) from exc

    try:
        connection = psycopg.connect(
            dsn,
            application_name="highwall-workbench-migrate",
            connect_timeout=10,
        )
    except Exception as exc:
        raise MigrationError("cannot connect to PostgreSQL for migrations") from exc
    try:
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT set_config('statement_timeout', %s, false)",
                (str(_MIGRATION_STATEMENT_TIMEOUT_MS),),
            )
        connection.commit()
        return apply_postgres_migrations(connection)
    except MigrationError:
        raise
    except Exception as exc:
        raise MigrationError("PostgreSQL migration failed") from exc
    finally:
        connection.close()
