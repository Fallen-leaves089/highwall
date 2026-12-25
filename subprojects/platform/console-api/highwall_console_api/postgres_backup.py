"""Portable logical backup and verified restore for Workbench control data."""

from __future__ import annotations

import gzip
import hashlib
import hmac
import io
import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .migrations import WORKBENCH_CONTROL_LOCK_ID, workbench_migrations
from .models import utc_now

BACKUP_FORMAT = "highwall.workbench.control-backup.v1"
_MAX_COMPRESSED_BYTES = 512 * 1024 * 1024
_MAX_UNCOMPRESSED_BYTES = 1024 * 1024 * 1024


class BackupError(RuntimeError):
    """Raised when a Workbench backup cannot be created safely."""


class RestoreError(RuntimeError):
    """Raised when a Workbench backup cannot be verified or restored."""


@dataclass(frozen=True)
class ColumnSpec:
    name: str
    jsonb: bool = False


@dataclass(frozen=True)
class TableSpec:
    name: str
    columns: tuple[ColumnSpec, ...]


TABLES: tuple[TableSpec, ...] = (
    TableSpec(
        "workbench_schema_migrations",
        (
            ColumnSpec("component"),
            ColumnSpec("version"),
            ColumnSpec("name"),
            ColumnSpec("checksum"),
            ColumnSpec("applied_at"),
        ),
    ),
    TableSpec(
        "workbench_cases",
        (
            ColumnSpec("tenant_id"),
            ColumnSpec("case_id"),
            ColumnSpec("title"),
            ColumnSpec("summary"),
            ColumnSpec("advisory"),
            ColumnSpec("severity"),
            ColumnSpec("status"),
            ColumnSpec("owner"),
            ColumnSpec("affected_entity_ids", jsonb=True),
            ColumnSpec("evidence_count"),
            ColumnSpec("created_at"),
            ColumnSpec("updated_at"),
            ColumnSpec("version"),
        ),
    ),
    TableSpec(
        "workbench_approvals",
        (
            ColumnSpec("tenant_id"),
            ColumnSpec("approval_id"),
            ColumnSpec("action_type"),
            ColumnSpec("risk_level"),
            ColumnSpec("target_ids", jsonb=True),
            ColumnSpec("target_values", jsonb=True),
            ColumnSpec("reason"),
            ColumnSpec("requested_by"),
            ColumnSpec("plan_sha256"),
            ColumnSpec("status"),
            ColumnSpec("created_at"),
            ColumnSpec("expires_at"),
            ColumnSpec("decided_at"),
            ColumnSpec("decided_by"),
            ColumnSpec("decision_comment"),
            ColumnSpec("execution_status"),
            ColumnSpec("impact_scope", jsonb=True),
            ColumnSpec("irreversible_risks", jsonb=True),
        ),
    ),
    TableSpec(
        "workbench_saved_queries",
        (
            ColumnSpec("tenant_id"),
            ColumnSpec("query_id"),
            ColumnSpec("name"),
            ColumnSpec("created_by"),
            ColumnSpec("created_at"),
            ColumnSpec("updated_at"),
            ColumnSpec("parameters", jsonb=True),
        ),
    ),
    TableSpec(
        "workbench_response_executions",
        (
            ColumnSpec("tenant_id"),
            ColumnSpec("execution_id"),
            ColumnSpec("approval_id"),
            ColumnSpec("action_type"),
            ColumnSpec("plan_sha256"),
            ColumnSpec("status"),
            ColumnSpec("attempt"),
            ColumnSpec("requested_by"),
            ColumnSpec("started_at"),
            ColumnSpec("updated_at"),
            ColumnSpec("completed_at"),
            ColumnSpec("result_summary"),
            ColumnSpec("error_code"),
        ),
    ),
    TableSpec(
        "workbench_audit_log",
        (
            ColumnSpec("audit_id"),
            ColumnSpec("request_id"),
            ColumnSpec("actor"),
            ColumnSpec("role"),
            ColumnSpec("action"),
            ColumnSpec("scope"),
            ColumnSpec("object_id"),
            ColumnSpec("old_summary"),
            ColumnSpec("new_summary"),
            ColumnSpec("result"),
            ColumnSpec("created_at"),
        ),
    ),
)

_BUSINESS_TABLES = tuple(table.name for table in TABLES if table.name != "workbench_schema_migrations")


@dataclass(frozen=True)
class BackupResult:
    path: Path
    sha256: str
    row_counts: dict[str, int]


def backup_postgres(dsn: str, target: Path) -> BackupResult:
    """Write one verified logical backup of the Workbench control tables."""

    path = target.expanduser().resolve()
    sidecar = _checksum_path(path)
    if path.exists() or sidecar.exists():
        raise BackupError("backup target or checksum file already exists")
    if not path.parent.is_dir():
        raise BackupError("backup target directory does not exist")

    psycopg = _load_psycopg(BackupError)
    try:
        connection = psycopg.connect(
            dsn,
            application_name="highwall-workbench-backup",
            connect_timeout=10,
        )
    except Exception as exc:
        raise BackupError("cannot connect to PostgreSQL for backup") from exc
    try:
        connection.autocommit = False
        connection.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        catalog = _verified_catalog(connection)
        tables: dict[str, list[dict[str, Any]]] = {}
        row_counts: dict[str, int] = {}
        for table in TABLES:
            rows = _read_table(connection, table)
            tables[table.name] = rows
            row_counts[table.name] = len(rows)
        connection.commit()
    except BackupError:
        connection.rollback()
        raise
    except Exception as exc:
        connection.rollback()
        raise BackupError("PostgreSQL backup read failed") from exc
    finally:
        connection.close()

    payload = {
        "format": BACKUP_FORMAT,
        "created_at": utc_now(),
        "migrations": catalog,
        "tables": tables,
    }
    compressed = gzip.compress(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"),
        mtime=0,
    )
    digest = hashlib.sha256(compressed).hexdigest()
    try:
        with path.open("xb") as handle:
            handle.write(compressed)
        os.chmod(path, 0o600)
        with sidecar.open("x", encoding="ascii", newline="\n") as handle:
            handle.write(f"{digest}  {path.name}\n")
        os.chmod(sidecar, 0o600)
    except FileExistsError as exc:
        raise BackupError("backup target or checksum file already exists") from exc
    except Exception as exc:
        for candidate in (path, sidecar):
            try:
                candidate.unlink(missing_ok=True)
            except OSError:
                pass
        raise BackupError("backup file could not be written") from exc
    return BackupResult(path=path, sha256=digest, row_counts=row_counts)


def restore_postgres(
    dsn: str,
    source: Path,
    *,
    confirm: bool = False,
    replace_existing: bool = False,
) -> BackupResult:
    """Verify and restore one logical backup in a single database transaction."""

    if not confirm:
        raise RestoreError("restore requires explicit confirmation")
    path = source.expanduser().resolve()
    backup = read_verified_backup(path)
    psycopg = _load_psycopg(RestoreError)
    try:
        connection = psycopg.connect(
            dsn,
            application_name="highwall-workbench-restore",
            connect_timeout=10,
        )
    except Exception as exc:
        raise RestoreError("cannot connect to PostgreSQL for restore") from exc
    try:
        connection.autocommit = False
        from .migrations import apply_postgres_migrations

        apply_postgres_migrations(connection)
        with connection.transaction():
            with connection.cursor() as cursor:
                cursor.execute("SELECT pg_advisory_xact_lock(%s)", (WORKBENCH_CONTROL_LOCK_ID,))
                lock_tables = ", ".join(table.name for table in reversed(TABLES))
                cursor.execute(f"LOCK TABLE {lock_tables} IN ACCESS EXCLUSIVE MODE")
                existing = _existing_business_rows(cursor)
                if any(existing.values()) and not replace_existing:
                    raise RestoreError(
                        "target contains Workbench data; set replace_existing to overwrite it"
                    )
                for table in reversed(TABLES):
                    cursor.execute(f"DELETE FROM {table.name}")
                for table in TABLES:
                    _insert_rows(cursor, table, backup["tables"][table.name], psycopg)
        connection.commit()
    except RestoreError:
        connection.rollback()
        raise
    except Exception as exc:
        connection.rollback()
        raise RestoreError("PostgreSQL restore failed and was rolled back") from exc
    finally:
        connection.close()
    return BackupResult(
        path=path,
        sha256=_verified_file_digest(path),
        row_counts={name: len(backup["tables"][name]) for name in backup["tables"]},
    )


def read_verified_backup(path: Path) -> dict[str, Any]:
    """Read, authenticate and validate one backup before touching a database."""

    resolved = path.expanduser().resolve()
    sidecar = _checksum_path(resolved)
    if not resolved.is_file() or not sidecar.is_file():
        raise RestoreError("backup file or checksum file is missing")
    if resolved.stat().st_size > _MAX_COMPRESSED_BYTES:
        raise RestoreError("backup exceeds the compressed size limit")
    expected = _read_checksum(sidecar)
    raw = resolved.read_bytes()
    actual = hashlib.sha256(raw).hexdigest()
    if not hmac.compare_digest(actual, expected):
        raise RestoreError("backup checksum mismatch")
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(raw), mode="rb") as archive:
            uncompressed = archive.read(_MAX_UNCOMPRESSED_BYTES + 1)
    except (OSError, EOFError) as exc:
        raise RestoreError("backup archive is invalid") from exc
    if len(uncompressed) > _MAX_UNCOMPRESSED_BYTES:
        raise RestoreError("backup exceeds the uncompressed size limit")
    try:
        payload = json.loads(uncompressed.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RestoreError("backup payload is not valid UTF-8 JSON") from exc
    _validate_payload(payload)
    return payload


def _verified_catalog(connection: Any) -> list[dict[str, Any]]:
    expected = [
        {
            "component": migration.component,
            "version": migration.version,
            "name": migration.name,
            "checksum": migration.checksum,
        }
        for migration in sorted(
            workbench_migrations(),
            key=lambda item: (item.component, item.version),
        )
    ]
    rows = connection.execute(
        """
        SELECT component, version, name, checksum
        FROM workbench_schema_migrations
        ORDER BY component, version
        """
    ).fetchall()
    actual = [
        {
            "component": str(row[0]),
            "version": int(row[1]),
            "name": str(row[2]),
            "checksum": str(row[3]),
        }
        for row in rows
    ]
    if actual != expected:
        raise BackupError("database migrations are not current; run --migrate-postgres first")
    return expected


def _read_table(connection: Any, table: TableSpec) -> list[dict[str, Any]]:
    columns = ", ".join(column.name for column in table.columns)
    cursor = connection.execute(f"SELECT {columns} FROM {table.name}")
    names = [description.name for description in cursor.description]
    return [
        {name: _json_value(value) for name, value in zip(names, row, strict=True)}
        for row in cursor.fetchall()
    ]


def _json_value(value: Any) -> Any:
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return value


def _existing_business_rows(cursor: Any) -> dict[str, int]:
    counts: dict[str, int] = {}
    for table in _BUSINESS_TABLES:
        cursor.execute(f"SELECT count(*) AS count FROM {table}")
        row = cursor.fetchone()
        counts[table] = int(row["count"] if isinstance(row, dict) else row[0])
    return counts


def _insert_rows(cursor: Any, table: TableSpec, rows: list[dict[str, Any]], psycopg: Any) -> None:
    if not rows:
        return
    columns = ", ".join(column.name for column in table.columns)
    placeholders = ", ".join(
        "%s::jsonb" if column.jsonb else "%s"
        for column in table.columns
    )
    statement = f"INSERT INTO {table.name}({columns}) VALUES ({placeholders})"
    for row in rows:
        values = [
            psycopg.types.json.Jsonb(row[column.name]) if column.jsonb else row[column.name]
            for column in table.columns
        ]
        cursor.execute(statement, values)


def _validate_payload(payload: Any) -> None:
    if not isinstance(payload, dict) or payload.get("format") != BACKUP_FORMAT:
        raise RestoreError("unsupported backup format")
    if not isinstance(payload.get("created_at"), str):
        raise RestoreError("backup timestamp is missing")
    expected_catalog = [
        {
            "component": migration.component,
            "version": migration.version,
            "name": migration.name,
            "checksum": migration.checksum,
        }
        for migration in sorted(
            workbench_migrations(),
            key=lambda item: (item.component, item.version),
        )
    ]
    if payload.get("migrations") != expected_catalog:
        raise RestoreError("backup migration catalog does not match this service version")
    tables = payload.get("tables")
    if not isinstance(tables, dict):
        raise RestoreError("backup table payload is missing")
    expected = {table.name for table in TABLES}
    if set(tables) != expected:
        raise RestoreError("backup table set does not match the allowed schema")
    for table in TABLES:
        rows = tables.get(table.name)
        if not isinstance(rows, list):
            raise RestoreError(f"backup rows for {table.name} must be a list")
        columns = {column.name for column in table.columns}
        for row in rows:
            if not isinstance(row, dict) or set(row) != columns:
                raise RestoreError(f"backup row shape is invalid for {table.name}")


def _checksum_path(path: Path) -> Path:
    return path.with_name(path.name + ".sha256")


def _read_checksum(path: Path) -> str:
    try:
        value = path.read_text(encoding="ascii").strip().split(maxsplit=1)[0]
    except (OSError, UnicodeDecodeError, IndexError) as exc:
        raise RestoreError("backup checksum file is invalid") from exc
    if len(value) != 64 or any(character not in "0123456789abcdef" for character in value):
        raise RestoreError("backup checksum file is invalid")
    return value


def _verified_file_digest(path: Path) -> str:
    return _read_checksum(_checksum_path(path))


def _load_psycopg(error_type: type[Exception]) -> Any:
    try:
        import psycopg  # type: ignore[import-not-found,unused-ignore]
        import psycopg.types.json  # type: ignore[import-not-found,unused-ignore]
    except ImportError as exc:
        raise error_type(
            "psycopg is required for PostgreSQL backup and restore; install highwall-platform[postgres]"
        ) from exc
    return psycopg
