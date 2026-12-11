"""Append-only PostgreSQL audit storage for live workbench deployments."""

from __future__ import annotations

import threading
from datetime import datetime, timezone
from typing import Any, Mapping

from .audit import AuditEntry, AuditIntent, build_audit_entry
from .errors import DependencyFailure

AUDIT_SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS workbench_audit_log (
        audit_id TEXT PRIMARY KEY,
        request_id TEXT NOT NULL,
        actor TEXT NOT NULL,
        role TEXT NOT NULL,
        action TEXT NOT NULL,
        scope TEXT NOT NULL,
        object_id TEXT NOT NULL DEFAULT '',
        old_summary TEXT NOT NULL DEFAULT '',
        new_summary TEXT NOT NULL DEFAULT '',
        result TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS workbench_audit_log_scope_idx
    ON workbench_audit_log(scope, created_at DESC, audit_id DESC)
    """,
)


class AuditStoreError(DependencyFailure):
    """Raised when persistent audit storage cannot accept a record."""

    code = "audit_store_unavailable"


class PostgresAuditLog:
    """A narrow append-only audit log backed by PostgreSQL."""

    def __init__(self, dsn: str, *, statement_timeout_ms: int = 10_000) -> None:
        self._lock = threading.RLock()
        try:
            self._psycopg = _load_psycopg()
            self._dict_row = self._psycopg.rows.dict_row
            self._connection = self._psycopg.connect(
                dsn,
                application_name="highwall-workbench-audit",
                connect_timeout=10,
            )
            with self._connection.cursor() as cursor:
                cursor.execute(
                    "SELECT set_config('statement_timeout', %s, false)",
                    (str(statement_timeout_ms),),
                )
            self._connection.commit()
            self._ensure_schema()
        except Exception as exc:
            connection = getattr(self, "_connection", None)
            if connection is not None:
                try:
                    connection.close()
                except Exception:
                    pass
            if isinstance(exc, AuditStoreError):
                raise
            raise AuditStoreError("cannot initialize PostgreSQL audit storage") from exc

    def ensure_available(self) -> None:
        """Fail closed before a management write if the audit store is down."""

        try:
            with self._lock, self._connection.transaction():
                with self._cursor() as cursor:
                    cursor.execute("SELECT 1")
        except Exception as exc:
            raise AuditStoreError("audit storage is unavailable") from exc

    def record(
        self,
        *,
        request_id: str,
        actor: str,
        role: str,
        action: str,
        scope: str,
        object_id: str = "",
        old_summary: str = "",
        new_summary: str = "",
        result: str = "success",
    ) -> AuditEntry:
        return self.record_intent(
            AuditIntent(
                request_id=request_id,
                actor=actor,
                role=role,
                action=action,
                scope=scope,
                object_id=object_id,
                old_summary=old_summary,
                new_summary=new_summary,
                result=result,
            )
        )

    def record_intent(self, intent: AuditIntent) -> AuditEntry:
        """Persist an audit intent to the durable log."""

        entry = build_audit_entry(intent)
        try:
            with self._lock, self._connection.transaction():
                with self._cursor() as cursor:
                    insert_audit_entry(cursor, entry)
        except Exception as exc:
            raise AuditStoreError("audit record write failed") from exc
        return entry

    def list(self, *, scope: str = "", object_id: str = "", limit: int = 100) -> list[AuditEntry]:
        clauses: list[str] = []
        parameters: list[object] = []
        if scope:
            clauses.append("scope = %s")
            parameters.append(scope)
        if object_id:
            clauses.append("object_id = %s")
            parameters.append(object_id)
        where = " AND ".join(clauses) if clauses else "TRUE"
        parameters.append(max(1, limit))
        try:
            with self._lock, self._connection.transaction():
                with self._cursor() as cursor:
                    cursor.execute(
                        f"SELECT * FROM workbench_audit_log WHERE {where} "
                        "ORDER BY created_at DESC, audit_id DESC LIMIT %s",
                        parameters,
                    )
                    return [_entry_from_row(row) for row in cursor.fetchall()]
        except Exception as exc:
            raise AuditStoreError("audit read failed") from exc

    def health(self) -> dict[str, object]:
        try:
            with self._lock, self._connection.transaction():
                with self._cursor() as cursor:
                    cursor.execute("SELECT count(*) AS count FROM workbench_audit_log")
                    count = int(cursor.fetchone()["count"])
            return {"status": "ok", "backend": "postgresql-audit", "entries": count}
        except Exception as exc:
            raise AuditStoreError("audit health check failed") from exc

    def close(self) -> None:
        with self._lock:
            try:
                self._connection.close()
            except Exception:
                pass

    def _ensure_schema(self) -> None:
        try:
            with self._connection.transaction():
                with self._connection.cursor() as cursor:
                    for statement in AUDIT_SCHEMA_STATEMENTS:
                        cursor.execute(statement)
        except Exception as exc:
            raise AuditStoreError("cannot create PostgreSQL audit schema") from exc

    def _cursor(self) -> Any:
        return self._connection.cursor(row_factory=self._dict_row)


def insert_audit_entry(cursor: Any, entry: AuditEntry) -> None:
    """Insert an immutable audit entry using an existing transaction cursor."""

    try:
        cursor.execute(
            """
            INSERT INTO workbench_audit_log(
                audit_id, request_id, actor, role, action, scope, object_id,
                old_summary, new_summary, result, created_at
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                entry.audit_id,
                entry.request_id,
                entry.actor,
                entry.role,
                entry.action,
                entry.scope,
                entry.object_id,
                entry.old_summary,
                entry.new_summary,
                entry.result,
                entry.created_at,
            ),
        )
    except Exception as exc:
        raise AuditStoreError("atomic audit write failed") from exc


def _entry_from_row(row: Mapping[str, Any]) -> AuditEntry:
    return AuditEntry(
        audit_id=str(row["audit_id"]),
        request_id=str(row["request_id"]),
        actor=str(row["actor"]),
        role=str(row["role"]),
        action=str(row["action"]),
        scope=str(row["scope"]),
        object_id=str(row["object_id"]),
        old_summary=str(row["old_summary"]),
        new_summary=str(row["new_summary"]),
        result=str(row["result"]),
        created_at=_timestamp(row["created_at"]),
    )


def _timestamp(value: Any) -> str:
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return str(value)


def _load_psycopg() -> Any:
    try:
        import psycopg  # type: ignore[import-not-found,unused-ignore]
        import psycopg.rows  # type: ignore[import-not-found,unused-ignore]
    except ImportError as exc:
        raise AuditStoreError(
            "psycopg is required for persistent audit storage; install highwall-platform[postgres]"
        ) from exc
    return psycopg


__all__ = [
    "AUDIT_SCHEMA_STATEMENTS",
    "AuditStoreError",
    "PostgresAuditLog",
    "insert_audit_entry",
]
