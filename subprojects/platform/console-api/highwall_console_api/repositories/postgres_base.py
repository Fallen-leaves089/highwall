"""Connection, transaction primitives and health for the PostgreSQL store."""

from __future__ import annotations

import threading
from typing import Any, Mapping

from ..audit_postgres import AUDIT_SCHEMA_STATEMENTS
from ..errors import DependencyFailure
from .postgres_schema import CONTROL_SCHEMA_STATEMENTS
from .postgres_sql import _load_psycopg


class ControlStoreError(DependencyFailure):
    """Raised when the PostgreSQL control-plane store cannot serve a request."""

    code = "live_store_unavailable"


class PostgresControlBase:
    """Own the connection, lock and schema for all control-plane mixins."""

    def __init__(
        self,
        dsn: str,
        *,
        statement_timeout_ms: int = 10_000,
        application_name: str = "highwall-workbench",
    ) -> None:
        self._lock = threading.RLock()
        try:
            self._psycopg = _load_psycopg()
            self._dict_row = self._psycopg.rows.dict_row
            self._connection = self._psycopg.connect(
                dsn,
                application_name=application_name,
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
            if isinstance(exc, ControlStoreError):
                raise
            raise ControlStoreError("cannot initialize PostgreSQL workbench control store") from exc

    def health(self) -> dict[str, object]:
        try:
            with self._lock, self._connection.transaction():
                with self._lock_cursor() as cursor:
                    cursor.execute("SELECT count(*) AS count FROM workbench_cases")
                    cases = int(cursor.fetchone()["count"])
                    cursor.execute("SELECT count(*) AS count FROM workbench_approvals")
                    approvals = int(cursor.fetchone()["count"])
            return {"status": "ok", "backend": "postgresql-control", "cases": cases, "approvals": approvals}
        except Exception as exc:
            raise ControlStoreError("control store health check failed") from exc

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
                    for statement in (*CONTROL_SCHEMA_STATEMENTS, *AUDIT_SCHEMA_STATEMENTS):
                        cursor.execute(statement)
        except Exception as exc:
            raise ControlStoreError("cannot create PostgreSQL workbench schema") from exc

    def _lock_cursor(self) -> Any:
        return self._connection.cursor(row_factory=self._dict_row)

    def _jsonb(self, value: Mapping[str, object] | list[object] | list[str]) -> Any:
        return self._psycopg.types.json.Jsonb(dict(value) if isinstance(value, Mapping) else value)
