"""PostgreSQL saved-query operations."""

from __future__ import annotations

from collections.abc import Callable

from ..audit import AuditIntent, build_audit_entry
from ..audit_postgres import AuditStoreError, insert_audit_entry
from ..models import SavedQuery
from .postgres_base import ControlStoreError, PostgresControlBase
from .postgres_rows import _query_from_row
from .postgres_sql import _now, _tenant_filter, _token


class SavedQueryPostgresMixin(PostgresControlBase):
    def list_saved_queries(self, *, tenant_ids: tuple[str, ...] = ()) -> list[SavedQuery]:
        clauses, parameters = _tenant_filter("tenant_id", tenant_ids)
        where = " AND ".join(clauses) if clauses else "TRUE"
        try:
            with self._lock, self._connection.transaction():
                with self._lock_cursor() as cursor:
                    cursor.execute(
                        f"SELECT * FROM workbench_saved_queries WHERE {where} "
                        "ORDER BY updated_at DESC, query_id DESC",
                        parameters,
                    )
                    return [_query_from_row(row) for row in cursor.fetchall()]
        except Exception as exc:
            raise ControlStoreError("saved query list failed") from exc

    def save_query(
        self,
        *,
        name: str,
        parameters: dict[str, object],
        actor: str,
        tenant_id: str = "",
        audit_factory: Callable[[SavedQuery], AuditIntent] | None = None,
    ) -> SavedQuery:
        try:
            with self._lock, self._connection.transaction():
                with self._lock_cursor() as cursor:
                    cursor.execute(
                        """
                        SELECT * FROM workbench_saved_queries
                        WHERE tenant_id = %s AND name = %s AND created_by = %s
                        """,
                        (tenant_id, name, actor),
                    )
                    row = cursor.fetchone()
                    now = _now()
                    if row is not None:
                        cursor.execute(
                            "UPDATE workbench_saved_queries SET parameters = %s, updated_at = %s "
                            "WHERE tenant_id = %s AND query_id = %s",
                            (self._jsonb(parameters), now, tenant_id, row["query_id"]),
                        )
                        cursor.execute(
                            "SELECT * FROM workbench_saved_queries WHERE tenant_id = %s AND query_id = %s",
                            (tenant_id, row["query_id"]),
                        )
                        query = _query_from_row(cursor.fetchone())
                        if audit_factory is not None:
                            insert_audit_entry(cursor, build_audit_entry(audit_factory(query)))
                        return query
                    query_id = "qry_" + _token()
                    cursor.execute(
                        """
                        INSERT INTO workbench_saved_queries(
                            tenant_id, query_id, name, created_by, created_at, updated_at, parameters
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                        """,
                        (tenant_id, query_id, name, actor, now, now, self._jsonb(parameters)),
                    )
                    cursor.execute(
                        "SELECT * FROM workbench_saved_queries WHERE tenant_id = %s AND query_id = %s",
                        (tenant_id, query_id),
                    )
                    query = _query_from_row(cursor.fetchone())
                    if audit_factory is not None:
                        insert_audit_entry(cursor, build_audit_entry(audit_factory(query)))
                    return query
        except AuditStoreError:
            raise
        except Exception as exc:
            raise ControlStoreError("saved query write failed") from exc
