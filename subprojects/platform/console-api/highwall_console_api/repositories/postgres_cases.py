"""PostgreSQL case control-plane operations."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from ..audit import AuditIntent, build_audit_entry
from ..audit_postgres import AuditStoreError, insert_audit_entry
from ..errors import Conflict, NotFound
from ..models import CaseRecord, CaseStatus, Severity
from .postgres_base import ControlStoreError, PostgresControlBase
from .postgres_rows import _case_from_row
from .postgres_sql import _now, _tenant_filter


class CasePostgresMixin(PostgresControlBase):
    def list_cases(
        self,
        *,
        severity: str = "",
        status: str = "",
        owner: str = "",
        query: str = "",
        start: str = "",
        end: str = "",
        page: int = 1,
        page_size: int = 25,
        tenant_ids: tuple[str, ...] = (),
    ) -> tuple[list[CaseRecord], int]:
        clauses, parameters = _tenant_filter("tenant_id", tenant_ids)
        if severity:
            clauses.append("severity = %s")
            parameters.append(severity)
        if status:
            clauses.append("status = %s")
            parameters.append(status)
        if owner:
            clauses.append("owner = %s")
            parameters.append(owner)
        if query.strip():
            clauses.append(
                "(title ILIKE %s OR case_id ILIKE %s OR summary ILIKE %s OR EXISTS ("
                "SELECT 1 FROM platform_entities e "
                "WHERE e.tenant_id = workbench_cases.tenant_id "
                "AND e.entity_id IN (SELECT jsonb_array_elements_text(workbench_cases.affected_entity_ids)) "
                "AND e.display_name ILIKE %s))"
            )
            needle = f"%{query.strip()}%"
            parameters.extend((needle, needle, needle, needle))
        if start:
            clauses.append("updated_at >= %s::timestamptz")
            parameters.append(start)
        if end:
            clauses.append("updated_at <= %s::timestamptz")
            parameters.append(end)
        where = " AND ".join(clauses) if clauses else "TRUE"
        try:
            with self._lock, self._connection.transaction():
                with self._lock_cursor() as cursor:
                    cursor.execute(f"SELECT count(*) AS count FROM workbench_cases WHERE {where}", parameters)
                    total = int(cursor.fetchone()["count"])
                    cursor.execute(
                        f"""
                        SELECT * FROM workbench_cases
                        WHERE {where}
                        ORDER BY updated_at DESC, case_id DESC
                        LIMIT %s OFFSET %s
                        """,
                        [*parameters, page_size, (page - 1) * page_size],
                    )
                    rows = cursor.fetchall()
            return [_case_from_row(row) for row in rows], total
        except Exception as exc:
            raise ControlStoreError("case list query failed") from exc

    def get_case(self, case_id: str, *, tenant_ids: tuple[str, ...] = ()) -> CaseRecord | None:
        clauses, parameters = _tenant_filter("tenant_id", tenant_ids)
        clauses.append("case_id = %s")
        parameters.append(case_id)
        try:
            with self._lock, self._connection.transaction():
                with self._lock_cursor() as cursor:
                    cursor.execute(
                        f"SELECT * FROM workbench_cases WHERE {' AND '.join(clauses)}",
                        parameters,
                    )
                    row = cursor.fetchone()
            return None if row is None else _case_from_row(row)
        except Exception as exc:
            raise ControlStoreError("case read failed") from exc

    def update_case(
        self,
        case_id: str,
        *,
        status: str = "",
        owner: str = "",
        expected_version: int | None = None,
        tenant_ids: tuple[str, ...] = (),
        audit_factory: Callable[[CaseRecord, CaseRecord], AuditIntent] | None = None,
    ) -> tuple[CaseRecord, CaseRecord]:
        clauses, parameters = _tenant_filter("tenant_id", tenant_ids)
        clauses.append("case_id = %s")
        parameters.append(case_id)
        try:
            with self._lock, self._connection.transaction():
                with self._lock_cursor() as cursor:
                    cursor.execute(
                        f"SELECT * FROM workbench_cases WHERE {' AND '.join(clauses)} FOR UPDATE",
                        parameters,
                    )
                    row = cursor.fetchone()
                    if row is None:
                        raise NotFound("The requested case does not exist.")
                    current = _case_from_row(row)
                    if expected_version is not None and current.version != expected_version:
                        raise Conflict(
                            "The case was modified by another operator. Reload the case and try again.",
                            code="version_conflict",
                            fields={"version": str(current.version)},
                        )
                    updates: dict[str, Any] = {"version": current.version + 1, "updated_at": _now()}
                    if status:
                        updates["status"] = CaseStatus(status).value
                    if owner:
                        updates["owner"] = owner
                    columns = [key for key in ("status", "owner", "updated_at", "version") if key in updates]
                    values = [updates[key] for key in columns]
                    assignments = ", ".join(f"{key} = %s" for key in columns)
                    cursor.execute(
                        f"UPDATE workbench_cases SET {assignments} "
                        f"WHERE {' AND '.join(clauses)}",
                        [*values, *parameters],
                    )
                    cursor.execute(
                        f"SELECT * FROM workbench_cases WHERE {' AND '.join(clauses)}",
                        parameters,
                    )
                    updated = _case_from_row(cursor.fetchone())
                    if audit_factory is not None:
                        insert_audit_entry(cursor, build_audit_entry(audit_factory(updated, current)))
            return updated, current
        except (NotFound, Conflict):
            raise
        except AuditStoreError:
            raise
        except Exception as exc:
            raise ControlStoreError("case update failed") from exc

    def create_case(
        self,
        *,
        case_id: str,
        tenant_id: str,
        title: str,
        summary: str,
        severity: Severity,
        owner: str,
        affected_entity_ids: list[str],
        evidence_count: int,
        tenant_ids: tuple[str, ...] = (),
        audit_factory: Callable[[CaseRecord], AuditIntent] | None = None,
    ) -> tuple[CaseRecord, bool]:
        if tenant_ids and tenant_id not in tenant_ids:
            raise NotFound("The requested case does not exist.")
        now = _now()
        try:
            with self._lock, self._connection.transaction():
                with self._lock_cursor() as cursor:
                    cursor.execute(
                        """
                        INSERT INTO workbench_cases(
                            tenant_id, case_id, title, summary, advisory, severity, status, owner,
                            affected_entity_ids, evidence_count, created_at, updated_at, version
                        ) VALUES (%s, %s, %s, %s, %s, %s, 'triage', %s, %s, %s, %s, %s, 1)
                        ON CONFLICT (tenant_id, case_id) DO NOTHING
                        """,
                        (
                            tenant_id,
                            case_id,
                            title,
                            summary,
                            "Created from a detection case draft. Review evidence before containment.",
                            severity.value,
                            owner,
                            self._jsonb(affected_entity_ids),
                            max(0, evidence_count),
                            now,
                            now,
                        ),
                    )
                    created = cursor.rowcount == 1
                    cursor.execute(
                        "SELECT * FROM workbench_cases WHERE tenant_id = %s AND case_id = %s",
                        (tenant_id, case_id),
                    )
                    case = _case_from_row(cursor.fetchone())
                    if created and audit_factory is not None:
                        insert_audit_entry(cursor, build_audit_entry(audit_factory(case)))
                    return case, created
        except (NotFound, AuditStoreError):
            raise
        except Exception as exc:
            raise ControlStoreError("case creation failed") from exc

    def cases_for_entity(
        self,
        entity_id: str,
        *,
        limit: int = 50,
        tenant_ids: tuple[str, ...] = (),
    ) -> list[CaseRecord]:
        clauses, parameters = _tenant_filter("tenant_id", tenant_ids)
        clauses.append("affected_entity_ids ? %s")
        parameters.extend((entity_id, limit))
        try:
            with self._lock, self._connection.transaction():
                with self._lock_cursor() as cursor:
                    cursor.execute(
                        f"SELECT * FROM workbench_cases WHERE {' AND '.join(clauses)} "
                        "ORDER BY updated_at DESC, case_id DESC LIMIT %s",
                        parameters,
                    )
                    return [_case_from_row(row) for row in cursor.fetchall()]
        except Exception as exc:
            raise ControlStoreError("related case query failed") from exc
