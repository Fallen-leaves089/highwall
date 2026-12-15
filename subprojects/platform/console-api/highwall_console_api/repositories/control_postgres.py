"""PostgreSQL control-plane storage for the workbench.

Telemetry and entity data remain ClickHouse/PostgreSQL adapter concerns. This
module owns the workbench records that are not events: cases, approvals and
saved hunt queries. Management writes accept an audit intent factory so the
business row and audit row can be committed in the same transaction.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any, Mapping

from ..audit import AuditIntent, build_audit_entry
from ..audit_postgres import AUDIT_SCHEMA_STATEMENTS, AuditStoreError, insert_audit_entry
from ..errors import Conflict, DependencyFailure, NotFound
from ..models import (
    ApprovalRecord,
    ApprovalStatus,
    CaseRecord,
    CaseStatus,
    ExecutionStatus,
    ResponseExecutionRecord,
    RiskLevel,
    SavedQuery,
    Severity,
)
from ..plans import compute_execution_id, compute_plan_hash

_EXECUTION_LEASE_SECONDS = 300


class ControlStoreError(DependencyFailure):
    """Raised when the PostgreSQL control-plane store cannot serve a request."""

    code = "live_store_unavailable"


class PostgresWorkbenchControlStore:
    """Durable workbench cases, approvals and saved queries."""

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

    def list_approvals(
        self,
        *,
        status: str = "",
        page: int = 1,
        page_size: int = 25,
        tenant_ids: tuple[str, ...] = (),
    ) -> tuple[list[ApprovalRecord], int]:
        clauses, parameters = _tenant_filter("tenant_id", tenant_ids)
        if status:
            clauses.append("status = %s")
            parameters.append(status)
        where = " AND ".join(clauses) if clauses else "TRUE"
        try:
            with self._lock, self._connection.transaction():
                with self._lock_cursor() as cursor:
                    cursor.execute(f"SELECT count(*) AS count FROM workbench_approvals WHERE {where}", parameters)
                    total = int(cursor.fetchone()["count"])
                    cursor.execute(
                        f"SELECT * FROM workbench_approvals WHERE {where} "
                        "ORDER BY created_at DESC, approval_id DESC LIMIT %s OFFSET %s",
                        [*parameters, page_size, (page - 1) * page_size],
                    )
                    return [_approval_from_row(row) for row in cursor.fetchall()], total
        except Exception as exc:
            raise ControlStoreError("approval list query failed") from exc

    def get_approval(self, approval_id: str, *, tenant_ids: tuple[str, ...] = ()) -> ApprovalRecord | None:
        clauses, parameters = _tenant_filter("tenant_id", tenant_ids)
        clauses.append("approval_id = %s")
        parameters.append(approval_id)
        try:
            with self._lock, self._connection.transaction():
                with self._lock_cursor() as cursor:
                    cursor.execute(
                        f"SELECT * FROM workbench_approvals WHERE {' AND '.join(clauses)}",
                        parameters,
                    )
                    row = cursor.fetchone()
            return None if row is None else _approval_from_row(row)
        except Exception as exc:
            raise ControlStoreError("approval read failed") from exc

    def create_approval(
        self,
        approval: ApprovalRecord,
        *,
        tenant_ids: tuple[str, ...] = (),
        audit_factory: Callable[[ApprovalRecord], AuditIntent] | None = None,
    ) -> tuple[ApprovalRecord, bool]:
        if tenant_ids and approval.tenant_id not in tenant_ids:
            raise NotFound("The response plan tenant is outside the caller scope.")
        try:
            with self._lock, self._connection.transaction():
                with self._lock_cursor() as cursor:
                    cursor.execute(
                        """
                        INSERT INTO workbench_approvals(
                            tenant_id, approval_id, action_type, risk_level,
                            target_ids, target_values, reason, requested_by,
                            plan_sha256, status, created_at, expires_at,
                            decided_at, decided_by, decision_comment,
                            execution_status, impact_scope, irreversible_risks
                        ) VALUES (
                            %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s, %s,
                            %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s::jsonb
                        )
                        ON CONFLICT (tenant_id, approval_id) DO NOTHING
                        """,
                        (
                            approval.tenant_id,
                            approval.approval_id,
                            approval.action_type,
                            approval.risk_level.value,
                            self._jsonb(approval.target_ids),
                            self._jsonb(approval.target_values),
                            approval.reason,
                            approval.requested_by,
                            approval.plan_sha256,
                            approval.status.value,
                            approval.created_at,
                            approval.expires_at,
                            approval.decided_at,
                            approval.decided_by,
                            approval.decision_comment,
                            approval.execution_status.value,
                            self._jsonb(approval.impact_scope),
                            self._jsonb(approval.irreversible_risks),
                        ),
                    )
                    created = cursor.rowcount == 1
                    cursor.execute(
                        "SELECT * FROM workbench_approvals WHERE tenant_id = %s AND approval_id = %s",
                        (approval.tenant_id, approval.approval_id),
                    )
                    stored = _approval_from_row(cursor.fetchone())
                    if created and audit_factory is not None:
                        insert_audit_entry(cursor, build_audit_entry(audit_factory(stored)))
                    return stored, created
        except (NotFound, AuditStoreError):
            raise
        except Exception as exc:
            raise ControlStoreError("approval creation failed") from exc

    def decide_approval(
        self,
        approval_id: str,
        *,
        decision: str,
        comment: str,
        plan_sha256: str,
        actor: str = "",
        tenant_ids: tuple[str, ...] = (),
        audit_factory: Callable[[ApprovalRecord, ApprovalRecord, str], AuditIntent] | None = None,
    ) -> tuple[ApprovalRecord, ApprovalRecord, str]:
        clauses, parameters = _tenant_filter("tenant_id", tenant_ids)
        clauses.append("approval_id = %s")
        parameters.append(approval_id)
        try:
            with self._lock, self._connection.transaction():
                with self._lock_cursor() as cursor:
                    def record_outcome(
                        updated: ApprovalRecord,
                        previous: ApprovalRecord,
                        outcome: str,
                    ) -> None:
                        if audit_factory is not None:
                            insert_audit_entry(
                                cursor,
                                build_audit_entry(audit_factory(updated, previous, outcome)),
                            )

                    cursor.execute(
                        f"SELECT * FROM workbench_approvals WHERE {' AND '.join(clauses)} FOR UPDATE",
                        parameters,
                    )
                    row = cursor.fetchone()
                    if row is None:
                        raise NotFound("The requested response plan does not exist.")
                    current = _approval_from_row(row)
                    if current.status != ApprovalStatus.pending:
                        record_outcome(current, current, "already_decided")
                        return current, current, "already_decided"
                    if current.expires_at <= _now():
                        cursor.execute(
                            f"UPDATE workbench_approvals SET status = 'expired', execution_status = 'blocked' "
                            f"WHERE {' AND '.join(clauses)}",
                            parameters,
                        )
                        expired = current.model_copy(
                            update={
                                "status": ApprovalStatus.expired,
                                "execution_status": ExecutionStatus.blocked,
                            }
                        )
                        record_outcome(expired, current, "expired")
                        return expired, current, "expired"
                    if not plan_sha256 or plan_sha256 != compute_plan_hash(current):
                        record_outcome(current, current, "plan_hash_mismatch")
                        return current, current, "plan_hash_mismatch"
                    status = ApprovalStatus.approved if decision == "approve" else ApprovalStatus.rejected
                    decided_at = _now()
                    cursor.execute(
                        f"""
                        UPDATE workbench_approvals
                        SET status = %s, decided_at = %s, decided_by = %s,
                            decision_comment = %s, execution_status = 'not_started'
                        WHERE {' AND '.join(clauses)}
                        """,
                        [status.value, decided_at, actor, comment, *parameters],
                    )
                    cursor.execute(
                        f"SELECT * FROM workbench_approvals WHERE {' AND '.join(clauses)}",
                        parameters,
                    )
                    updated = _approval_from_row(cursor.fetchone())
                    record_outcome(updated, current, "ok")
            return updated, current, "ok"
        except NotFound:
            raise
        except AuditStoreError:
            raise
        except Exception as exc:
            raise ControlStoreError("approval decision failed") from exc

    def begin_response_execution(
        self,
        approval_id: str,
        *,
        plan_sha256: str,
        actor: str,
        tenant_ids: tuple[str, ...] = (),
        audit_factory: Callable[[ApprovalRecord, ResponseExecutionRecord], AuditIntent] | None = None,
    ) -> tuple[ApprovalRecord, ResponseExecutionRecord]:
        approval_clauses, approval_parameters = _tenant_filter("tenant_id", tenant_ids)
        approval_clauses.append("approval_id = %s")
        approval_parameters.append(approval_id)
        execution_clauses, execution_parameters = _tenant_filter("tenant_id", tenant_ids)
        execution_clauses.append("approval_id = %s")
        execution_parameters.append(approval_id)
        try:
            with self._lock, self._connection.transaction():
                with self._lock_cursor() as cursor:
                    cursor.execute(
                        f"SELECT * FROM workbench_approvals WHERE {' AND '.join(approval_clauses)} FOR UPDATE",
                        approval_parameters,
                    )
                    approval_row = cursor.fetchone()
                    if approval_row is None:
                        raise NotFound("The requested response plan does not exist.")
                    approval = _approval_from_row(approval_row)
                    if approval.status != ApprovalStatus.approved:
                        raise Conflict(
                            "Only an approved response plan can be executed.",
                            code="approval_not_approved",
                            fields={"status": approval.status.value},
                        )
                    current_plan = compute_plan_hash(approval)
                    if plan_sha256 != current_plan:
                        raise Conflict(
                            "The response plan changed since it was approved.",
                            code="plan_hash_mismatch",
                            fields={"plan_sha256": "does not match the approved plan"},
                        )
                    if approval.expires_at <= _now():
                        raise Conflict(
                            "The response plan expired before execution.",
                            code="approval_expired",
                        )

                    cursor.execute(
                        f"SELECT * FROM workbench_response_executions "
                        f"WHERE {' AND '.join(execution_clauses)} "
                        "ORDER BY updated_at DESC, execution_id DESC LIMIT 1 FOR UPDATE",
                        execution_parameters,
                    )
                    execution_row = cursor.fetchone()
                    previous = None if execution_row is None else _response_execution_from_row(execution_row)
                    if previous is not None and previous.status == ExecutionStatus.succeeded:
                        return approval, previous
                    if previous is not None and previous.status == ExecutionStatus.queued:
                        if not _timestamp_is_stale(previous.updated_at, _EXECUTION_LEASE_SECONDS):
                            raise Conflict(
                                "A response execution is already in progress.",
                                code="response_execution_in_progress",
                            )

                    now = _now()
                    attempt = 1 if previous is None else previous.attempt + 1
                    execution = ResponseExecutionRecord(
                        execution_id=(
                            compute_execution_id(
                                tenant_id=approval.tenant_id,
                                approval_id=approval_id,
                                plan_sha256=current_plan,
                            )
                            if previous is None
                            else previous.execution_id
                        ),
                        tenant_id=approval.tenant_id,
                        approval_id=approval_id,
                        action_type=approval.action_type,
                        plan_sha256=current_plan,
                        status=ExecutionStatus.queued,
                        attempt=attempt,
                        requested_by=actor,
                        started_at=now,
                        updated_at=now,
                    )
                    if previous is None:
                        cursor.execute(
                            """
                            INSERT INTO workbench_response_executions(
                                tenant_id, execution_id, approval_id, action_type, plan_sha256,
                                status, attempt, requested_by, started_at, updated_at,
                                completed_at, result_summary, error_code
                            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                            """,
                            (
                                execution.tenant_id,
                                execution.execution_id,
                                execution.approval_id,
                                execution.action_type,
                                execution.plan_sha256,
                                execution.status.value,
                                execution.attempt,
                                execution.requested_by,
                                execution.started_at,
                                execution.updated_at,
                                execution.completed_at,
                                execution.result_summary,
                                execution.error_code,
                            ),
                        )
                    else:
                        cursor.execute(
                            """
                            UPDATE workbench_response_executions
                            SET status = %s, attempt = %s, requested_by = %s,
                                started_at = %s, updated_at = %s, completed_at = NULL,
                                result_summary = '', error_code = ''
                            WHERE tenant_id = %s AND execution_id = %s
                            """,
                            (
                                execution.status.value,
                                execution.attempt,
                                execution.requested_by,
                                execution.started_at,
                                execution.updated_at,
                                execution.tenant_id,
                                execution.execution_id,
                            ),
                        )
                    cursor.execute(
                        f"UPDATE workbench_approvals SET execution_status = 'queued' "
                        f"WHERE {' AND '.join(approval_clauses)}",
                        approval_parameters,
                    )
                    cursor.execute(
                        f"SELECT * FROM workbench_approvals WHERE {' AND '.join(approval_clauses)}",
                        approval_parameters,
                    )
                    updated_approval = _approval_from_row(cursor.fetchone())
                    if audit_factory is not None:
                        insert_audit_entry(
                            cursor,
                            build_audit_entry(audit_factory(updated_approval, execution)),
                        )
                    return updated_approval, execution
        except (NotFound, Conflict, AuditStoreError):
            raise
        except Exception as exc:
            raise ControlStoreError("response execution could not be queued") from exc

    def finish_response_execution(
        self,
        execution_id: str,
        *,
        status: str,
        result_summary: str = "",
        error_code: str = "",
        tenant_ids: tuple[str, ...] = (),
        audit_factory: Callable[[ApprovalRecord, ResponseExecutionRecord], AuditIntent] | None = None,
    ) -> tuple[ApprovalRecord, ResponseExecutionRecord]:
        final_status = ExecutionStatus(status)
        if final_status not in {
            ExecutionStatus.succeeded,
            ExecutionStatus.failed,
            ExecutionStatus.unknown,
        }:
            raise ValueError("response execution status must be succeeded, failed or unknown")
        execution_clauses, execution_parameters = _tenant_filter("tenant_id", tenant_ids)
        execution_clauses.append("execution_id = %s")
        execution_parameters.append(execution_id)
        try:
            with self._lock, self._connection.transaction():
                with self._lock_cursor() as cursor:
                    cursor.execute(
                        f"SELECT * FROM workbench_response_executions "
                        f"WHERE {' AND '.join(execution_clauses)} FOR UPDATE",
                        execution_parameters,
                    )
                    execution_row = cursor.fetchone()
                    if execution_row is None:
                        raise NotFound("The requested response execution does not exist.")
                    execution = _response_execution_from_row(execution_row)
                    approval_clauses, approval_parameters = _tenant_filter("tenant_id", tenant_ids)
                    approval_clauses.append("approval_id = %s")
                    approval_parameters.append(execution.approval_id)
                    cursor.execute(
                        f"SELECT * FROM workbench_approvals WHERE {' AND '.join(approval_clauses)} FOR UPDATE",
                        approval_parameters,
                    )
                    approval_row = cursor.fetchone()
                    if approval_row is None:
                        raise NotFound("The requested response plan does not exist.")
                    approval = _approval_from_row(approval_row)
                    if execution.status == final_status:
                        return approval, execution
                    if execution.status != ExecutionStatus.queued:
                        raise Conflict(
                            "The response execution is not in a finishable state.",
                            code="response_execution_not_finishable",
                        )
                    now = _now()
                    cursor.execute(
                        """
                        UPDATE workbench_response_executions
                        SET status = %s, updated_at = %s, completed_at = %s,
                            result_summary = %s, error_code = %s
                        WHERE tenant_id = %s AND execution_id = %s
                        """,
                        (
                            final_status.value,
                            now,
                            now,
                            result_summary,
                            error_code,
                            execution.tenant_id,
                            execution.execution_id,
                        ),
                    )
                    cursor.execute(
                        f"UPDATE workbench_approvals SET execution_status = %s "
                        f"WHERE {' AND '.join(approval_clauses)}",
                        [final_status.value, *approval_parameters],
                    )
                    finished = execution.model_copy(
                        update={
                            "status": final_status,
                            "updated_at": now,
                            "completed_at": now,
                            "result_summary": result_summary,
                            "error_code": error_code,
                        }
                    )
                    updated_approval = approval.model_copy(update={"execution_status": final_status})
                    if audit_factory is not None:
                        insert_audit_entry(
                            cursor,
                            build_audit_entry(audit_factory(updated_approval, finished)),
                        )
                    return updated_approval, finished
        except (NotFound, Conflict, AuditStoreError):
            raise
        except Exception as exc:
            raise ControlStoreError("response execution result could not be stored") from exc

    def get_response_execution(
        self,
        approval_id: str,
        *,
        tenant_ids: tuple[str, ...] = (),
    ) -> ResponseExecutionRecord | None:
        clauses, parameters = _tenant_filter("tenant_id", tenant_ids)
        clauses.append("approval_id = %s")
        parameters.append(approval_id)
        try:
            with self._lock, self._connection.transaction():
                with self._lock_cursor() as cursor:
                    cursor.execute(
                        f"SELECT * FROM workbench_response_executions "
                        f"WHERE {' AND '.join(clauses)} "
                        "ORDER BY updated_at DESC, execution_id DESC LIMIT 1",
                        parameters,
                    )
                    row = cursor.fetchone()
            return None if row is None else _response_execution_from_row(row)
        except Exception as exc:
            raise ControlStoreError("response execution read failed") from exc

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
        statements = (
            """
            CREATE TABLE IF NOT EXISTS workbench_cases (
                tenant_id TEXT NOT NULL,
                case_id TEXT NOT NULL,
                title TEXT NOT NULL,
                summary TEXT NOT NULL,
                advisory TEXT NOT NULL DEFAULT '',
                severity TEXT NOT NULL,
                status TEXT NOT NULL,
                owner TEXT NOT NULL,
                affected_entity_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
                evidence_count INTEGER NOT NULL DEFAULT 0,
                created_at TIMESTAMPTZ NOT NULL,
                updated_at TIMESTAMPTZ NOT NULL,
                version INTEGER NOT NULL DEFAULT 1,
                PRIMARY KEY (tenant_id, case_id)
            )
            """,
            """
            CREATE INDEX IF NOT EXISTS workbench_cases_queue_idx
            ON workbench_cases(tenant_id, updated_at DESC, case_id DESC)
            """,
            """
            CREATE TABLE IF NOT EXISTS workbench_approvals (
                tenant_id TEXT NOT NULL,
                approval_id TEXT NOT NULL,
                action_type TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                target_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
                target_values JSONB NOT NULL DEFAULT '[]'::jsonb,
                reason TEXT NOT NULL DEFAULT '',
                requested_by TEXT NOT NULL,
                plan_sha256 TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at TIMESTAMPTZ NOT NULL,
                expires_at TIMESTAMPTZ NOT NULL,
                decided_at TIMESTAMPTZ,
                decided_by TEXT,
                decision_comment TEXT,
                execution_status TEXT NOT NULL,
                impact_scope JSONB NOT NULL DEFAULT '[]'::jsonb,
                irreversible_risks JSONB NOT NULL DEFAULT '[]'::jsonb,
                PRIMARY KEY (tenant_id, approval_id)
            )
            """,
            """
            CREATE INDEX IF NOT EXISTS workbench_approvals_queue_idx
            ON workbench_approvals(tenant_id, status, created_at DESC, approval_id DESC)
            """,
            """
            CREATE TABLE IF NOT EXISTS workbench_saved_queries (
                tenant_id TEXT NOT NULL,
                query_id TEXT NOT NULL,
                name TEXT NOT NULL,
                created_by TEXT NOT NULL,
                created_at TIMESTAMPTZ NOT NULL,
                updated_at TIMESTAMPTZ NOT NULL,
                parameters JSONB NOT NULL DEFAULT '{}'::jsonb,
                PRIMARY KEY (tenant_id, query_id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS workbench_response_executions (
                tenant_id TEXT NOT NULL,
                execution_id TEXT NOT NULL,
                approval_id TEXT NOT NULL,
                action_type TEXT NOT NULL,
                plan_sha256 TEXT NOT NULL,
                status TEXT NOT NULL,
                attempt INTEGER NOT NULL,
                requested_by TEXT NOT NULL,
                started_at TIMESTAMPTZ NOT NULL,
                updated_at TIMESTAMPTZ NOT NULL,
                completed_at TIMESTAMPTZ,
                result_summary TEXT NOT NULL DEFAULT '',
                error_code TEXT NOT NULL DEFAULT '',
                PRIMARY KEY (tenant_id, execution_id),
                UNIQUE (tenant_id, approval_id)
            )
            """,
            """
            CREATE INDEX IF NOT EXISTS workbench_response_executions_queue_idx
            ON workbench_response_executions(tenant_id, status, updated_at DESC)
            """,
        )
        try:
            with self._connection.transaction():
                with self._connection.cursor() as cursor:
                    for statement in (*statements, *AUDIT_SCHEMA_STATEMENTS):
                        cursor.execute(statement)
        except Exception as exc:
            raise ControlStoreError("cannot create PostgreSQL workbench schema") from exc

    def _lock_cursor(self) -> Any:
        return self._connection.cursor(row_factory=self._dict_row)

    def _jsonb(self, value: Mapping[str, object] | list[object] | list[str]) -> Any:
        return self._psycopg.types.json.Jsonb(dict(value) if isinstance(value, Mapping) else value)


def _load_psycopg() -> Any:
    try:
        import psycopg  # type: ignore[import-not-found,unused-ignore]
        import psycopg.rows  # type: ignore[import-not-found,unused-ignore]
        import psycopg.types.json  # type: ignore[import-not-found,unused-ignore]
    except ImportError as exc:
        raise ControlStoreError(
            "psycopg is required for the live workbench control store; install highwall-platform[postgres]"
        ) from exc
    return psycopg


def _tenant_filter(column: str, tenant_ids: tuple[str, ...]) -> tuple[list[str], list[object]]:
    if not tenant_ids:
        return ["FALSE"], []
    placeholders = ", ".join(["%s"] * len(tenant_ids))
    return [f"{column} IN ({placeholders})"], list(tenant_ids)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _timestamp(value: Any) -> str:
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return str(value)


def _json_value(value: Any, default: Any) -> Any:
    if value is None:
        return default
    if isinstance(value, str):
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return default
    return value


def _case_from_row(row: Mapping[str, Any]) -> CaseRecord:
    return CaseRecord(
        case_id=str(row["case_id"]),
        tenant_id=str(row["tenant_id"]),
        title=str(row["title"]),
        summary=str(row["summary"]),
        advisory=str(row["advisory"]),
        severity=Severity(str(row["severity"])),
        status=CaseStatus(str(row["status"])),
        owner=str(row["owner"]),
        affected_entity_ids=list(_json_value(row["affected_entity_ids"], [])),
        evidence_count=int(row["evidence_count"]),
        created_at=_timestamp(row["created_at"]),
        updated_at=_timestamp(row["updated_at"]),
        version=int(row["version"]),
    )


def _approval_from_row(row: Mapping[str, Any]) -> ApprovalRecord:
    return ApprovalRecord(
        approval_id=str(row["approval_id"]),
        tenant_id=str(row["tenant_id"]),
        action_type=str(row["action_type"]),
        risk_level=RiskLevel(str(row["risk_level"])),
        target_ids=list(_json_value(row["target_ids"], [])),
        target_values=list(_json_value(row["target_values"], [])),
        reason=str(row["reason"]),
        requested_by=str(row["requested_by"]),
        plan_sha256=str(row["plan_sha256"]),
        status=ApprovalStatus(str(row["status"])),
        created_at=_timestamp(row["created_at"]),
        expires_at=_timestamp(row["expires_at"]),
        decided_at=None if row["decided_at"] is None else _timestamp(row["decided_at"]),
        decided_by=None if row["decided_by"] is None else str(row["decided_by"]),
        decision_comment=None if row["decision_comment"] is None else str(row["decision_comment"]),
        execution_status=ExecutionStatus(str(row["execution_status"])),
        impact_scope=list(_json_value(row["impact_scope"], [])),
        irreversible_risks=list(_json_value(row["irreversible_risks"], [])),
    )


def _query_from_row(row: Mapping[str, Any]) -> SavedQuery:
    return SavedQuery(
        query_id=str(row["query_id"]),
        tenant_id=str(row["tenant_id"]),
        name=str(row["name"]),
        created_by=str(row["created_by"]),
        created_at=_timestamp(row["created_at"]),
        updated_at=_timestamp(row["updated_at"]),
        parameters=dict(_json_value(row["parameters"], {})),
    )


def _response_execution_from_row(row: Mapping[str, Any]) -> ResponseExecutionRecord:
    return ResponseExecutionRecord(
        execution_id=str(row["execution_id"]),
        tenant_id=str(row["tenant_id"]),
        approval_id=str(row["approval_id"]),
        action_type=str(row["action_type"]),
        plan_sha256=str(row["plan_sha256"]),
        status=ExecutionStatus(str(row["status"])),
        attempt=int(row["attempt"]),
        requested_by=str(row["requested_by"]),
        started_at=_timestamp(row["started_at"]),
        updated_at=_timestamp(row["updated_at"]),
        completed_at=None if row["completed_at"] is None else _timestamp(row["completed_at"]),
        result_summary=str(row["result_summary"]),
        error_code=str(row["error_code"]),
    )


def _timestamp_is_stale(value: str, lease_seconds: int) -> bool:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return True
    return (datetime.now(timezone.utc) - parsed.astimezone(timezone.utc)).total_seconds() > lease_seconds


def _token() -> str:
    import secrets

    return secrets.token_hex(6)


__all__ = ["ControlStoreError", "PostgresWorkbenchControlStore"]
