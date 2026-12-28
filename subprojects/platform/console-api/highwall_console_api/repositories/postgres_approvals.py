"""PostgreSQL approval and response-execution operations."""

from __future__ import annotations

from collections.abc import Callable

from ..audit import AuditIntent, build_audit_entry
from ..audit_postgres import AuditStoreError, insert_audit_entry
from ..errors import Conflict, NotFound
from ..models import ApprovalRecord, ApprovalStatus, ExecutionStatus, ResponseExecutionRecord
from ..plans import compute_execution_id, compute_plan_hash
from .postgres_base import ControlStoreError, PostgresControlBase
from .postgres_rows import _approval_from_row, _response_execution_from_row
from .postgres_sql import _now, _tenant_filter, _timestamp_is_stale

_EXECUTION_LEASE_SECONDS = 300


class ApprovalPostgresMixin(PostgresControlBase):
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
