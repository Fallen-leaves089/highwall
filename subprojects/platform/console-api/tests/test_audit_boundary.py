"""Audit boundary tests for the coordinated write path.

The coordinator owns the transaction boundary. These tests pin the two
deployment policies down: a repository with atomic audit support receives the
audit intent, every other repository gets a separately written audit trail.
"""

from __future__ import annotations

import unittest
from datetime import datetime, timedelta

from highwall_console_api.audit import AuditEntry, AuditIntent, AuditLog
from highwall_console_api.audited_writes import AuditedWrites
from highwall_console_api.auth import ROLE_RESPONDER, Principal
from highwall_console_api.models import (
    ApprovalRecord,
    ApprovalStatus,
    ExecutionStatus,
    ResponseExecutionRecord,
    ResponseExecutionRequest,
    RiskLevel,
    utc_now,
)
from highwall_console_api.plans import compute_plan_hash
from highwall_console_api.services import (
    RESPONSE_ACTION_TYPES,
    ResponseActionResult,
    ResponseExecutionService,
)


class RecordingAudit(AuditLog):
    """Audit log that keeps the order of its calls."""

    def __init__(self) -> None:
        super().__init__()
        self.events: list[str] = []

    def ensure_available(self) -> None:
        self.events.append("ensure")

    def record_intent(self, intent: AuditIntent) -> AuditEntry:
        self.events.append(f"record:{intent.action}")
        return super().record_intent(intent)


class StubExecutionRepository:
    """Approval repository that reports the audit factory it was handed."""

    def __init__(self, approval: ApprovalRecord, *, atomic: bool) -> None:
        self.supports_atomic_audit = atomic
        self._approval = approval
        self.audit_factories: list[object] = []
        self.audit_intents: list[AuditIntent] = []

    def get_approval(
        self,
        approval_id: str,
        *,
        tenant_ids: tuple[str, ...] = (),
    ) -> ApprovalRecord | None:
        if approval_id != self._approval.approval_id:
            return None
        return self._approval

    def begin_response_execution(
        self,
        approval_id: str,
        *,
        plan_sha256: str,
        actor: str,
        tenant_ids: tuple[str, ...] = (),
        audit_factory: object = None,
    ) -> tuple[ApprovalRecord, ResponseExecutionRecord]:
        self.audit_factories.append(audit_factory)
        now = utc_now()
        execution = ResponseExecutionRecord(
            execution_id="act-test",
            tenant_id=self._approval.tenant_id,
            approval_id=approval_id,
            action_type=self._approval.action_type,
            plan_sha256=plan_sha256,
            status=ExecutionStatus.queued,
            attempt=1,
            requested_by=actor,
            started_at=now,
            updated_at=now,
        )
        updated = self._approval.model_copy(update={"execution_status": ExecutionStatus.queued})
        if audit_factory is not None:
            self.audit_intents.append(audit_factory(updated, execution))
        return updated, execution

    def finish_response_execution(
        self,
        execution_id: str,
        *,
        status: str,
        result_summary: str = "",
        error_code: str = "",
        tenant_ids: tuple[str, ...] = (),
        audit_factory: object = None,
    ) -> tuple[ApprovalRecord, ResponseExecutionRecord]:
        self.audit_factories.append(audit_factory)
        now = utc_now()
        execution = ResponseExecutionRecord(
            execution_id=execution_id,
            tenant_id=self._approval.tenant_id,
            approval_id=self._approval.approval_id,
            action_type=self._approval.action_type,
            plan_sha256=self._approval.plan_sha256,
            status=ExecutionStatus(status),
            attempt=1,
            requested_by=self._approval.requested_by,
            started_at=now,
            updated_at=now,
            completed_at=now,
            result_summary=result_summary,
            error_code=error_code,
        )
        updated = self._approval.model_copy(update={"execution_status": execution.status})
        if audit_factory is not None:
            self.audit_intents.append(audit_factory(updated, execution))
        return updated, execution


class StubExecutor:
    """Response adapter that always succeeds."""

    @property
    def supported_actions(self) -> frozenset[str]:
        return RESPONSE_ACTION_TYPES

    def execute(self, approval: ApprovalRecord, execution: object) -> ResponseActionResult:
        return ResponseActionResult(
            status=ExecutionStatus.succeeded,
            summary=f"executed {approval.approval_id}",
        )


def build_approval() -> ApprovalRecord:
    """Return a policy compliant and approved response plan."""

    created_at = utc_now()
    expires_at = (
        datetime.fromisoformat(created_at.replace("Z", "+00:00"))
        + timedelta(days=1)
    ).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    approval = ApprovalRecord(
        approval_id="apr-test",
        tenant_id="tenant-demo",
        action_type="quarantine_endpoint",
        risk_level=RiskLevel.R2,
        target_ids=["device-1"],
        requested_by="analyst",
        created_at=created_at,
        expires_at=expires_at,
        status=ApprovalStatus.approved,
    )
    return approval.model_copy(update={"plan_sha256": compute_plan_hash(approval)})


class AuditBoundaryTests(unittest.TestCase):
    def _execute(self, repository: StubExecutionRepository, audit: RecordingAudit) -> None:
        approval = repository._approval
        service = ResponseExecutionService(
            repository,  # type: ignore[arg-type]
            StubExecutor(),
            AuditedWrites(repository, audit),  # type: ignore[arg-type]
        )
        request = ResponseExecutionRequest(
            plan_sha256=approval.plan_sha256,
            confirmation=f"execute:{approval.approval_id}:{approval.plan_sha256}",
        )
        principal = Principal(
            subject="responder",
            role=ROLE_RESPONDER,
            demo=True,
            tenants=("tenant-demo",),
        )
        service.execute(approval.approval_id, request, principal, "req-test")

    def test_atomic_repository_commits_the_audit_with_the_business_write(self) -> None:
        approval = build_approval()
        repository = StubExecutionRepository(approval, atomic=True)
        audit = RecordingAudit()

        self._execute(repository, audit)

        self.assertEqual(
            [intent.action for intent in repository.audit_intents],
            ["response.queued", "response.succeeded"],
        )
        self.assertEqual(audit.events, [])

    def test_repository_without_atomic_audit_gets_a_separate_audit_trail(self) -> None:
        approval = build_approval()
        repository = StubExecutionRepository(approval, atomic=False)
        audit = RecordingAudit()

        self._execute(repository, audit)

        self.assertEqual(repository.audit_factories, [None, None])
        self.assertEqual(repository.audit_intents, [])
        self.assertEqual(
            audit.events,
            [
                "ensure",
                "record:response.queued",
                "ensure",
                "record:response.succeeded",
            ],
        )

    def test_refusal_is_written_after_the_audit_storage_is_confirmed(self) -> None:
        audit = RecordingAudit()
        writes = AuditedWrites(StubExecutionRepository(build_approval(), atomic=False), audit)

        writes.record_refusal(
            AuditIntent(
                request_id="req-test",
                actor="responder",
                role=ROLE_RESPONDER,
                action="approval.refused",
                scope="approval",
                object_id="apr-test",
                result="denied",
            )
        )

        self.assertEqual(audit.events, ["ensure", "record:approval.refused"])


if __name__ == "__main__":
    unittest.main()
