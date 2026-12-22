"""Idempotent execution of approved typed response plans."""

from __future__ import annotations

from ..action_catalog import validate_approval_policy
from ..audit import AuditIntent
from ..audited_writes import AuditedWrites
from ..auth import ROLE_ADMIN, ROLE_RESPONDER, Principal, require_role
from ..errors import Conflict, FeatureDisabled, NotFound, ValidationFailed
from ..models import (
    ApprovalRecord,
    ApprovalStatus,
    ExecutionStatus,
    ResponseExecutionRecord,
    ResponseExecutionRequest,
    RiskLevel,
    utc_now,
)
from ..plans import compute_plan_hash
from ..redaction import redact_text
from ..repositories.base import ApprovalRepository
from .response_actions import (
    RESPONSE_ACTION_TYPES,
    ResponseActionResult,
    ResponseExecutor,
)


class ResponseExecutionService:
    """Execute an approved response plan through a typed, idempotent adapter."""

    def __init__(
        self,
        repository: ApprovalRepository,
        executor: ResponseExecutor | None,
        audited_writes: AuditedWrites,
    ) -> None:
        self._repository = repository
        self._executor = executor
        self._audited_writes = audited_writes

    @property
    def executor_available(self) -> bool:
        return self._executor is not None

    def execute(
        self,
        approval_id: str,
        request: ResponseExecutionRequest,
        principal: Principal,
        request_id: str,
    ) -> tuple[ApprovalRecord, ResponseExecutionRecord]:
        require_role(principal, ROLE_RESPONDER)
        if self._executor is None:
            raise FeatureDisabled(
                "No response executor is configured for this deployment.",
                code="response_executor_unavailable",
            )

        approval = self._repository.get_approval(approval_id, tenant_ids=principal.tenants)
        if approval is None:
            raise NotFound("The requested response plan does not exist.")
        if approval.status != ApprovalStatus.approved:
            raise Conflict(
                "Only an approved response plan can be executed.",
                code="approval_not_approved",
                fields={"status": approval.status.value},
            )
        if approval.action_type not in RESPONSE_ACTION_TYPES:
            raise FeatureDisabled(
                "The response action type is not supported by the action gateway.",
                code="response_action_unsupported",
            )
        if approval.action_type not in self._executor.supported_actions:
            raise FeatureDisabled(
                "The configured executor does not support this response action.",
                code="response_action_unsupported",
            )
        if approval.expires_at <= utc_now():
            raise Conflict(
                "The response plan expired before execution.",
                code="approval_expired",
            )

        current_plan = compute_plan_hash(approval)
        if request.plan_sha256 != current_plan:
            raise Conflict(
                "The response plan changed since it was approved.",
                code="plan_hash_mismatch",
                fields={"plan_sha256": "does not match the approved plan"},
            )
        expected_confirmation = f"execute:{approval_id}:{current_plan}"
        if request.confirmation != expected_confirmation:
            raise ValidationFailed(
                "The execution confirmation does not match this approved plan.",
                code="response_confirmation_invalid",
                fields={"confirmation": f"must equal {expected_confirmation}"},
            )
        if approval.risk_level == RiskLevel.R3:
            require_role(principal, ROLE_ADMIN)
            if not request.acknowledge_irreversible:
                raise ValidationFailed(
                    "An R3 action requires explicit irreversible-risk acknowledgement.",
                    fields={"acknowledge_irreversible": "must be true"},
                )

        policy = validate_approval_policy(approval)
        if not policy["valid"]:
            codes = ",".join(
                str(item.get("code", "policy_violation"))
                for item in policy["violations"]
            )
            raise Conflict(
                "The approved response plan violates the action policy.",
                code="response_policy_violation",
                fields={"violations": codes},
            )

        def begin_audit_intent(
            updated: ApprovalRecord,
            execution: ResponseExecutionRecord,
        ) -> AuditIntent:
            action = "response.retried" if execution.attempt > 1 else "response.queued"
            return AuditIntent(
                request_id=request_id,
                actor=principal.subject,
                role=principal.role,
                action=action,
                scope="response",
                object_id=execution.execution_id,
                old_summary=f"approval={approval_id} execution={approval.execution_status.value}",
                new_summary=(
                    f"attempt={execution.attempt} action={updated.action_type} "
                    f"risk={updated.risk_level.value} status={execution.status.value}"
                ),
            )

        updated, execution = self._audited_writes.run(
            write=lambda audit_factory: self._repository.begin_response_execution(
                approval_id,
                plan_sha256=current_plan,
                actor=principal.subject,
                tenant_ids=principal.tenants,
                audit_factory=audit_factory,
            ),
            audit_factory=begin_audit_intent,
            success_intents=lambda result: (
                ()
                if result[1].status == ExecutionStatus.succeeded
                else (begin_audit_intent(*result),)
            ),
        )

        if execution.status == ExecutionStatus.succeeded:
            return updated, execution

        try:
            result = self._executor.execute(updated, execution)
        except Exception:
            result = ResponseActionResult(
                status=ExecutionStatus.unknown,
                summary="The response executor raised an exception; side-effect state is unknown.",
                error_code="executor_exception",
            )
        if result.status not in {
            ExecutionStatus.succeeded,
            ExecutionStatus.failed,
            ExecutionStatus.unknown,
        }:
            result = ResponseActionResult(
                status=ExecutionStatus.unknown,
                summary="The response executor returned an invalid status.",
                error_code="invalid_executor_result",
            )

        summary = redact_text(result.summary)[:1000]
        error_code = redact_text(result.error_code)[:128]

        def finish_audit_intent(
            final_approval: ApprovalRecord,
            finished: ResponseExecutionRecord,
        ) -> AuditIntent:
            return AuditIntent(
                request_id=request_id,
                actor=principal.subject,
                role=principal.role,
                action=(
                    "response.succeeded"
                    if finished.status == ExecutionStatus.succeeded
                    else "response.unknown"
                    if finished.status == ExecutionStatus.unknown
                    else "response.failed"
                ),
                scope="response",
                object_id=finished.execution_id,
                old_summary=f"status={ExecutionStatus.queued.value} attempt={finished.attempt}",
                new_summary=(
                    f"status={finished.status.value} action={final_approval.action_type} "
                    f"error={finished.error_code} summary={finished.result_summary}"
                )[:500],
                result=(
                    "success"
                    if finished.status == ExecutionStatus.succeeded
                    else "unknown"
                    if finished.status == ExecutionStatus.unknown
                    else "failed"
                ),
            )

        execution_id = execution.execution_id
        final_approval, execution = self._audited_writes.run(
            write=lambda audit_factory: self._repository.finish_response_execution(
                execution_id,
                status=result.status.value,
                result_summary=summary,
                error_code=error_code,
                tenant_ids=principal.tenants,
                audit_factory=audit_factory,
            ),
            audit_factory=finish_audit_intent,
            success_intents=lambda finished: (finish_audit_intent(*finished),),
        )
        return final_approval, execution


def execution_status_for(approval: ApprovalRecord) -> ExecutionStatus:
    """Return the durable execution state without conflating it with approval."""

    return approval.execution_status
