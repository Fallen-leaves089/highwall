"""Response plan approval endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query

from ..audit import AuditIntent
from ..audited_writes import AuditedWrites
from ..auth import ROLE_ANALYST, Principal, require_role
from ..config import Settings
from ..deps import (
    get_approval_service,
    get_audited_writes,
    get_principal,
    get_repository,
    get_request_id,
    get_response_execution_service,
    get_response_executor,
    get_response_plan_service,
    get_settings,
)
from ..errors import ApiError, Conflict, NotFound, ValidationFailed
from ..models import (
    ApprovalDecisionRequest,
    ApprovalRecord,
    ApprovalStatus,
    ResponseExecutionRecord,
    ResponseExecutionRequest,
    ResponsePlanRequest,
)
from ..pagination import resolve_page
from ..repositories.base import ApprovalRepository
from ..responses import envelope, list_envelope
from ..services import (
    ApprovalService,
    ResponseExecutionService,
    ResponseExecutor,
    ResponsePlanService,
    execution_status_for,
)

router = APIRouter(tags=["approvals"])


@router.post("/approvals/plans/preview")
def preview_response_plan(
    payload: ResponsePlanRequest,
    request_id: str = Depends(get_request_id),
    service: ResponsePlanService = Depends(get_response_plan_service),
    principal: Principal = Depends(get_principal),
) -> dict[str, object]:
    """Validate and preview a typed response plan without persisting it."""

    require_role(principal, ROLE_ANALYST)
    data = service.preview(payload, principal, request_id)
    return envelope(data, request_id)


@router.post("/approvals")
def create_response_plan(
    payload: ResponsePlanRequest,
    request_id: str = Depends(get_request_id),
    repository: ApprovalRepository = Depends(get_repository),
    audited_writes: AuditedWrites = Depends(get_audited_writes),
    principal: Principal = Depends(get_principal),
    executor: ResponseExecutor | None = Depends(get_response_executor),
    service: ResponsePlanService = Depends(get_response_plan_service),
) -> dict[str, object]:
    """Create one immutable pending response plan idempotently."""

    require_role(principal, ROLE_ANALYST)
    proposed = service.prepare(payload, principal, request_id)

    def audit_intent(approval: ApprovalRecord) -> AuditIntent:
        return AuditIntent(
            request_id=request_id,
            actor=principal.subject,
            role=principal.role,
            action="approval.created",
            scope="approval",
            object_id=approval.approval_id,
            old_summary="",
            new_summary=(
                f"action={approval.action_type} risk={approval.risk_level.value} "
                f"targets={len(approval.target_ids)} expires={approval.expires_at}"
            )[:500],
        )

    stored, created = audited_writes.run(
        write=lambda audit_factory: repository.create_approval(
            proposed,
            tenant_ids=principal.tenants,
            audit_factory=audit_factory,
        ),
        audit_factory=audit_intent,
        success_intents=lambda result: (audit_intent(result[0]),) if result[1] else (),
    )
    if not created and not service.matches_request(stored, payload, principal):
        raise Conflict(
            "The idempotency key was already used for a different response plan.",
            code="idempotency_key_reused",
        )
    return envelope(
        {
            "approval": _approval_payload(
                stored,
                executor_enabled=executor is not None,
            ),
            "created": created,
        },
        request_id,
    )


@router.get("/approvals")
def list_approvals(
    request_id: str = Depends(get_request_id),
    repository: ApprovalRepository = Depends(get_repository),
    settings: Settings = Depends(get_settings),
    principal: Principal = Depends(get_principal),
    executor: ResponseExecutor | None = Depends(get_response_executor),
    status: str = Query(default=""),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=0, ge=0),
) -> dict[str, object]:
    """Return the response plan approval queue."""

    if status and status not in {item.value for item in ApprovalStatus}:
        raise ValidationFailed("Unknown approval status filter.", fields={"status": "unsupported value"})

    resolved_page, resolved_size = resolve_page(
        page,
        page_size or settings.limits.default_page_size,
        max_page_size=settings.limits.max_page_size,
        default_page_size=settings.limits.default_page_size,
    )
    approvals, total = repository.list_approvals(
        status=status,
        page=resolved_page,
        page_size=resolved_size,
        tenant_ids=principal.tenants,
    )
    data = [_approval_payload(item, executor_enabled=executor is not None) for item in approvals]
    return list_envelope(data, request_id, page=resolved_page, page_size=resolved_size, total=total)


@router.get("/approvals/{approval_id}")
def read_approval(
    approval_id: str,
    request_id: str = Depends(get_request_id),
    repository: ApprovalRepository = Depends(get_repository),
    principal: Principal = Depends(get_principal),
    executor: ResponseExecutor | None = Depends(get_response_executor),
) -> dict[str, object]:
    """Return a single response plan with its impact scope."""

    approval = repository.get_approval(approval_id, tenant_ids=principal.tenants)
    if approval is None:
        raise NotFound("The requested response plan does not exist.")
    execution = repository.get_response_execution(approval_id, tenant_ids=principal.tenants)
    return envelope(
        _approval_payload(approval, executor_enabled=executor is not None, execution=execution),
        request_id,
    )


@router.post("/approvals/{approval_id}/decision")
def decide_approval(
    approval_id: str,
    payload: ApprovalDecisionRequest,
    request_id: str = Depends(get_request_id),
    repository: ApprovalRepository = Depends(get_repository),
    audited_writes: AuditedWrites = Depends(get_audited_writes),
    principal: Principal = Depends(get_principal),
    executor: ResponseExecutor | None = Depends(get_response_executor),
    service: ApprovalService = Depends(get_approval_service),
) -> dict[str, object]:
    """Approve or reject a response plan. Every outcome is audited."""

    existing = repository.get_approval(approval_id, tenant_ids=principal.tenants)
    if existing is None:
        raise NotFound("The requested response plan does not exist.")
    try:
        service.validate_decision(existing, decision=payload.decision)
    except ValidationFailed as exc:
        audited_writes.record_refusal(
            AuditIntent(
                request_id=request_id,
                actor=principal.subject,
                role=principal.role,
                action="approval.refused",
                scope="approval",
                object_id=approval_id,
                old_summary=f"status={existing.status.value}",
                new_summary=(
                    f"response_policy_violation violations={exc.fields.get('violations', '')}"
                )[:500],
                result="denied",
            )
        )
        raise

    def audit_intent(
        updated: ApprovalRecord,
        previous: ApprovalRecord,
        outcome: str,
    ) -> AuditIntent:
        if outcome == "ok":
            return AuditIntent(
                request_id=request_id,
                actor=principal.subject,
                role=principal.role,
                action="approval.approved" if payload.decision == "approve" else "approval.rejected",
                scope="approval",
                object_id=approval_id,
                old_summary=f"status={previous.status.value} plan={previous.plan_sha256}",
                new_summary=(
                    f"status={updated.status.value} plan={updated.plan_sha256} outcome={outcome} "
                    f"comment={updated.decision_comment or ''}"[:500]
                ),
            )
        reason = "approval_expired" if outcome == "expired" else outcome
        return AuditIntent(
            request_id=request_id,
            actor=principal.subject,
            role=principal.role,
            action="approval.refused",
            scope="approval",
            object_id=approval_id,
            old_summary=f"status={previous.status.value}",
            new_summary=f"{reason} comment={payload.comment}"[:500],
            result="denied",
        )

    updated, _previous, _outcome = audited_writes.run(
        write=lambda audit_factory: service.decide(
            approval_id,
            decision=payload.decision,
            comment=payload.comment,
            plan_sha256=payload.plan_sha256,
            principal=principal,
            tenant_ids=principal.tenants,
            audit_factory=audit_factory,
        ),
        audit_factory=audit_intent,
        success_intents=lambda result: (audit_intent(*result),),
        error_intent=lambda exc: (
            audit_intent(existing, existing, exc.code) if isinstance(exc, ApiError) else None
        ),
    )
    return envelope(_approval_payload(updated, executor_enabled=executor is not None), request_id)


@router.post("/approvals/{approval_id}/execute")
def execute_approval(
    approval_id: str,
    payload: ResponseExecutionRequest,
    request_id: str = Depends(get_request_id),
    principal: Principal = Depends(get_principal),
    service: ResponseExecutionService = Depends(get_response_execution_service),
) -> dict[str, object]:
    """Execute one approved plan through the configured typed adapter."""

    approval, execution = service.execute(approval_id, payload, principal, request_id)
    return envelope(
        _approval_payload(
            approval,
            executor_enabled=service.executor_available,
            execution=execution,
        ),
        request_id,
    )


def _approval_payload(
    approval: ApprovalRecord,
    *,
    executor_enabled: bool = False,
    execution: ResponseExecutionRecord | None = None,
) -> dict[str, object]:
    payload = approval.model_dump(mode="json")
    payload["execution_status"] = execution_status_for(approval).value
    payload["executor_enabled"] = executor_enabled
    payload["execution"] = None if execution is None else execution.model_dump(mode="json")
    return payload
