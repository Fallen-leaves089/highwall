"""Response plan approval endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query

from ..action_catalog import validate_approval_policy
from ..audit import AuditIntent, AuditLog
from ..auth import ROLE_ANALYST, Principal, require_role
from ..config import Settings
from ..deps import get_audit, get_principal, get_repository, get_request_id, get_response_executor, get_settings
from ..errors import ApiError, Conflict, NotFound, ValidationFailed
from ..models import (
    ApprovalDecisionRequest,
    ApprovalRecord,
    ApprovalStatus,
    ResponseExecutionRecord,
    ResponseExecutionRequest,
    ResponsePlanRequest,
    utc_now,
)
from ..pagination import resolve_page
from ..repositories.base import WorkbenchRepository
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
    principal: Principal = Depends(get_principal),
) -> dict[str, object]:
    """Validate and preview a typed response plan without persisting it."""

    require_role(principal, ROLE_ANALYST)
    data = ResponsePlanService().preview(payload, principal, request_id)
    return envelope(data, request_id)


@router.post("/approvals")
def create_response_plan(
    payload: ResponsePlanRequest,
    request_id: str = Depends(get_request_id),
    repository: WorkbenchRepository = Depends(get_repository),
    audit: AuditLog = Depends(get_audit),
    principal: Principal = Depends(get_principal),
    executor: ResponseExecutor | None = Depends(get_response_executor),
) -> dict[str, object]:
    """Create one immutable pending response plan idempotently."""

    require_role(principal, ROLE_ANALYST)
    service = ResponsePlanService()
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

    if bool(getattr(repository, "supports_atomic_audit", False)):
        stored, created = repository.create_approval(
            proposed,
            tenant_ids=principal.tenants,
            audit_factory=audit_intent,
        )
    else:
        audit.ensure_available()
        stored, created = repository.create_approval(
            proposed,
            tenant_ids=principal.tenants,
        )
        if created:
            audit.record_intent(audit_intent(stored))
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
    repository: WorkbenchRepository = Depends(get_repository),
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
    repository: WorkbenchRepository = Depends(get_repository),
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
    repository: WorkbenchRepository = Depends(get_repository),
    audit: AuditLog = Depends(get_audit),
    principal: Principal = Depends(get_principal),
    executor: ResponseExecutor | None = Depends(get_response_executor),
) -> dict[str, object]:
    """Approve or reject a response plan. Every outcome is audited."""

    existing = repository.get_approval(approval_id, tenant_ids=principal.tenants)
    if existing is None:
        raise NotFound("The requested response plan does not exist.")
    if payload.decision == "approve" and existing.expires_at > utc_now():
        policy = validate_approval_policy(existing)
        if not policy["valid"]:
            codes = ",".join(
                str(item.get("code", "policy_violation"))
                for item in policy["violations"]
            )
            audit.ensure_available()
            audit.record_intent(
                AuditIntent(
                    request_id=request_id,
                    actor=principal.subject,
                    role=principal.role,
                    action="approval.refused",
                    scope="approval",
                    object_id=approval_id,
                    old_summary=f"status={existing.status.value}",
                    new_summary=f"response_policy_violation violations={codes}"[:500],
                    result="denied",
                )
            )
            raise ValidationFailed(
                "The response plan violates the action policy.",
                code="response_policy_violation",
                fields={"violations": codes},
            )

    service = ApprovalService(repository)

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

    if bool(getattr(repository, "supports_atomic_audit", False)):
        try:
            updated, previous, outcome = service.decide(
                approval_id,
                decision=payload.decision,
                comment=payload.comment,
                plan_sha256=payload.plan_sha256,
                principal=principal,
                tenant_ids=principal.tenants,
                audit_factory=audit_intent,
            )
        except ApiError:
            # The repository already committed the refusal audit in the same
            # transaction, or rolled the entire transaction back.
            raise
    else:
        audit.ensure_available()
        try:
            updated, previous, outcome = service.decide(
                approval_id,
                decision=payload.decision,
                comment=payload.comment,
                plan_sha256=payload.plan_sha256,
                principal=principal,
                tenant_ids=principal.tenants,
            )
        except ApiError as exc:
            refusal = audit_intent(existing, existing, exc.code)
            audit.record_intent(refusal)
            raise
        intent = audit_intent(updated, previous, outcome)
        audit.record_intent(intent)
    return envelope(_approval_payload(updated, executor_enabled=executor is not None), request_id)


@router.post("/approvals/{approval_id}/execute")
def execute_approval(
    approval_id: str,
    payload: ResponseExecutionRequest,
    request_id: str = Depends(get_request_id),
    repository: WorkbenchRepository = Depends(get_repository),
    audit: AuditLog = Depends(get_audit),
    principal: Principal = Depends(get_principal),
    executor: ResponseExecutor | None = Depends(get_response_executor),
) -> dict[str, object]:
    """Execute one approved plan through the configured typed adapter."""

    service = ResponseExecutionService(repository, executor, audit)
    approval, execution = service.execute(approval_id, payload, principal, request_id)
    return envelope(
        _approval_payload(approval, executor_enabled=executor is not None, execution=execution),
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
