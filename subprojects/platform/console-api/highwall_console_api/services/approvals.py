"""Approval decision policy and state transitions."""

from __future__ import annotations

from collections.abc import Callable

from ..action_catalog import validate_approval_policy
from ..audit import AuditIntent
from ..auth import ROLE_RESPONDER, Principal, require_role
from ..errors import Conflict, ValidationFailed
from ..models import ApprovalRecord, ApprovalStatus, utc_now
from ..repositories.base import ApprovalRepository


class ApprovalService:
    """Approval decisions for typed response plans.

    Every outcome is reported to the caller so the router can write a
    complete audit trail, including the refused decisions.
    """

    def __init__(self, repository: ApprovalRepository) -> None:
        self._repository = repository

    def validate_decision(self, approval: ApprovalRecord, *, decision: str) -> None:
        """Refuse a decision that the action policy does not allow."""

        if decision != "approve":
            return
        if approval.expires_at <= utc_now():
            return
        policy = validate_approval_policy(approval)
        if policy["valid"]:
            return
        codes = ",".join(
            str(item.get("code", "policy_violation"))
            for item in policy["violations"]
        )
        raise ValidationFailed(
            "The response plan violates the action policy.",
            code="response_policy_violation",
            fields={"violations": codes},
        )

    def decide(
        self,
        approval_id: str,
        *,
        decision: str,
        comment: str,
        plan_sha256: str,
        principal: Principal,
        tenant_ids: tuple[str, ...] = (),
        audit_factory: Callable[[ApprovalRecord, ApprovalRecord, str], AuditIntent] | None = None,
    ) -> tuple[ApprovalRecord, ApprovalRecord, str]:
        require_role(principal, ROLE_RESPONDER)
        if not comment.strip():
            raise ValidationFailed(
                "A decision comment is required and is written to the audit trail.",
                fields={"comment": "required"},
            )
        if decision == "approve":
            approval = self._repository.get_approval(approval_id, tenant_ids=tenant_ids)
            if approval is not None:
                self.validate_decision(approval, decision=decision)
        updated, previous, outcome = self._repository.decide_approval(
            approval_id,
            decision=decision,
            comment=comment.strip(),
            plan_sha256=plan_sha256,
            actor=principal.subject,
            tenant_ids=tenant_ids,
            audit_factory=audit_factory,
        )
        if outcome == "plan_hash_mismatch":
            raise Conflict(
                "The response plan changed since it was loaded. Reload the plan and try again.",
                code="plan_hash_mismatch",
                fields={"plan_sha256": "does not match the current plan"},
            )
        if outcome == "already_decided":
            raise Conflict(
                "This response plan was already decided.",
                code="already_decided",
                fields={"status": previous.status.value if previous else "unknown"},
            )
        if outcome == "expired":
            raise Conflict(
                "This response plan expired before it was decided.",
                code="approval_expired",
                fields={"status": ApprovalStatus.expired.value},
            )
        return updated, previous, outcome
