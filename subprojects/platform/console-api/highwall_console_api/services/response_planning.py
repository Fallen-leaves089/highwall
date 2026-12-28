"""Preview and immutable plan creation for typed response actions."""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timedelta, timezone

from ..action_catalog import action_definition, validate_approval_policy
from ..auth import Principal
from ..errors import ValidationFailed
from ..models import (
    ApprovalRecord,
    ApprovalStatus,
    ExecutionStatus,
    ResponsePlanRequest,
    RiskLevel,
    utc_now,
)
from ..plans import compute_plan_hash
from ..redaction import redact_text

_RESPONSE_TARGET_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")


class ResponsePlanService:
    """Preview and build immutable typed response plans."""

    def preview(
        self,
        request: ResponsePlanRequest,
        principal: Principal,
        request_id: str,
    ) -> dict[str, object]:
        candidate = self._build_candidate(request, principal, request_id)
        policy = validate_approval_policy(candidate)
        return {
            "candidate": candidate.model_dump(mode="json"),
            "policy": policy,
            "valid": bool(policy["valid"]),
            "final_plan_requires_submission": True,
        }

    def prepare(
        self,
        request: ResponsePlanRequest,
        principal: Principal,
        request_id: str,
    ) -> ApprovalRecord:
        candidate = self._build_candidate(request, principal, request_id)
        policy = validate_approval_policy(candidate)
        if not policy["valid"]:
            codes = ",".join(
                str(item.get("code", "policy_violation"))
                for item in policy["violations"]
            )
            raise ValidationFailed(
                "The response plan violates the action policy.",
                code="response_policy_violation",
                fields={"violations": codes},
            )
        return candidate.model_copy(
            update={"plan_sha256": compute_plan_hash(candidate)}
        )

    def matches_request(
        self,
        existing: ApprovalRecord,
        request: ResponsePlanRequest,
        principal: Principal,
    ) -> bool:
        definition = action_definition(request.action_type)
        if definition is None:
            return False
        target_values = request.target_values or list(request.target_ids)
        created = datetime.fromisoformat(existing.created_at.replace("Z", "+00:00"))
        expires = datetime.fromisoformat(existing.expires_at.replace("Z", "+00:00"))
        return (
            existing.tenant_id == principal.scope(request.tenant_id)
            and existing.action_type == request.action_type
            and existing.risk_level == RiskLevel(definition.risk_level)
            and existing.target_ids == list(request.target_ids)
            and existing.target_values == [redact_text(item)[:512] for item in target_values]
            and existing.reason == redact_text(request.reason)[:2000]
            and existing.requested_by == principal.subject
            and int((expires - created).total_seconds()) == request.ttl_seconds
            and existing.impact_scope
            == [redact_text(item)[:512] for item in request.impact_scope]
            and existing.irreversible_risks
            == [redact_text(item)[:512] for item in request.irreversible_risks]
        )

    def _build_candidate(
        self,
        request: ResponsePlanRequest,
        principal: Principal,
        request_id: str,
    ) -> ApprovalRecord:
        definition = action_definition(request.action_type)
        if definition is None:
            raise ValidationFailed(
                "The action type is not present in the response action catalog.",
                code="response_action_unsupported",
                fields={"action_type": "unsupported"},
            )
        if any(not _RESPONSE_TARGET_ID_RE.fullmatch(target) for target in request.target_ids):
            raise ValidationFailed(
                "Response plan targets must be stable identifiers.",
                fields={"target_ids": "invalid stable identifier"},
            )
        if len(set(request.target_ids)) != len(request.target_ids):
            raise ValidationFailed(
                "Response plan targets must be unique.",
                fields={"target_ids": "duplicate target"},
            )
        if request.target_values and len(request.target_values) != len(request.target_ids):
            raise ValidationFailed(
                "target_values must align with target_ids when provided.",
                fields={"target_values": "length must match target_ids"},
            )
        if request.ttl_seconds > definition.max_ttl_seconds:
            raise ValidationFailed(
                "The requested TTL exceeds the action limit.",
                fields={"ttl_seconds": f"must not exceed {definition.max_ttl_seconds}"},
            )
        tenant_id = principal.scope(request.tenant_id)
        created_at = utc_now()
        expires_at = (
            datetime.fromisoformat(created_at.replace("Z", "+00:00"))
            + timedelta(seconds=request.ttl_seconds)
        ).astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        approval_id = "apr-" + hashlib.sha256(
            f"{tenant_id}\x00{request_id}".encode("utf-8")
        ).hexdigest()[:24]
        target_values = request.target_values or list(request.target_ids)
        return ApprovalRecord(
            approval_id=approval_id,
            tenant_id=tenant_id,
            action_type=request.action_type,
            risk_level=RiskLevel(definition.risk_level),
            target_ids=list(request.target_ids),
            target_values=[redact_text(item)[:512] for item in target_values],
            reason=redact_text(request.reason)[:2000],
            requested_by=principal.subject,
            plan_sha256="",
            status=ApprovalStatus.pending,
            created_at=created_at,
            expires_at=expires_at,
            execution_status=ExecutionStatus.not_started,
            impact_scope=[redact_text(item)[:512] for item in request.impact_scope],
            irreversible_risks=[
                redact_text(item)[:512] for item in request.irreversible_risks
            ],
        )
