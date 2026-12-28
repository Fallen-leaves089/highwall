"""Controlled promotion of detection outputs into Workbench cases."""

from __future__ import annotations

import hashlib

from fastapi import APIRouter, Depends

from ..audit import AuditIntent
from ..audited_writes import AuditedWrites
from ..auth import ROLE_ANALYST, Principal, require_role
from ..deps import (
    get_audited_writes,
    get_detection_repository,
    get_principal,
    get_repository,
    get_request_id,
)
from ..detection_repository import DetectionRepository
from ..errors import NotFound, ValidationFailed
from ..models import Severity
from ..repositories.base import CaseRepository
from ..responses import envelope

router = APIRouter()


@router.post("/campaigns/{campaign_id}/promote")
def promote_campaign(
    campaign_id: str,
    request_id: str = Depends(get_request_id),
    detection: DetectionRepository = Depends(get_detection_repository),
    repository: CaseRepository = Depends(get_repository),
    audited_writes: AuditedWrites = Depends(get_audited_writes),
    principal: Principal = Depends(get_principal),
) -> dict[str, object]:
    """Promote one open campaign into an idempotent Workbench case."""

    require_role(principal, ROLE_ANALYST)
    campaign = detection.get_campaign(campaign_id, tenant_ids=principal.tenants)
    if campaign is None:
        raise NotFound("The requested campaign does not exist.")
    if str(campaign.get("status", "")) != "open":
        raise ValidationFailed("Only open campaigns can be promoted.")
    tenant_id = str(campaign.get("tenant_id", ""))
    if tenant_id not in principal.tenants:
        raise NotFound("The requested campaign does not exist.")
    try:
        severity = Severity(str(campaign.get("severity", "")))
    except ValueError as exc:
        raise ValidationFailed("The campaign has an invalid severity.") from exc
    finding_ids = [str(item) for item in campaign.get("finding_ids", [])]
    entity_ids = [str(item) for item in campaign.get("entity_ids", [])]
    techniques = [str(item) for item in campaign.get("techniques", [])]
    title = str(campaign.get("name", "APT campaign"))[:200]
    summary_text = str(campaign.get("summary", ""))[:3500]
    summary = (
        summary_text
        + "\nTechniques: "
        + ", ".join(techniques[:32])
    )[:4000]
    case_id = "case-campaign-" + hashlib.sha256(campaign_id.encode("utf-8")).hexdigest()[:24]

    def audit_intent(case: object) -> AuditIntent:
        return AuditIntent(
            request_id=request_id,
            actor=principal.subject,
            role=principal.role,
            action="case.created",
            scope="case",
            object_id=str(getattr(case, "case_id", case_id)),
            old_summary=f"campaign={campaign_id}",
            new_summary=(
                f"findings={len(finding_ids)} entities={len(entity_ids)} "
                f"techniques={len(techniques)}"
            ),
        )

    case, created = audited_writes.run(
        write=lambda audit_factory: repository.create_case(
            case_id=case_id,
            tenant_id=tenant_id,
            title=title,
            summary=summary,
            severity=severity,
            owner=principal.subject,
            affected_entity_ids=entity_ids,
            evidence_count=len(finding_ids),
            tenant_ids=principal.tenants,
            audit_factory=audit_factory,
        ),
        audit_factory=audit_intent,
        success_intents=lambda result: (audit_intent(result[0]),) if result[1] else (),
    )
    return envelope(
        {
            "case": case.model_dump(mode="json"),
            "campaign_id": campaign_id,
            "created": created,
        },
        request_id,
    )


@router.post("/case-drafts/{draft_id}/promote")
def promote_case_draft(
    draft_id: str,
    request_id: str = Depends(get_request_id),
    detection: DetectionRepository = Depends(get_detection_repository),
    repository: CaseRepository = Depends(get_repository),
    audited_writes: AuditedWrites = Depends(get_audited_writes),
    principal: Principal = Depends(get_principal),
) -> dict[str, object]:
    """Promote one draft into an idempotent Workbench case."""

    require_role(principal, ROLE_ANALYST)
    draft = detection.get_case_draft(draft_id, tenant_ids=principal.tenants)
    if draft is None:
        raise NotFound("The requested detection case draft does not exist.")
    tenant_id = str(draft.get("tenant_id", ""))
    if tenant_id not in principal.tenants:
        raise NotFound("The requested detection case draft does not exist.")
    try:
        severity = Severity(str(draft.get("severity", "")))
    except ValueError as exc:
        raise ValidationFailed("The detection case draft has an invalid severity.") from exc
    finding_ids = [str(item) for item in draft.get("finding_ids", [])]
    entity_ids = [str(item) for item in draft.get("entity_ids", [])]
    title = str(draft.get("title", "Detection case draft"))[:200]
    summary = str(draft.get("summary", ""))[:4000]
    case_id = "case-draft-" + hashlib.sha256(draft_id.encode("utf-8")).hexdigest()[:24]

    def audit_intent(case: object) -> AuditIntent:
        return AuditIntent(
            request_id=request_id,
            actor=principal.subject,
            role=principal.role,
            action="case.created",
            scope="case",
            object_id=str(getattr(case, "case_id", case_id)),
            old_summary=f"detection_draft={draft_id}",
            new_summary=f"findings={len(finding_ids)} entities={len(entity_ids)}",
        )

    case, created = audited_writes.run(
        write=lambda audit_factory: repository.create_case(
            case_id=case_id,
            tenant_id=tenant_id,
            title=title,
            summary=summary,
            severity=severity,
            owner=principal.subject,
            affected_entity_ids=entity_ids,
            evidence_count=len(finding_ids),
            tenant_ids=principal.tenants,
            audit_factory=audit_factory,
        ),
        audit_factory=audit_intent,
        success_intents=lambda result: (audit_intent(result[0]),) if result[1] else (),
    )
    return envelope(
        {
            "case": case.model_dump(mode="json"),
            "case_draft_id": draft_id,
            "created": created,
        },
        request_id,
    )
