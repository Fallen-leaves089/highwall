"""Read and promote detection findings into Workbench cases."""

from __future__ import annotations

import hashlib

from fastapi import APIRouter, Depends, Query

from ..audit import AuditIntent, AuditLog
from ..auth import ROLE_ANALYST, Principal, require_role
from ..campaign_intel import build_campaign_intel_context
from ..campaign_investigation import (
    build_campaign_investigation,
    build_campaign_timeline,
    compare_campaigns,
    find_entity_path,
)
from ..campaign_vulnerabilities import build_campaign_vulnerability_context
from ..deps import (
    get_audit,
    get_detection_repository,
    get_intel_repository,
    get_principal,
    get_repository,
    get_request_id,
    get_vulnerability_repository,
)
from ..detection_repository import CampaignStateError, DetectionRepository
from ..errors import Conflict, NotFound, ValidationFailed
from ..intel_repository import IntelRepository
from ..models import CampaignStatusUpdateRequest, Severity, utc_now
from ..repositories.base import WorkbenchRepository
from ..responses import envelope, list_envelope
from ..vulnerability_repository import VulnerabilityRepository

router = APIRouter(tags=["detections"])


@router.get("/findings")
def list_findings(
    request_id: str = Depends(get_request_id),
    detection: DetectionRepository = Depends(get_detection_repository),
    principal: Principal = Depends(get_principal),
    status: str = Query(default="", max_length=32),
    rule_id: str = Query(default="", max_length=128),
    limit: int = Query(default=100, ge=1, le=500),
) -> dict[str, object]:
    """Return tenant-scoped detection findings."""

    data = detection.list_findings(
        tenant_ids=principal.tenants,
        status=status,
        rule_id=rule_id,
        limit=limit,
    )
    return list_envelope(data, request_id, page=1, page_size=len(data), total=len(data))


@router.get("/case-drafts")
def list_case_drafts(
    request_id: str = Depends(get_request_id),
    detection: DetectionRepository = Depends(get_detection_repository),
    principal: Principal = Depends(get_principal),
    status: str = Query(default="", max_length=32),
    limit: int = Query(default=100, ge=1, le=500),
) -> dict[str, object]:
    """Return tenant-scoped detection case drafts."""

    data = detection.list_case_drafts(
        tenant_ids=principal.tenants,
        status=status,
        limit=limit,
    )
    return list_envelope(data, request_id, page=1, page_size=len(data), total=len(data))


@router.get("/campaigns")
def list_campaigns(
    request_id: str = Depends(get_request_id),
    detection: DetectionRepository = Depends(get_detection_repository),
    principal: Principal = Depends(get_principal),
    status: str = Query(default="", max_length=32),
    limit: int = Query(default=100, ge=1, le=500),
) -> dict[str, object]:
    """Return tenant-scoped long-running campaigns."""

    data = detection.list_campaigns(
        tenant_ids=principal.tenants,
        status=status,
        limit=limit,
    )
    return list_envelope(data, request_id, page=1, page_size=len(data), total=len(data))


@router.get("/campaigns/{campaign_id}")
def get_campaign(
    campaign_id: str,
    request_id: str = Depends(get_request_id),
    detection: DetectionRepository = Depends(get_detection_repository),
    principal: Principal = Depends(get_principal),
) -> dict[str, object]:
    """Return one tenant-scoped campaign."""

    campaign = detection.get_campaign(campaign_id, tenant_ids=principal.tenants)
    if campaign is None:
        raise NotFound("The requested campaign does not exist.")
    return envelope(campaign, request_id)


@router.get("/campaigns/{campaign_id}/investigation")
def get_campaign_investigation(
    campaign_id: str,
    request_id: str = Depends(get_request_id),
    detection: DetectionRepository = Depends(get_detection_repository),
    repository: WorkbenchRepository = Depends(get_repository),
    principal: Principal = Depends(get_principal),
    neighbors_per_entity: int = Query(default=25, ge=1, le=50),
) -> dict[str, object]:
    """Return the read-only investigation graph for one campaign."""

    data = build_campaign_investigation(
        campaign_id,
        detection=detection,
        repository=repository,
        tenant_ids=principal.tenants,
        neighbors_per_entity=neighbors_per_entity,
    )
    if data is None:
        raise NotFound("The requested campaign does not exist.")
    return envelope(data, request_id)


@router.get("/campaigns/{campaign_id}/timeline")
def get_campaign_timeline(
    campaign_id: str,
    request_id: str = Depends(get_request_id),
    detection: DetectionRepository = Depends(get_detection_repository),
    principal: Principal = Depends(get_principal),
) -> dict[str, object]:
    """Return the de-duplicated evidence timeline for one campaign."""

    data = build_campaign_timeline(
        campaign_id,
        detection=detection,
        tenant_ids=principal.tenants,
    )
    if data is None:
        raise NotFound("The requested campaign does not exist.")
    return envelope(data, request_id)


@router.get("/campaigns/{campaign_id}/intel")
def get_campaign_intel(
    campaign_id: str,
    request_id: str = Depends(get_request_id),
    detection: DetectionRepository = Depends(get_detection_repository),
    intel: IntelRepository = Depends(get_intel_repository),
    repository: WorkbenchRepository = Depends(get_repository),
    principal: Principal = Depends(get_principal),
) -> dict[str, object]:
    """Return tenant-scoped threat intelligence matches for a campaign."""

    data = build_campaign_intel_context(
        campaign_id,
        detection=detection,
        intel=intel,
        repository=repository,
        tenant_ids=principal.tenants,
    )
    if data is None:
        raise NotFound("The requested campaign does not exist.")
    return envelope(data, request_id)


@router.get("/campaigns/{campaign_id}/vulnerabilities")
def get_campaign_vulnerabilities(
    campaign_id: str,
    request_id: str = Depends(get_request_id),
    detection: DetectionRepository = Depends(get_detection_repository),
    vulnerabilities: VulnerabilityRepository = Depends(get_vulnerability_repository),
    repository: WorkbenchRepository = Depends(get_repository),
    principal: Principal = Depends(get_principal),
    include_closed: bool = Query(default=False),
) -> dict[str, object]:
    """Return tenant-scoped vulnerability context for campaign assets."""

    data = build_campaign_vulnerability_context(
        campaign_id,
        detection=detection,
        vulnerabilities=vulnerabilities,
        repository=repository,
        tenant_ids=principal.tenants,
        include_closed=include_closed,
    )
    if data is None:
        raise NotFound("The requested campaign does not exist.")
    return envelope(data, request_id)


@router.get("/campaigns/{campaign_id}/compare/{other_campaign_id}")
def compare_campaign_context(
    campaign_id: str,
    other_campaign_id: str,
    request_id: str = Depends(get_request_id),
    detection: DetectionRepository = Depends(get_detection_repository),
    principal: Principal = Depends(get_principal),
) -> dict[str, object]:
    """Compare two tenant-scoped campaigns without mutating either one."""

    if campaign_id == other_campaign_id:
        raise ValidationFailed("Campaign IDs must differ.")
    data = compare_campaigns(
        campaign_id,
        other_campaign_id,
        detection=detection,
        tenant_ids=principal.tenants,
    )
    if data is None:
        raise NotFound("One or both campaigns do not exist.")
    return envelope(data, request_id)


@router.patch("/campaigns/{campaign_id}/status")
def update_campaign_status(
    campaign_id: str,
    payload: CampaignStatusUpdateRequest,
    request_id: str = Depends(get_request_id),
    detection: DetectionRepository = Depends(get_detection_repository),
    principal: Principal = Depends(get_principal),
) -> dict[str, object]:
    """Apply one versioned campaign lifecycle transition."""

    require_role(principal, ROLE_ANALYST)
    try:
        campaign, transition = detection.transition_campaign(
            campaign_id,
            tenant_ids=principal.tenants,
            to_status=payload.status.value,
            expected_version=payload.expected_version,
            actor=principal.subject,
            role=principal.role,
            reason=payload.reason,
            updated_at=utc_now(),
        )
    except CampaignStateError as exc:
        if exc.code == "campaign_not_found":
            raise NotFound("The requested campaign does not exist.") from exc
        if exc.code == "campaign_version_conflict":
            raise Conflict("The campaign version does not match.") from exc
        raise ValidationFailed(str(exc)) from exc
    return envelope(
        {
            "campaign": campaign,
            "transition": transition,
            "audit_backend": "campaign_ledger",
        },
        request_id,
    )


@router.get("/campaigns/{campaign_id}/transitions")
def list_campaign_transitions(
    campaign_id: str,
    request_id: str = Depends(get_request_id),
    detection: DetectionRepository = Depends(get_detection_repository),
    principal: Principal = Depends(get_principal),
    limit: int = Query(default=100, ge=1, le=500),
) -> dict[str, object]:
    """Return the campaign's append-only transition ledger."""

    campaign = detection.get_campaign(campaign_id, tenant_ids=principal.tenants)
    if campaign is None:
        raise NotFound("The requested campaign does not exist.")
    transitions = detection.list_campaign_transitions(
        campaign_id,
        tenant_ids=principal.tenants,
        limit=limit,
    )
    return list_envelope(
        transitions,
        request_id,
        page=1,
        page_size=len(transitions),
        total=len(transitions),
    )


@router.get("/campaigns/{campaign_id}/graph/paths")
def get_campaign_entity_path(
    campaign_id: str,
    source_entity_id: str = Query(min_length=1, max_length=128),
    target_entity_id: str = Query(min_length=1, max_length=128),
    request_id: str = Depends(get_request_id),
    detection: DetectionRepository = Depends(get_detection_repository),
    repository: WorkbenchRepository = Depends(get_repository),
    principal: Principal = Depends(get_principal),
    max_depth: int = Query(default=3, ge=1, le=3),
    neighbors_per_entity: int = Query(default=20, ge=1, le=50),
    max_expansions: int = Query(default=100, ge=1, le=200),
) -> dict[str, object]:
    """Return one bounded shortest entity path rooted in a campaign."""

    campaign = detection.get_campaign(campaign_id, tenant_ids=principal.tenants)
    if campaign is None:
        raise NotFound("The requested campaign does not exist.")
    campaign_entities = {str(item) for item in campaign.get("entity_ids", [])}
    if source_entity_id not in campaign_entities:
        raise ValidationFailed("source_entity_id must belong to the campaign.")
    path = find_entity_path(
        source_entity_id=source_entity_id,
        target_entity_id=target_entity_id,
        repository=repository,
        tenant_ids=principal.tenants,
        max_depth=max_depth,
        neighbors_per_entity=neighbors_per_entity,
        max_expansions=max_expansions,
    )
    if path is None:
        raise NotFound("The requested source or target entity does not exist.")
    return envelope(path, request_id)


@router.post("/campaigns/{campaign_id}/promote")
def promote_campaign(
    campaign_id: str,
    request_id: str = Depends(get_request_id),
    detection: DetectionRepository = Depends(get_detection_repository),
    repository: WorkbenchRepository = Depends(get_repository),
    audit: AuditLog = Depends(get_audit),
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

    if bool(getattr(repository, "supports_atomic_audit", False)):
        case, created = repository.create_case(
            case_id=case_id,
            tenant_id=tenant_id,
            title=title,
            summary=summary,
            severity=severity,
            owner=principal.subject,
            affected_entity_ids=entity_ids,
            evidence_count=len(finding_ids),
            tenant_ids=principal.tenants,
            audit_factory=audit_intent,
        )
    else:
        audit.ensure_available()
        case, created = repository.create_case(
            case_id=case_id,
            tenant_id=tenant_id,
            title=title,
            summary=summary,
            severity=severity,
            owner=principal.subject,
            affected_entity_ids=entity_ids,
            evidence_count=len(finding_ids),
            tenant_ids=principal.tenants,
        )
        if created:
            audit.record_intent(audit_intent(case))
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
    repository: WorkbenchRepository = Depends(get_repository),
    audit: AuditLog = Depends(get_audit),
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

    if bool(getattr(repository, "supports_atomic_audit", False)):
        case, created = repository.create_case(
            case_id=case_id,
            tenant_id=tenant_id,
            title=title,
            summary=summary,
            severity=severity,
            owner=principal.subject,
            affected_entity_ids=entity_ids,
            evidence_count=len(finding_ids),
            tenant_ids=principal.tenants,
            audit_factory=audit_intent,
        )
    else:
        audit.ensure_available()
        case, created = repository.create_case(
            case_id=case_id,
            tenant_id=tenant_id,
            title=title,
            summary=summary,
            severity=severity,
            owner=principal.subject,
            affected_entity_ids=entity_ids,
            evidence_count=len(finding_ids),
            tenant_ids=principal.tenants,
        )
        if created:
            audit.record_intent(audit_intent(case))
    return envelope(
        {
            "case": case.model_dump(mode="json"),
            "case_draft_id": draft_id,
            "created": created,
        },
        request_id,
    )
