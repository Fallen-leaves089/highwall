"""Campaign lifecycle, transition ledger and bounded graph path routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query

from ..auth import ROLE_ANALYST, Principal, require_role
from ..campaign_investigation import find_entity_path
from ..deps import (
    get_detection_repository,
    get_principal,
    get_repository,
    get_request_id,
)
from ..detection_repository import CampaignStateError, DetectionRepository
from ..errors import Conflict, NotFound, ValidationFailed
from ..models import CampaignStatusUpdateRequest, utc_now
from ..repositories.base import InvestigationRepository
from ..responses import envelope, list_envelope

router = APIRouter()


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
    repository: InvestigationRepository = Depends(get_repository),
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
