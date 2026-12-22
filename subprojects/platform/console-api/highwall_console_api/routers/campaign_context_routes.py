"""Read-only campaign investigation, intelligence and comparison routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query

from ..auth import Principal
from ..campaign_intel import build_campaign_intel_context
from ..campaign_investigation import (
    build_campaign_investigation,
    build_campaign_timeline,
    compare_campaigns,
)
from ..campaign_vulnerabilities import build_campaign_vulnerability_context
from ..deps import (
    get_detection_repository,
    get_intel_repository,
    get_principal,
    get_repository,
    get_request_id,
    get_vulnerability_repository,
)
from ..detection_repository import DetectionRepository
from ..errors import NotFound, ValidationFailed
from ..intel_repository import IntelRepository
from ..repositories.base import InvestigationRepository
from ..responses import envelope
from ..vulnerability_repository import VulnerabilityRepository

router = APIRouter()


@router.get("/campaigns/{campaign_id}/investigation")
def get_campaign_investigation(
    campaign_id: str,
    request_id: str = Depends(get_request_id),
    detection: DetectionRepository = Depends(get_detection_repository),
    repository: InvestigationRepository = Depends(get_repository),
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
    repository: InvestigationRepository = Depends(get_repository),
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
    repository: InvestigationRepository = Depends(get_repository),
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
