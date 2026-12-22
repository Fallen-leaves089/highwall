"""Read-only finding, draft and campaign queue routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query

from ..auth import Principal
from ..deps import (
    get_detection_repository,
    get_principal,
    get_request_id,
)
from ..detection_repository import DetectionRepository
from ..errors import NotFound
from ..responses import envelope, list_envelope

router = APIRouter()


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
