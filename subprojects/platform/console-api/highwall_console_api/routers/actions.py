"""Read-only typed response action catalog and plan policy endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends

from ..action_catalog import catalog_mapping, validate_approval_policy
from ..auth import Principal
from ..deps import get_principal, get_repository, get_request_id
from ..errors import NotFound
from ..repositories.base import WorkbenchRepository
from ..responses import envelope

router = APIRouter(tags=["actions"])


@router.get("/action-catalog")
def read_action_catalog(
    request_id: str = Depends(get_request_id),
    principal: Principal = Depends(get_principal),
) -> dict[str, object]:
    """Return the fixed typed-action catalog."""

    del principal
    return envelope(catalog_mapping(), request_id)


@router.get("/approvals/{approval_id}/policy")
def read_approval_policy(
    approval_id: str,
    request_id: str = Depends(get_request_id),
    repository: WorkbenchRepository = Depends(get_repository),
    principal: Principal = Depends(get_principal),
) -> dict[str, object]:
    """Validate one response plan against the action catalog."""

    approval = repository.get_approval(approval_id, tenant_ids=principal.tenants)
    if approval is None:
        raise NotFound("The requested response plan does not exist.")
    return envelope(validate_approval_policy(approval), request_id)
