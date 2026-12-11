"""Platform health endpoint."""

from __future__ import annotations

from fastapi import APIRouter, Depends

from .. import __version__
from ..config import Settings
from ..deps import get_principal, get_repository, get_request_id, get_settings
from ..repositories.base import WorkbenchRepository
from ..responses import envelope
from ..services import query_capacity

router = APIRouter(tags=["health"])


@router.get("/health")
def read_health(
    request_id: str = Depends(get_request_id),
    repository: WorkbenchRepository = Depends(get_repository),
    settings: Settings = Depends(get_settings),
    _principal: object = Depends(get_principal),
) -> dict[str, object]:
    """Report API status and the health of every monitored component."""

    components = repository.health_components()
    summary: dict[str, int] = {}
    for component in components:
        key = component.status.value
        summary[key] = summary.get(key, 0) + 1
    data = {
        "api": {
            "status": "healthy",
            "version": __version__,
            "mode": settings.mode,
            "demo": settings.demo_mode,
            "checked_at": components[0].last_success_at if components else None,
            "query_capacity": query_capacity(),
        },
        "components": [component.model_dump(mode="json") for component in components],
        "summary": summary,
    }
    return envelope(data, request_id)
