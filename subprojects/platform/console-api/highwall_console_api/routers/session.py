"""Session and workbench metadata endpoint."""

from __future__ import annotations

from fastapi import APIRouter, Depends

from ..auth import ROLES, Principal
from ..config import Settings
from ..deps import get_principal, get_request_id, get_response_executor, get_settings
from ..responses import envelope
from ..services import query_capacity

router = APIRouter(tags=["session"])


@router.get("/session")
def read_session(
    request_id: str = Depends(get_request_id),
    principal: Principal = Depends(get_principal),
    settings: Settings = Depends(get_settings),
    response_executor: object | None = Depends(get_response_executor),
) -> dict[str, object]:
    """Return the active mode, role, tenant scope and the resource budgets."""

    data = {
        "mode": settings.mode,
        "demo": settings.demo_mode,
        "role": principal.role,
        "subject": principal.subject,
        "tenants": list(principal.tenants),
        "roles": list(ROLES),
        "replay_enabled": False,
        "replay_executor_available": False,
        "response_executor_available": response_executor is not None,
        "query_capacity": query_capacity(),
        "limits": {
            "default_page_size": settings.limits.default_page_size,
            "max_page_size": settings.limits.max_page_size,
            "default_query_limit": settings.limits.default_query_limit,
            "max_query_limit": settings.limits.max_query_limit,
            "max_query_window_days": settings.limits.max_query_window_days,
            "max_timeline_page_size": settings.limits.max_timeline_page_size,
        },
    }
    return envelope(data, request_id)
