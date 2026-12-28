"""Administrative audit trail endpoint."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query

from ..audit import AuditLog
from ..auth import ROLE_ADMIN, Principal, require_role
from ..config import Settings
from ..deps import get_audit, get_principal, get_request_id, get_settings
from ..responses import list_envelope

router = APIRouter(tags=["audit"])


@router.get("/audit")
def read_audit(
    request_id: str = Depends(get_request_id),
    audit: AuditLog = Depends(get_audit),
    settings: Settings = Depends(get_settings),
    principal: Principal = Depends(get_principal),
    scope: str = Query(default="", max_length=32),
    object_id: str = Query(default="", max_length=128),
    limit: int = Query(default=100, ge=1),
) -> dict[str, object]:
    """Return redacted audit entries. Only administrators may read the trail."""

    require_role(principal, ROLE_ADMIN)
    bounded = min(limit, settings.limits.max_audit_entries)
    entries = audit.list(scope=scope, object_id=object_id, limit=bounded)
    data = [entry.to_dict() for entry in entries]
    return list_envelope(data, request_id, page=1, page_size=len(data), total=len(data))
