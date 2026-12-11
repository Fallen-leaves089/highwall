"""Case queue, case detail and case timeline endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query

from ..audit import AuditIntent, AuditLog
from ..auth import ROLE_ANALYST, Principal, require_role
from ..config import Settings
from ..deps import get_audit, get_principal, get_repository, get_request_id, get_settings
from ..errors import NotFound, ValidationFailed
from ..models import CaseRecord, CaseStatus, CaseUpdateRequest, Severity
from ..pagination import resolve_page
from ..repositories.base import WorkbenchRepository
from ..responses import envelope, list_envelope

router = APIRouter(tags=["cases"])


@router.get("/cases")
def list_cases(
    request_id: str = Depends(get_request_id),
    repository: WorkbenchRepository = Depends(get_repository),
    settings: Settings = Depends(get_settings),
    principal: Principal = Depends(get_principal),
    severity: str = Query(default=""),
    status: str = Query(default=""),
    owner: str = Query(default=""),
    q: str = Query(default="", max_length=200),
    start: str = Query(default="", max_length=64),
    end: str = Query(default="", max_length=64),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=0, ge=0),
) -> dict[str, object]:
    """Return the case queue, newest update first."""

    resolved_page, resolved_size = resolve_page(
        page,
        page_size or settings.limits.default_page_size,
        max_page_size=settings.limits.max_page_size,
        default_page_size=settings.limits.default_page_size,
    )
    if severity and severity not in {item.value for item in Severity}:
        raise ValidationFailed("Unknown severity filter.", fields={"severity": "unsupported value"})
    if status and status not in {item.value for item in CaseStatus}:
        raise ValidationFailed("Unknown status filter.", fields={"status": "unsupported value"})

    owner_filter = owner
    if owner_filter == "me":
        owner_filter = principal.subject

    cases, total = repository.list_cases(
        severity=severity,
        status=status,
        owner=owner_filter,
        query=q,
        start=start,
        end=end,
        page=resolved_page,
        page_size=resolved_size,
        tenant_ids=principal.tenants,
    )
    return list_envelope(
        [case.model_dump(mode="json") for case in cases],
        request_id,
        page=resolved_page,
        page_size=resolved_size,
        total=total,
    )


@router.get("/cases/owners")
def list_case_owners(
    request_id: str = Depends(get_request_id),
    repository: WorkbenchRepository = Depends(get_repository),
    principal: Principal = Depends(get_principal),
) -> dict[str, object]:
    """Return the distinct owners of the cases inside the tenant scope.

    The owner filter of the case queue is a select, so the console needs the
    complete list of owners and not only the ones on the current page.
    """

    owners = repository.list_owners(tenant_ids=principal.tenants)
    return envelope({"owners": owners}, request_id)


@router.get("/cases/{case_id}")
def read_case(
    case_id: str,
    request_id: str = Depends(get_request_id),
    repository: WorkbenchRepository = Depends(get_repository),
    principal: Principal = Depends(get_principal),
) -> dict[str, object]:
    """Return a single case with its affected entities."""

    case = repository.get_case(case_id, tenant_ids=principal.tenants)
    if case is None:
        raise NotFound("The requested case does not exist.")
    entities = []
    for entity_id in case.affected_entity_ids:
        entity = repository.get_entity(entity_id, tenant_ids=principal.tenants)
        if entity is not None:
            entities.append(entity.model_dump(mode="json"))
    data = case.model_dump(mode="json")
    data["affected_entities"] = entities
    return envelope(data, request_id)


@router.patch("/cases/{case_id}")
def update_case(
    case_id: str,
    payload: CaseUpdateRequest,
    request_id: str = Depends(get_request_id),
    repository: WorkbenchRepository = Depends(get_repository),
    audit: AuditLog = Depends(get_audit),
    principal: Principal = Depends(get_principal),
) -> dict[str, object]:
    """Change the status or the owner of a case. Requires the analyst role."""

    require_role(principal, ROLE_ANALYST)
    existing = repository.get_case(case_id, tenant_ids=principal.tenants)
    if existing is None:
        raise NotFound("The requested case does not exist.")
    if payload.status is None and not payload.owner:
        raise ValidationFailed(
            "Provide a status, an owner or both.",
            fields={"status": "one of status or owner is required"},
        )
    if payload.owner is not None and not payload.owner.strip():
        raise ValidationFailed("The owner must not be blank.", fields={"owner": "must not be blank"})

    def audit_intent(updated: CaseRecord, previous: CaseRecord) -> AuditIntent:
        return AuditIntent(
            request_id=request_id,
            actor=principal.subject,
            role=principal.role,
            action="case.updated",
            scope="case",
            object_id=case_id,
            old_summary=f"status={previous.status.value} owner={previous.owner}",
            new_summary=f"status={updated.status.value} owner={updated.owner}",
        )

    if bool(getattr(repository, "supports_atomic_audit", False)):
        updated, previous = repository.update_case(
            case_id,
            status=payload.status.value if payload.status else "",
            owner=(payload.owner or "").strip(),
            expected_version=payload.version,
            tenant_ids=principal.tenants,
            audit_factory=audit_intent,
        )
    else:
        audit.ensure_available()
        updated, previous = repository.update_case(
            case_id,
            status=payload.status.value if payload.status else "",
            owner=(payload.owner or "").strip(),
            expected_version=payload.version,
            tenant_ids=principal.tenants,
        )
        intent = audit_intent(updated, previous)
        audit.record_intent(intent)
    return envelope(updated.model_dump(mode="json"), request_id)


@router.get("/cases/{case_id}/timeline")
def read_timeline(
    case_id: str,
    request_id: str = Depends(get_request_id),
    repository: WorkbenchRepository = Depends(get_repository),
    settings: Settings = Depends(get_settings),
    principal: Principal = Depends(get_principal),
    event_type: str = Query(default=""),
    source_id: str = Query(default=""),
    source_type: str = Query(default=""),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=0, ge=0),
) -> dict[str, object]:
    """Return the chronological timeline and evidence list of a case."""

    case = repository.get_case(case_id, tenant_ids=principal.tenants)
    if case is None:
        raise NotFound("The requested case does not exist.")

    resolved_page, resolved_size = resolve_page(
        page,
        page_size or settings.limits.default_timeline_page_size,
        max_page_size=settings.limits.max_timeline_page_size,
        default_page_size=settings.limits.default_timeline_page_size,
    )
    events, total = repository.timeline(
        case_id,
        event_type=event_type,
        source_id=source_id,
        source_type=source_type,
        page=resolved_page,
        page_size=resolved_size,
        tenant_ids=principal.tenants,
    )
    return list_envelope(
        [event.model_dump(mode="json") for event in events],
        request_id,
        page=resolved_page,
        page_size=resolved_size,
        total=total,
    )
