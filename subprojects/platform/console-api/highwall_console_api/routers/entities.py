"""Entity summary, one-hop relations and related case endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query

from ..auth import Principal
from ..config import Settings
from ..deps import get_principal, get_repository, get_request_id, get_settings
from ..errors import NotFound, ValidationFailed
from ..repositories.base import InvestigationRepository
from ..responses import envelope, list_envelope

router = APIRouter(tags=["entities"])


@router.get("/entities/{entity_id}")
def read_entity(
    entity_id: str,
    request_id: str = Depends(get_request_id),
    repository: InvestigationRepository = Depends(get_repository),
    settings: Settings = Depends(get_settings),
    principal: Principal = Depends(get_principal),
) -> dict[str, object]:
    """Return a stable entity identity with aliases, attributes and sources."""

    entity = repository.get_entity(entity_id, tenant_ids=principal.tenants)
    if entity is None:
        raise NotFound("The requested entity does not exist.")
    neighbors = repository.neighbors(
        entity_id,
        limit=settings.limits.max_neighbors,
        tenant_ids=principal.tenants,
    )
    data = entity.model_dump(mode="json")
    data["neighbor_count"] = len(neighbors)
    data["has_neighbors"] = bool(neighbors)
    return envelope(data, request_id)


@router.get("/entities/{entity_id}/neighbors")
def read_neighbors(
    entity_id: str,
    request_id: str = Depends(get_request_id),
    repository: InvestigationRepository = Depends(get_repository),
    settings: Settings = Depends(get_settings),
    principal: Principal = Depends(get_principal),
    relation: str = Query(default="", max_length=64),
    limit: int = Query(default=100, ge=1),
) -> dict[str, object]:
    """Return the one-hop relations of an entity."""

    entity = repository.get_entity(entity_id, tenant_ids=principal.tenants)
    if entity is None:
        raise NotFound("The requested entity does not exist.")
    if limit > settings.limits.max_neighbors:
        raise ValidationFailed(
            f"limit must not exceed {settings.limits.max_neighbors}.",
            fields={"limit": f"must be <= {settings.limits.max_neighbors}"},
        )
    neighbors = repository.neighbors(
        entity_id,
        relation=relation,
        limit=limit,
        tenant_ids=principal.tenants,
    )
    data = [
        {
            "relation": neighbor.relation,
            "direction": neighbor.direction,
            "confidence": neighbor.confidence,
            "last_seen": neighbor.last_seen,
            "entity": neighbor.entity.model_dump(mode="json"),
        }
        for neighbor in neighbors
    ]
    return list_envelope(data, request_id, page=1, page_size=len(data), total=len(data))


@router.get("/entities/{entity_id}/cases")
def read_entity_cases(
    entity_id: str,
    request_id: str = Depends(get_request_id),
    repository: InvestigationRepository = Depends(get_repository),
    principal: Principal = Depends(get_principal),
) -> dict[str, object]:
    """Return the cases that reference an entity."""

    entity = repository.get_entity(entity_id, tenant_ids=principal.tenants)
    if entity is None:
        raise NotFound("The requested entity does not exist.")
    cases = repository.cases_for_entity(entity_id, tenant_ids=principal.tenants)
    data = [case.model_dump(mode="json") for case in cases]
    return list_envelope(data, request_id, page=1, page_size=len(data), total=len(data))
