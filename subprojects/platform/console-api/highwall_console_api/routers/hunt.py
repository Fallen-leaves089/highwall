"""Structured hunt, controlled export and replay endpoints."""

from __future__ import annotations

import json
from dataclasses import asdict

from fastapi import APIRouter, Depends

from ..audit import AuditIntent, AuditLog
from ..auth import ROLE_ANALYST, ROLE_RESPONDER, Principal, require_role
from ..config import Settings
from ..deps import get_audit, get_principal, get_replay_service, get_repository, get_request_id, get_settings
from ..errors import ApiError, ValidationFailed
from ..models import ExportRequest, QueryRequest, ReplayRequest, SavedQuery, SavedQueryRequest
from ..repositories.base import WorkbenchRepository
from ..responses import envelope, list_envelope
from ..services import HuntService, ReplayService

router = APIRouter(tags=["hunt"])


@router.post("/query")
def run_query(
    payload: QueryRequest,
    request_id: str = Depends(get_request_id),
    repository: WorkbenchRepository = Depends(get_repository),
    settings: Settings = Depends(get_settings),
    principal: Principal = Depends(get_principal),
) -> dict[str, object]:
    """Run a bounded structured hunt. Raw SQL is never accepted."""

    outcome = HuntService(repository, settings.limits).run(payload, principal)
    data = {
        "events": [event.model_dump(mode="json") for event in outcome.events],
        "summary": {
            "matched": len(outcome.events),
            "limit": outcome.limit,
            "truncated": outcome.truncated,
            "scanned": outcome.scanned,
            "elapsed_ms": outcome.elapsed_ms,
            "window_start": outcome.window_start,
            "window_end": outcome.window_end,
            "sources": outcome.sources,
        },
    }
    return envelope(data, request_id)


@router.post("/query/export")
def export_query(
    payload: ExportRequest,
    request_id: str = Depends(get_request_id),
    repository: WorkbenchRepository = Depends(get_repository),
    settings: Settings = Depends(get_settings),
    audit: AuditLog = Depends(get_audit),
    principal: Principal = Depends(get_principal),
) -> dict[str, object]:
    """Export a bounded result set as controlled JSONL. The export is audited."""

    require_role(principal, ROLE_ANALYST)
    audit.ensure_available()
    request = QueryRequest(
        tenant_id=payload.tenant_id,
        source_id=payload.source_id,
        event_class=payload.event_class,
        event_type=payload.event_type,
        entity_id=payload.entity_id,
        keyword=payload.keyword,
        start_time=payload.start_time,
        end_time=payload.end_time,
        limit=payload.max_rows,
        confirm_wide_window=payload.confirm_wide_window,
    )
    outcome = HuntService(repository, settings.limits).run(request, principal)
    rows = [event.model_dump(mode="json") for event in outcome.events]
    content = "\n".join(json.dumps(row, ensure_ascii=False, sort_keys=True) for row in rows)
    if content:
        content += "\n"
    audit.record(
        request_id=request_id,
        actor=principal.subject,
        role=principal.role,
        action="query.exported",
        scope="query",
        object_id=request_id,
        old_summary="",
        new_summary=f"rows={len(rows)} limit={outcome.limit}",
    )
    data = {
        "row_count": len(rows),
        "max_rows": payload.max_rows,
        "content_type": "application/x-ndjson",
        "content": content,
    }
    return envelope(data, request_id)


@router.get("/queries")
def list_queries(
    request_id: str = Depends(get_request_id),
    repository: WorkbenchRepository = Depends(get_repository),
    principal: Principal = Depends(get_principal),
) -> dict[str, object]:
    """Return the saved hunt queries of the caller's tenant scope."""

    queries = repository.list_saved_queries(tenant_ids=principal.tenants)
    data = [query.model_dump(mode="json") for query in queries]
    return list_envelope(data, request_id, page=1, page_size=len(data), total=len(data))


@router.post("/queries")
def save_query(
    payload: SavedQueryRequest,
    request_id: str = Depends(get_request_id),
    repository: WorkbenchRepository = Depends(get_repository),
    audit: AuditLog = Depends(get_audit),
    principal: Principal = Depends(get_principal),
) -> dict[str, object]:
    """Save a named hunt query. Requires the analyst role and is audited."""

    require_role(principal, ROLE_ANALYST)
    parameters = _sanitize_parameters(payload.parameters)

    def audit_intent(query: SavedQuery) -> AuditIntent:
        return AuditIntent(
            request_id=request_id,
            actor=principal.subject,
            role=principal.role,
            action="query.saved",
            scope="query",
            object_id=query.query_id,
            old_summary="",
            new_summary=f"name={query.name}",
        )

    if bool(getattr(repository, "supports_atomic_audit", False)):
        query = repository.save_query(
            name=payload.name.strip(),
            parameters=parameters,
            actor=principal.subject,
            tenant_id=principal.tenants[0] if principal.tenants else "",
            audit_factory=audit_intent,
        )
    else:
        audit.ensure_available()
        query = repository.save_query(
            name=payload.name.strip(),
            parameters=parameters,
            actor=principal.subject,
            tenant_id=principal.tenants[0] if principal.tenants else "",
        )
        audit.record_intent(audit_intent(query))
    return envelope(query.model_dump(mode="json"), request_id)


@router.post("/replays/preview")
def preview_replay(
    payload: ReplayRequest,
    request_id: str = Depends(get_request_id),
    audit: AuditLog = Depends(get_audit),
    principal: Principal = Depends(get_principal),
    service: ReplayService = Depends(get_replay_service),
) -> dict[str, object]:
    """Dry-run a replay plan. This endpoint is permanently read-only."""

    audit.ensure_available()
    preview = service.preview(payload, principal)
    audit.record(
        request_id=request_id,
        actor=principal.subject,
        role=principal.role,
        action="replay.previewed",
        scope="replay",
        object_id=preview.plan_sha256,
        old_summary="",
        new_summary=f"matched={preview.matched} dry_run=true",
    )
    return envelope(asdict(preview), request_id)


@router.post("/replays")
def execute_replay(
    payload: ReplayRequest,
    request_id: str = Depends(get_request_id),
    audit: AuditLog = Depends(get_audit),
    principal: Principal = Depends(get_principal),
    service: ReplayService = Depends(get_replay_service),
) -> dict[str, object]:
    """Submit a real replay.

    The replay only reports a success when a configured executor actually
    replayed the matched events. Without an executor the request is refused
    and the refusal is audited.
    """

    if payload.dry_run:
        audit.ensure_available()
        preview = service.preview(payload, principal)
        audit.record(
            request_id=request_id,
            actor=principal.subject,
            role=principal.role,
            action="replay.previewed",
            scope="replay",
            object_id=preview.plan_sha256,
            old_summary="",
            new_summary=f"matched={preview.matched} dry_run=true",
        )
        return envelope(asdict(preview), request_id)

    require_role(principal, ROLE_RESPONDER)
    audit.ensure_available()
    try:
        preview = service.execute(payload, principal)
    except ApiError as exc:
        audit.record(
            request_id=request_id,
            actor=principal.subject,
            role=principal.role,
            action="replay.refused",
            scope="replay",
            object_id=payload.confirmation or "unconfirmed",
            old_summary="",
            new_summary=exc.code,
            result="denied",
        )
        raise
    audit.record(
        request_id=request_id,
        actor=principal.subject,
        role=principal.role,
        action="replay.executed",
        scope="replay",
        object_id=preview.plan_sha256,
        old_summary="",
        new_summary=f"matched={preview.matched} replayed={preview.replayed} dry_run=false",
    )
    return envelope(asdict(preview), request_id)


def _sanitize_parameters(parameters: dict[str, object]) -> dict[str, object]:
    """Keep only scalar, bounded parameters so a saved query stays structured."""

    allowed = {
        "tenant_id",
        "source_id",
        "event_class",
        "event_type",
        "entity_id",
        "keyword",
        "start_time",
        "end_time",
        "limit",
    }
    sanitized: dict[str, object] = {}
    for key, value in parameters.items():
        if key not in allowed:
            continue
        if isinstance(value, bool):
            continue
        if isinstance(value, (int, float)):
            sanitized[key] = value
        elif isinstance(value, str):
            sanitized[key] = value[:256]
    limit = sanitized.get("limit")
    if isinstance(limit, int) and limit < 1:
        raise ValidationFailed("The saved query limit must be positive.", fields={"limit": "must be >= 1"})
    return sanitized
