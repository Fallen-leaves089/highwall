"""Process liveness and dependency readiness probes."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse

from ..config import Settings
from ..deps import get_repository, get_settings
from ..models import HealthStatus, utc_now
from ..repositories.base import HealthRepository

router = APIRouter(tags=["health"], include_in_schema=False)

_NOT_READY_STATUSES = {HealthStatus.broken, HealthStatus.disabled}


@router.get("/healthz/live")
def liveness() -> dict[str, object]:
    """Report that the process can serve HTTP requests."""

    return {"status": "alive", "checked_at": utc_now()}


@router.get("/healthz/ready")
def readiness(
    repository: HealthRepository = Depends(get_repository),
    settings: Settings = Depends(get_settings),
) -> JSONResponse:
    """Report whether required dependencies can serve this instance."""

    if settings.demo_mode:
        return JSONResponse(
            status_code=200,
            content={
                "status": "ready",
                "mode": settings.mode,
                "checked_at": utc_now(),
                "dependencies": [],
            },
        )

    try:
        components = repository.health_components()
    except Exception:
        return JSONResponse(
            status_code=503,
            content={
                "status": "not_ready",
                "mode": settings.mode,
                "checked_at": utc_now(),
                "reason": "dependency_health_unavailable",
                "dependencies": [],
            },
        )

    dependencies = [
        {"component_id": component.component_id, "status": component.status.value}
        for component in components
    ]
    if not components:
        return JSONResponse(
            status_code=503,
            content={
                "status": "not_ready",
                "mode": settings.mode,
                "checked_at": utc_now(),
                "reason": "dependencies_unreported",
                "dependencies": [],
            },
        )

    failed = [
        component.component_id
        for component in components
        if component.status in _NOT_READY_STATUSES
    ]
    content: dict[str, object] = {
        "status": "not_ready" if failed else "ready",
        "mode": settings.mode,
        "checked_at": utc_now(),
        "dependencies": dependencies,
    }
    if failed:
        content["failed_dependencies"] = failed
    return JSONResponse(status_code=503 if failed else 200, content=content)
