"""FastAPI dependencies shared by the routers."""

from __future__ import annotations

from fastapi import Depends, Request

from .audit import AuditLog
from .audited_writes import AuditedWrites
from .auth import Principal, resolve_principal
from .config import Settings
from .detection_repository import DetectionRepository
from .intel_repository import IntelRepository
from .repositories.base import (
    ApprovalRepository,
    AuditCapableRepository,
    EventQueryRepository,
    WorkbenchRepository,
)
from .services import (
    ApprovalService,
    HuntService,
    ReplayService,
    ResponseExecutionService,
    ResponseExecutor,
    ResponsePlanService,
)
from .vulnerability_repository import VulnerabilityRepository


def get_settings(request: Request) -> Settings:
    settings: Settings = request.app.state.settings
    return settings


def get_repository(request: Request) -> WorkbenchRepository:
    repository: WorkbenchRepository = request.app.state.repository
    return repository


def get_audit(request: Request) -> AuditLog:
    audit: AuditLog = request.app.state.audit
    return audit


def get_audited_writes(
    repository: AuditCapableRepository = Depends(get_repository),
    audit: AuditLog = Depends(get_audit),
) -> AuditedWrites:
    """Build the coordinator that owns the audit transaction boundary."""

    return AuditedWrites(repository, audit)


def get_detection_repository(request: Request) -> DetectionRepository:
    repository: DetectionRepository = request.app.state.detection_repository
    return repository


def get_intel_repository(request: Request) -> IntelRepository:
    repository: IntelRepository = request.app.state.intel_repository
    return repository


def get_vulnerability_repository(request: Request) -> VulnerabilityRepository:
    repository: VulnerabilityRepository = request.app.state.vulnerability_repository
    return repository


def get_principal(request: Request) -> Principal:
    settings: Settings = request.app.state.settings
    headers = {key.lower(): value for key, value in request.headers.items()}
    principal: Principal = resolve_principal(headers, settings)
    return principal


def get_request_id(request: Request) -> str:
    request_id: str = request.state.request_id
    return request_id


def get_replay_service(
    request: Request,
    repository: EventQueryRepository = Depends(get_repository),
    settings: Settings = Depends(get_settings),
) -> ReplayService:
    """Build the replay service with the executor of the deployment.

    Without an executor the service refuses every real replay instead of
    reporting a replay that never happened.
    """

    executor = getattr(request.app.state, "replay_executor", None)
    return ReplayService(repository, settings.limits, executor)


def get_response_executor(request: Request) -> ResponseExecutor | None:
    """Return the configured typed response adapter, if any."""

    executor = getattr(request.app.state, "response_executor", None)
    return executor if executor is not None else None


def get_response_plan_service() -> ResponsePlanService:
    return ResponsePlanService()


def get_hunt_service(
    repository: EventQueryRepository = Depends(get_repository),
    settings: Settings = Depends(get_settings),
) -> HuntService:
    """Build the bounded hunt service with the limits of the deployment."""

    return HuntService(repository, settings.limits)


def get_approval_service(
    repository: ApprovalRepository = Depends(get_repository),
) -> ApprovalService:
    return ApprovalService(repository)


def get_response_execution_service(
    repository: ApprovalRepository = Depends(get_repository),
    executor: ResponseExecutor | None = Depends(get_response_executor),
    audited_writes: AuditedWrites = Depends(get_audited_writes),
) -> ResponseExecutionService:
    """Build the typed response execution service.

    The service never decides where the audit entry is written. The
    coordinator owns that boundary for every deployment.
    """

    return ResponseExecutionService(repository, executor, audited_writes)
