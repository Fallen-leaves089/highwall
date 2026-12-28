"""Dry-run and typed execution of bounded replay plans."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from ..auth import ROLE_RESPONDER, Principal, require_role
from ..config import Limits
from ..errors import Conflict, FeatureDisabled, ValidationFailed
from ..models import ReplayRequest, TimelineEvent, utc_now
from ..plans import compute_replay_plan_hash
from ..repositories.base import EventQueryRepository
from .hunt import HuntService


@dataclass(frozen=True)
class ReplayPreview:
    """The dry-run summary of a replay plan."""

    dry_run: bool
    matched: int
    limit: int
    window_start: str
    window_end: str
    targets: list[str]
    sources: list[str]
    plan_sha256: str
    generated_at: str
    replayed: int = 0
    duplicates: int = 0


@dataclass(frozen=True)
class ReplayExecution:
    """The outcome of a real replay executed by a configured executor."""

    matched: int
    replayed: int
    duplicates: int


class ReplayExecutor(Protocol):
    """Executes a bounded replay against the event bus."""

    def execute(self, events: list[TimelineEvent], *, plan_sha256: str) -> ReplayExecution:
        ...


class ReplayService:
    """Read-only replay preview plus a real replay that needs an executor."""

    def __init__(
        self,
        repository: EventQueryRepository,
        limits: Limits,
        executor: ReplayExecutor | None = None,
    ) -> None:
        self._limits = limits
        self._executor = executor
        self._hunt = HuntService(repository, limits)

    @property
    def executor_available(self) -> bool:
        """Whether a real replay can be executed in this deployment."""

        return self._executor is not None

    def preview(self, request: ReplayRequest, principal: Principal) -> ReplayPreview:
        outcome = self._hunt.run(request, principal)
        targets = sorted({entity for event in outcome.events for entity in event.entity_ids})
        return ReplayPreview(
            dry_run=True,
            matched=len(outcome.events),
            limit=outcome.limit,
            window_start=outcome.window_start,
            window_end=outcome.window_end,
            targets=targets,
            sources=outcome.sources,
            plan_sha256=compute_replay_plan_hash(
                tenant_id=request.tenant_id,
                start_time=outcome.window_start,
                end_time=outcome.window_end,
                sources=outcome.sources,
                targets=targets,
                limit=outcome.limit,
            ),
            generated_at=utc_now(),
        )

    def execute(self, request: ReplayRequest, principal: Principal) -> ReplayPreview:
        require_role(principal, ROLE_RESPONDER)
        if self._executor is None:
            raise FeatureDisabled(
                "A real replay needs a configured replay executor. This release does not execute "
                "replays, so no event was replayed.",
                code="replay_executor_unavailable",
            )
        outcome = self._hunt.run(request, principal)
        targets = sorted({entity for event in outcome.events for entity in event.entity_ids})
        plan_sha256 = compute_replay_plan_hash(
            tenant_id=request.tenant_id,
            start_time=outcome.window_start,
            end_time=outcome.window_end,
            sources=outcome.sources,
            targets=targets,
            limit=outcome.limit,
        )
        if not request.confirmation:
            raise ValidationFailed(
                "A real replay requires the replay plan hash as confirmation.",
                fields={"confirmation": "required"},
            )
        if request.confirmation != plan_sha256:
            raise Conflict(
                "The replay plan changed since the dry-run preview. Run the preview again.",
                code="plan_hash_mismatch",
                fields={"confirmation": "does not match the current replay plan"},
            )
        if not outcome.events:
            raise Conflict("The replay plan matched no events and was not executed.")
        if len(outcome.events) > self._limits.max_query_limit:
            raise Conflict("The replay plan exceeds the bounded replay budget and was not executed.")
        result = self._executor.execute(outcome.events, plan_sha256=plan_sha256)
        return ReplayPreview(
            dry_run=False,
            matched=result.matched,
            limit=outcome.limit,
            window_start=outcome.window_start,
            window_end=outcome.window_end,
            targets=targets,
            sources=outcome.sources,
            plan_sha256=plan_sha256,
            generated_at=utc_now(),
            replayed=result.replayed,
            duplicates=result.duplicates,
        )
