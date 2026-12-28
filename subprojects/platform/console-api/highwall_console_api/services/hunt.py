"""Bounded structured event search."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

from ..auth import ROLE_ADMIN, Principal
from ..config import Limits
from ..errors import BadRequest, ValidationFailed
from ..models import QueryRequest, TimelineEvent
from ..repositories.base import EventQueryRepository
from .query_runtime import run_bounded_query

_SECONDS_PER_DAY = 86400.0


@dataclass(frozen=True)
class QueryOutcome:
    """The result of a bounded hunt query."""

    events: list[TimelineEvent]
    limit: int
    truncated: bool
    scanned: int
    window_start: str = ""
    window_end: str = ""
    elapsed_ms: int = 0
    sources: list[str] = field(default_factory=list)


class HuntService:
    """Bounded structured event search."""

    def __init__(self, repository: EventQueryRepository, limits: Limits) -> None:
        self._repository = repository
        self._limits = limits

    def run(self, request: QueryRequest, principal: Principal) -> QueryOutcome:
        window_start, window_end = self._validate_window(request, principal)
        limit = self._validate_limit(request.limit)
        keyword = self._validate_keyword(request.keyword)
        tenant_id = principal.scope(request.tenant_id)

        budget_seconds = self._limits.query_timeout_ms / 1000.0
        deadline = time.monotonic() + budget_seconds
        started = time.monotonic()
        events = self._run_query(
            tenant_id=tenant_id,
            request=request,
            keyword=keyword,
            limit=limit,
            deadline=deadline,
            budget_seconds=budget_seconds,
        )
        elapsed_ms = int((time.monotonic() - started) * 1000)

        scanned = len(events)
        truncated = scanned >= limit
        sources = sorted({event.source_id for event in events})
        return QueryOutcome(
            events=events,
            limit=limit,
            truncated=truncated,
            scanned=scanned,
            window_start=window_start,
            window_end=window_end,
            elapsed_ms=elapsed_ms,
            sources=sources,
        )

    def _run_query(
        self,
        *,
        tenant_id: str,
        request: QueryRequest,
        keyword: str,
        limit: int,
        deadline: float,
        budget_seconds: float,
    ) -> list[TimelineEvent]:
        """Execute the query under the shared time and capacity budget."""

        def operation(adapter_deadline: float) -> list[TimelineEvent]:
            return self._repository.query_events(
                tenant_id=tenant_id,
                source_id=request.source_id,
                event_class=request.event_class,
                event_type=request.event_type,
                entity_id=request.entity_id,
                compatibility_mode=(
                    request.compatibility_mode.value
                    if request.compatibility_mode is not None
                    else ""
                ),
                agent_id=request.agent_id,
                tool_id=request.tool_id,
                agent_decision=(
                    request.agent_decision.value
                    if request.agent_decision is not None
                    else ""
                ),
                keyword=keyword,
                start_time=request.start_time,
                end_time=request.end_time,
                limit=limit,
                deadline=adapter_deadline,
            )

        return run_bounded_query(
            operation,
            deadline=deadline,
            budget_seconds=budget_seconds,
        )

    def _validate_limit(self, limit: int) -> int:
        if limit > self._limits.max_query_limit:
            raise ValidationFailed(
                "The requested result count exceeds the query budget.",
                fields={"limit": f"must be between 1 and {self._limits.max_query_limit}"},
            )
        return limit

    def _validate_keyword(self, keyword: str) -> str:
        cleaned = "".join(char for char in keyword if char.isprintable()).strip()
        return cleaned[:256]

    def _validate_window(self, request: QueryRequest, principal: Principal) -> tuple[str, str]:
        start = _parse_timestamp(request.start_time, "start_time") if request.start_time else ""
        end = _parse_timestamp(request.end_time, "end_time") if request.end_time else ""
        if start and end:
            start_dt = datetime.fromisoformat(start.replace("Z", "+00:00"))
            end_dt = datetime.fromisoformat(end.replace("Z", "+00:00"))
            if end_dt < start_dt:
                raise BadRequest("end_time must not be before start_time.")
            window_days = (end_dt - start_dt).total_seconds() / _SECONDS_PER_DAY
            if window_days > self._limits.max_query_window_days:
                if principal.role != ROLE_ADMIN:
                    raise BadRequest(
                        f"The query window exceeds the {self._limits.max_query_window_days} day budget.",
                        code="query_window_too_wide",
                        fields={
                            "start_time": "narrow the window",
                            "end_time": f"maximum {self._limits.max_query_window_days} days",
                        },
                    )
                if not request.confirm_wide_window:
                    raise BadRequest(
                        "A wide query window requires an administrator confirmation.",
                        code="wide_window_confirmation_required",
                        fields={
                            "confirm_wide_window": "must be true for windows wider than the default budget"
                        },
                    )
        return start, end


def _parse_timestamp(value: str, field_name: str) -> str:
    text = value.strip()
    if not text:
        raise ValidationFailed(f"{field_name} must not be empty.")
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValidationFailed(f"{field_name} must be an ISO-8601 timestamp.") from exc
    if parsed.tzinfo is None:
        raise ValidationFailed(f"{field_name} must include an explicit timezone.")
    return parsed.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
