"""Application services for hunt, replay and approval flows.

The services own the resource budgets. Endpoints never build filters or
evaluate budgets themselves, so the same limits apply to every caller.

The query budget is enforced with a real deadline: the query runs in a
bounded worker and the request returns once the budget is spent, even when a
storage adapter blocks.
"""

from __future__ import annotations

import hashlib
import logging
import re
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeoutError
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Protocol

from .action_catalog import action_definition, validate_approval_policy
from .audit import AuditIntent, AuditLog
from .auth import ROLE_ADMIN, ROLE_RESPONDER, Principal, require_role
from .config import Limits
from .errors import BadRequest, Conflict, DependencyFailure, FeatureDisabled, NotFound, ValidationFailed
from .models import (
    ApprovalRecord,
    ApprovalStatus,
    ExecutionStatus,
    QueryRequest,
    ReplayRequest,
    ResponseExecutionRecord,
    ResponseExecutionRequest,
    ResponsePlanRequest,
    RiskLevel,
    TimelineEvent,
    utc_now,
)
from .plans import compute_plan_hash, compute_replay_plan_hash
from .redaction import redact_text
from .repositories.base import WorkbenchRepository

LOGGER = logging.getLogger("highwall_console_api")

_SECONDS_PER_DAY = 86400.0

#: Bounded worker pool for the query budget. A blocked adapter cannot hold the
#: event loop; the request still returns once the budget is spent.
_QUERY_WORKERS = 4

#: Admission budget: running plus queued queries. The slot is released by the
#: worker when the adapter call finishes, so a blocked adapter keeps its slot
#: and the outstanding work stays bounded.
_QUERY_MAX_PENDING = 8
_QUERY_SLOTS = threading.BoundedSemaphore(_QUERY_MAX_PENDING)

_QUERY_EXECUTOR = ThreadPoolExecutor(max_workers=_QUERY_WORKERS, thread_name_prefix="workbench-query")


def _release_query_slot(_future: object) -> None:
    """Return the admission slot of a finished, failed or cancelled query."""

    _QUERY_SLOTS.release()


def query_capacity() -> dict[str, int]:
    """Return the current admission budget state.

    The value is used by the health view and by the regression tests that
    guard against a slot leak.
    """

    available = getattr(_QUERY_SLOTS, "_value", _QUERY_MAX_PENDING)
    return {"limit": _QUERY_MAX_PENDING, "available": int(available)}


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


RESPONSE_ACTION_TYPES = frozenset(
    {
        "quarantine_endpoint",
        "rotate_service_credential",
        "revoke_active_session",
    }
)


@dataclass(frozen=True)
class ResponseActionResult:
    """The bounded result returned by a typed response adapter."""

    status: ExecutionStatus
    summary: str = ""
    error_code: str = ""


class ResponseExecutor(Protocol):
    """Execute only allowlisted response action types."""

    @property
    def supported_actions(self) -> frozenset[str]:
        ...

    def execute(
        self,
        approval: ApprovalRecord,
        execution: ResponseExecutionRecord,
    ) -> ResponseActionResult:
        ...


class SimulatedResponseExecutor:
    """A side-effect-free demo executor with the production protocol."""

    @property
    def supported_actions(self) -> frozenset[str]:
        return RESPONSE_ACTION_TYPES

    def execute(
        self,
        approval: ApprovalRecord,
        execution: ResponseExecutionRecord,
    ) -> ResponseActionResult:
        return ResponseActionResult(
            status=ExecutionStatus.succeeded,
            summary=(
                f"simulated {approval.action_type} for {len(approval.target_ids)} target(s) "
                f"using execution {execution.execution_id}"
            ),
        )


class HuntService:
    """Bounded structured event search."""

    def __init__(self, repository: WorkbenchRepository, limits: Limits) -> None:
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
        """Execute the query under a real time and capacity budget.

        The adapter receives the deadline so a cooperative store can stop
        early. A running task cannot be cancelled by the runtime, so the
        admission budget bounds how many of them may be outstanding. When the
        budget is exhausted the request is refused immediately instead of
        queueing more work.
        The admission slot is released by the completion callback of the
        future. The callback runs exactly once for a finished, failed or
        cancelled future, so a queued task that is cancelled before it starts
        never leaks its slot.
        """

        if not _QUERY_SLOTS.acquire(timeout=0.5):
            LOGGER.warning(
                "query capacity exhausted: %s pending queries are already running",
                _QUERY_MAX_PENDING,
            )
            raise DependencyFailure(
                "The query service is at capacity. Retry in a moment.",
                code="query_capacity",
            )

        def task() -> list[TimelineEvent]:
            return self._repository.query_events(
                tenant_id=tenant_id,
                source_id=request.source_id,
                event_class=request.event_class,
                event_type=request.event_type,
                entity_id=request.entity_id,
                keyword=keyword,
                start_time=request.start_time,
                end_time=request.end_time,
                limit=limit,
                deadline=deadline,
            )

        try:
            future = _QUERY_EXECUTOR.submit(task)
        except RuntimeError as exc:
            _QUERY_SLOTS.release()
            raise DependencyFailure(
                "The query service is not accepting work right now.",
                code="query_capacity",
            ) from exc

        future.add_done_callback(_release_query_slot)

        try:
            return future.result(timeout=budget_seconds)
        except FutureTimeoutError as exc:
            future.cancel()
            LOGGER.warning("query exceeded its time budget and was abandoned")
            raise DependencyFailure(
                "The query exceeded its time budget. Narrow the filters and retry.",
                code="query_timeout",
            ) from exc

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


class ReplayService:
    """Read-only replay preview plus a real replay that needs an executor."""

    def __init__(
        self,
        repository: WorkbenchRepository,
        limits: Limits,
        executor: ReplayExecutor | None = None,
    ) -> None:
        self._repository = repository
        self._limits = limits
        self._executor = executor

    @property
    def executor_available(self) -> bool:
        """Whether a real replay can be executed in this deployment."""

        return self._executor is not None

    def preview(self, request: ReplayRequest, principal: Principal) -> ReplayPreview:
        outcome = HuntService(self._repository, self._limits).run(request, principal)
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
        outcome = HuntService(self._repository, self._limits).run(request, principal)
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


_RESPONSE_TARGET_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")


class ResponsePlanService:
    """Preview and build immutable typed response plans."""

    def preview(
        self,
        request: ResponsePlanRequest,
        principal: Principal,
        request_id: str,
    ) -> dict[str, object]:
        candidate = self._build_candidate(request, principal, request_id)
        policy = validate_approval_policy(candidate)
        return {
            "candidate": candidate.model_dump(mode="json"),
            "policy": policy,
            "valid": bool(policy["valid"]),
            "final_plan_requires_submission": True,
        }

    def prepare(
        self,
        request: ResponsePlanRequest,
        principal: Principal,
        request_id: str,
    ) -> ApprovalRecord:
        candidate = self._build_candidate(request, principal, request_id)
        policy = validate_approval_policy(candidate)
        if not policy["valid"]:
            codes = ",".join(
                str(item.get("code", "policy_violation"))
                for item in policy["violations"]
            )
            raise ValidationFailed(
                "The response plan violates the action policy.",
                code="response_policy_violation",
                fields={"violations": codes},
            )
        return candidate.model_copy(
            update={"plan_sha256": compute_plan_hash(candidate)}
        )

    def matches_request(
        self,
        existing: ApprovalRecord,
        request: ResponsePlanRequest,
        principal: Principal,
    ) -> bool:
        definition = action_definition(request.action_type)
        if definition is None:
            return False
        target_values = request.target_values or list(request.target_ids)
        created = datetime.fromisoformat(existing.created_at.replace("Z", "+00:00"))
        expires = datetime.fromisoformat(existing.expires_at.replace("Z", "+00:00"))
        return (
            existing.tenant_id == principal.scope(request.tenant_id)
            and existing.action_type == request.action_type
            and existing.risk_level == RiskLevel(definition.risk_level)
            and existing.target_ids == list(request.target_ids)
            and existing.target_values == [redact_text(item)[:512] for item in target_values]
            and existing.reason == redact_text(request.reason)[:2000]
            and existing.requested_by == principal.subject
            and int((expires - created).total_seconds()) == request.ttl_seconds
            and existing.impact_scope
            == [redact_text(item)[:512] for item in request.impact_scope]
            and existing.irreversible_risks
            == [redact_text(item)[:512] for item in request.irreversible_risks]
        )

    def _build_candidate(
        self,
        request: ResponsePlanRequest,
        principal: Principal,
        request_id: str,
    ) -> ApprovalRecord:
        definition = action_definition(request.action_type)
        if definition is None:
            raise ValidationFailed(
                "The action type is not present in the response action catalog.",
                code="response_action_unsupported",
                fields={"action_type": "unsupported"},
            )
        if any(not _RESPONSE_TARGET_ID_RE.fullmatch(target) for target in request.target_ids):
            raise ValidationFailed(
                "Response plan targets must be stable identifiers.",
                fields={"target_ids": "invalid stable identifier"},
            )
        if len(set(request.target_ids)) != len(request.target_ids):
            raise ValidationFailed(
                "Response plan targets must be unique.",
                fields={"target_ids": "duplicate target"},
            )
        if request.target_values and len(request.target_values) != len(request.target_ids):
            raise ValidationFailed(
                "target_values must align with target_ids when provided.",
                fields={"target_values": "length must match target_ids"},
            )
        if request.ttl_seconds > definition.max_ttl_seconds:
            raise ValidationFailed(
                "The requested TTL exceeds the action limit.",
                fields={"ttl_seconds": f"must not exceed {definition.max_ttl_seconds}"},
            )
        tenant_id = principal.scope(request.tenant_id)
        created_at = utc_now()
        expires_at = (
            datetime.fromisoformat(created_at.replace("Z", "+00:00"))
            + timedelta(seconds=request.ttl_seconds)
        ).astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        approval_id = "apr-" + hashlib.sha256(
            f"{tenant_id}\x00{request_id}".encode("utf-8")
        ).hexdigest()[:24]
        target_values = request.target_values or list(request.target_ids)
        return ApprovalRecord(
            approval_id=approval_id,
            tenant_id=tenant_id,
            action_type=request.action_type,
            risk_level=RiskLevel(definition.risk_level),
            target_ids=list(request.target_ids),
            target_values=[redact_text(item)[:512] for item in target_values],
            reason=redact_text(request.reason)[:2000],
            requested_by=principal.subject,
            plan_sha256="",
            status=ApprovalStatus.pending,
            created_at=created_at,
            expires_at=expires_at,
            execution_status=ExecutionStatus.not_started,
            impact_scope=[redact_text(item)[:512] for item in request.impact_scope],
            irreversible_risks=[
                redact_text(item)[:512] for item in request.irreversible_risks
            ],
        )


class ApprovalService:
    """Approval decisions for typed response plans.

    Every outcome is reported to the caller so the router can write a
    complete audit trail, including the refused decisions.
    """

    def __init__(self, repository: WorkbenchRepository) -> None:
        self._repository = repository

    def decide(
        self,
        approval_id: str,
        *,
        decision: str,
        comment: str,
        plan_sha256: str,
        principal: Principal,
        tenant_ids: tuple[str, ...] = (),
        audit_factory: Callable[[ApprovalRecord, ApprovalRecord, str], AuditIntent] | None = None,
    ) -> tuple[ApprovalRecord, ApprovalRecord, str]:
        require_role(principal, ROLE_RESPONDER)
        if not comment.strip():
            raise ValidationFailed(
                "A decision comment is required and is written to the audit trail.",
                fields={"comment": "required"},
            )
        if decision == "approve":
            approval = self._repository.get_approval(approval_id, tenant_ids=tenant_ids)
            if approval is not None and approval.expires_at > utc_now():
                policy = validate_approval_policy(approval)
                if not policy["valid"]:
                    codes = ",".join(
                        str(item.get("code", "policy_violation"))
                        for item in policy["violations"]
                    )
                    raise ValidationFailed(
                        "The response plan violates the action policy.",
                        code="response_policy_violation",
                        fields={"violations": codes},
                    )
        updated, previous, outcome = self._repository.decide_approval(
            approval_id,
            decision=decision,
            comment=comment.strip(),
            plan_sha256=plan_sha256,
            actor=principal.subject,
            tenant_ids=tenant_ids,
            audit_factory=audit_factory,
        )
        if outcome == "plan_hash_mismatch":
            raise Conflict(
                "The response plan changed since it was loaded. Reload the plan and try again.",
                code="plan_hash_mismatch",
                fields={"plan_sha256": "does not match the current plan"},
            )
        if outcome == "already_decided":
            raise Conflict(
                "This response plan was already decided.",
                code="already_decided",
                fields={"status": previous.status.value if previous else "unknown"},
            )
        if outcome == "expired":
            raise Conflict(
                "This response plan expired before it was decided.",
                code="approval_expired",
                fields={"status": ApprovalStatus.expired.value},
            )
        return updated, previous, outcome


class ResponseExecutionService:
    """Execute an approved response plan through a typed, idempotent adapter."""

    def __init__(
        self,
        repository: WorkbenchRepository,
        executor: ResponseExecutor | None,
        audit: AuditLog,
    ) -> None:
        self._repository = repository
        self._executor = executor
        self._audit = audit

    @property
    def executor_available(self) -> bool:
        return self._executor is not None

    def execute(
        self,
        approval_id: str,
        request: ResponseExecutionRequest,
        principal: Principal,
        request_id: str,
    ) -> tuple[ApprovalRecord, ResponseExecutionRecord]:
        require_role(principal, ROLE_RESPONDER)
        if self._executor is None:
            raise FeatureDisabled(
                "No response executor is configured for this deployment.",
                code="response_executor_unavailable",
            )

        approval = self._repository.get_approval(approval_id, tenant_ids=principal.tenants)
        if approval is None:
            raise NotFound("The requested response plan does not exist.")
        if approval.status != ApprovalStatus.approved:
            raise Conflict(
                "Only an approved response plan can be executed.",
                code="approval_not_approved",
                fields={"status": approval.status.value},
            )
        if approval.action_type not in RESPONSE_ACTION_TYPES:
            raise FeatureDisabled(
                "The response action type is not supported by the action gateway.",
                code="response_action_unsupported",
            )
        if approval.action_type not in self._executor.supported_actions:
            raise FeatureDisabled(
                "The configured executor does not support this response action.",
                code="response_action_unsupported",
            )
        if approval.expires_at <= utc_now():
            raise Conflict(
                "The response plan expired before execution.",
                code="approval_expired",
            )

        current_plan = compute_plan_hash(approval)
        if request.plan_sha256 != current_plan:
            raise Conflict(
                "The response plan changed since it was approved.",
                code="plan_hash_mismatch",
                fields={"plan_sha256": "does not match the approved plan"},
            )
        expected_confirmation = f"execute:{approval_id}:{current_plan}"
        if request.confirmation != expected_confirmation:
            raise ValidationFailed(
                "The execution confirmation does not match this approved plan.",
                code="response_confirmation_invalid",
                fields={"confirmation": f"must equal {expected_confirmation}"},
            )
        if approval.risk_level == RiskLevel.R3:
            require_role(principal, ROLE_ADMIN)
            if not request.acknowledge_irreversible:
                raise ValidationFailed(
                    "An R3 action requires explicit irreversible-risk acknowledgement.",
                    fields={"acknowledge_irreversible": "must be true"},
                )

        policy = validate_approval_policy(approval)
        if not policy["valid"]:
            codes = ",".join(
                str(item.get("code", "policy_violation"))
                for item in policy["violations"]
            )
            raise Conflict(
                "The approved response plan violates the action policy.",
                code="response_policy_violation",
                fields={"violations": codes},
            )

        atomic_audit = bool(getattr(self._repository, "supports_atomic_audit", False))

        def begin_audit_intent(
            updated: ApprovalRecord,
            execution: ResponseExecutionRecord,
        ) -> AuditIntent:
            action = "response.retried" if execution.attempt > 1 else "response.queued"
            return AuditIntent(
                request_id=request_id,
                actor=principal.subject,
                role=principal.role,
                action=action,
                scope="response",
                object_id=execution.execution_id,
                old_summary=f"approval={approval_id} execution={approval.execution_status.value}",
                new_summary=(
                    f"attempt={execution.attempt} action={updated.action_type} "
                    f"risk={updated.risk_level.value} status={execution.status.value}"
                ),
            )

        if atomic_audit:
            updated, execution = self._repository.begin_response_execution(
                approval_id,
                plan_sha256=current_plan,
                actor=principal.subject,
                tenant_ids=principal.tenants,
                audit_factory=begin_audit_intent,
            )
        else:
            updated, execution = self._repository.begin_response_execution(
                approval_id,
                plan_sha256=current_plan,
                actor=principal.subject,
                tenant_ids=principal.tenants,
            )
            if execution.status != ExecutionStatus.succeeded:
                self._audit.record_intent(begin_audit_intent(updated, execution))

        if execution.status == ExecutionStatus.succeeded:
            return updated, execution

        try:
            result = self._executor.execute(updated, execution)
        except Exception:
            result = ResponseActionResult(
                status=ExecutionStatus.unknown,
                summary="The response executor raised an exception; side-effect state is unknown.",
                error_code="executor_exception",
            )
        if result.status not in {
            ExecutionStatus.succeeded,
            ExecutionStatus.failed,
            ExecutionStatus.unknown,
        }:
            result = ResponseActionResult(
                status=ExecutionStatus.unknown,
                summary="The response executor returned an invalid status.",
                error_code="invalid_executor_result",
            )

        summary = redact_text(result.summary)[:1000]
        error_code = redact_text(result.error_code)[:128]

        def finish_audit_intent(
            final_approval: ApprovalRecord,
            finished: ResponseExecutionRecord,
        ) -> AuditIntent:
            return AuditIntent(
                request_id=request_id,
                actor=principal.subject,
                role=principal.role,
                action=(
                    "response.succeeded"
                    if finished.status == ExecutionStatus.succeeded
                    else "response.unknown"
                    if finished.status == ExecutionStatus.unknown
                    else "response.failed"
                ),
                scope="response",
                object_id=finished.execution_id,
                old_summary=f"status={ExecutionStatus.queued.value} attempt={finished.attempt}",
                new_summary=(
                    f"status={finished.status.value} action={final_approval.action_type} "
                    f"error={finished.error_code} summary={finished.result_summary}"
                )[:500],
                result=(
                    "success"
                    if finished.status == ExecutionStatus.succeeded
                    else "unknown"
                    if finished.status == ExecutionStatus.unknown
                    else "failed"
                ),
            )

        if atomic_audit:
            final_approval, execution = self._repository.finish_response_execution(
                execution.execution_id,
                status=result.status.value,
                result_summary=summary,
                error_code=error_code,
                tenant_ids=principal.tenants,
                audit_factory=finish_audit_intent,
            )
        else:
            final_approval, execution = self._repository.finish_response_execution(
                execution.execution_id,
                status=result.status.value,
                result_summary=summary,
                error_code=error_code,
                tenant_ids=principal.tenants,
            )
            self._audit.record_intent(finish_audit_intent(final_approval, execution))
        return final_approval, execution


def plan_hash_for(approval: ApprovalRecord) -> str:
    """Expose the server side plan hash."""

    return compute_plan_hash(approval)


def execution_status_for(approval: ApprovalRecord) -> ExecutionStatus:
    """Return the durable execution state without conflating it with approval."""

    return approval.execution_status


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
