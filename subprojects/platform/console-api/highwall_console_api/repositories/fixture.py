"""Fixture backed workbench repository.

The repository owns the demo data set. It is intentionally mutable at
runtime (case ownership, approval decisions, saved queries) so that reviewer
flows such as "assign an owner and refresh" work without a database, while
the fixture files on disk stay immutable.

Every read is bounded by the tenant scope of the caller and every query
honours an optional deadline.
"""

from __future__ import annotations

import secrets
import threading
import time
from collections.abc import Callable
from typing import Any

from ..audit import AuditIntent
from ..errors import Conflict, NotFound
from ..fixtures import FixtureBundle
from ..models import (
    ApprovalRecord,
    ApprovalStatus,
    CaseRecord,
    CaseStatus,
    EntityRecord,
    ExecutionStatus,
    HealthComponent,
    NeighborRecord,
    ResponseExecutionRecord,
    SavedQuery,
    Severity,
    TimelineEvent,
    utc_now,
)
from ..plans import compute_execution_id, compute_plan_hash


class FixtureWorkbenchRepository:
    """In-memory workbench store seeded from the demo fixture bundle."""

    supports_atomic_audit = False

    def __init__(self, bundle: FixtureBundle) -> None:
        self._lock = threading.RLock()
        self._tenant_id = bundle.tenant_id
        self._cases: dict[str, CaseRecord] = {case.case_id: case for case in bundle.cases}
        self._events: list[TimelineEvent] = list(bundle.events)
        self._entities: dict[str, EntityRecord] = {entity.entity_id: entity for entity in bundle.entities}
        self._edges = list(bundle.edges)
        self._approvals: dict[str, ApprovalRecord] = {item.approval_id: item for item in bundle.approvals}
        self._response_executions: dict[str, ResponseExecutionRecord] = {}
        self._health: list[HealthComponent] = list(bundle.health)
        self._saved_queries: dict[str, SavedQuery] = {item.query_id: item for item in bundle.saved_queries}

    @property
    def tenant_id(self) -> str:
        return self._tenant_id

    # ------------------------------------------------------------------
    # Cases
    # ------------------------------------------------------------------
    def list_cases(
        self,
        *,
        severity: str = "",
        status: str = "",
        owner: str = "",
        query: str = "",
        start: str = "",
        end: str = "",
        page: int = 1,
        page_size: int = 25,
        tenant_ids: tuple[str, ...] = (),
    ) -> tuple[list[CaseRecord], int]:
        with self._lock:
            candidates = list(self._cases.values())

        if tenant_ids:
            candidates = [case for case in candidates if case.tenant_id in tenant_ids]
        if severity:
            candidates = [case for case in candidates if case.severity == Severity(severity)]
        if status:
            candidates = [case for case in candidates if case.status == CaseStatus(status)]
        if owner:
            candidates = [case for case in candidates if case.owner == owner]
        if start:
            candidates = [case for case in candidates if case.updated_at >= start]
        if end:
            candidates = [case for case in candidates if case.updated_at <= end]

        needle = query.strip().lower()
        if needle:
            candidates = [case for case in candidates if self._matches_text(case, needle)]

        candidates.sort(key=lambda case: (case.updated_at, case.case_id), reverse=True)
        total = len(candidates)
        offset = max(0, (page - 1) * page_size)
        return candidates[offset : offset + page_size], total

    def list_owners(self, *, tenant_ids: tuple[str, ...] = ()) -> list[str]:
        with self._lock:
            cases = list(self._cases.values())
        if tenant_ids:
            cases = [case for case in cases if case.tenant_id in tenant_ids]
        return sorted({case.owner for case in cases if case.owner})

    def _matches_text(self, case: CaseRecord, needle: str) -> bool:
        if needle in case.title.lower() or needle in case.case_id.lower():
            return True
        if needle in case.summary.lower():
            return True
        for entity_id in case.affected_entity_ids:
            if needle in entity_id.lower():
                return True
            entity = self._entities.get(entity_id)
            if entity is not None and needle in entity.display_name.lower():
                return True
            if entity is not None:
                for alias in entity.aliases:
                    if needle in alias.alias_value.lower():
                        return True
        return False

    def get_case(self, case_id: str, *, tenant_ids: tuple[str, ...] = ()) -> CaseRecord | None:
        with self._lock:
            case = self._cases.get(case_id)
        if case is None or (tenant_ids and case.tenant_id not in tenant_ids):
            return None
        return case

    def update_case(
        self,
        case_id: str,
        *,
        status: str = "",
        owner: str = "",
        expected_version: int | None = None,
        tenant_ids: tuple[str, ...] = (),
        audit_factory: Callable[[CaseRecord, CaseRecord], AuditIntent] | None = None,
    ) -> tuple[CaseRecord, CaseRecord]:
        del audit_factory
        with self._lock:
            current = self._cases.get(case_id)
            if current is None or (tenant_ids and current.tenant_id not in tenant_ids):
                raise NotFound("The requested case does not exist.")
            if expected_version is not None and current.version != expected_version:
                raise Conflict(
                    "The case was modified by another operator. Reload the case and try again.",
                    code="version_conflict",
                    fields={"version": str(current.version)},
                )
            updates: dict[str, Any] = {}
            if status:
                updates["status"] = CaseStatus(status)
            if owner:
                updates["owner"] = owner
            if not updates:
                return current, current
            updates["updated_at"] = utc_now()
            updates["version"] = current.version + 1
            updated = current.model_copy(update=updates)
            self._cases[case_id] = updated
            return updated, current

    def create_case(
        self,
        *,
        case_id: str,
        tenant_id: str,
        title: str,
        summary: str,
        severity: Severity,
        owner: str,
        affected_entity_ids: list[str],
        evidence_count: int,
        tenant_ids: tuple[str, ...] = (),
        audit_factory: Callable[[CaseRecord], AuditIntent] | None = None,
    ) -> tuple[CaseRecord, bool]:
        del audit_factory
        with self._lock:
            existing = self._cases.get(case_id)
            if existing is not None:
                return existing, False
            if tenant_ids and tenant_id not in tenant_ids:
                raise NotFound("The requested case does not exist.")
            now = utc_now()
            case = CaseRecord(
                case_id=case_id,
                tenant_id=tenant_id,
                title=title,
                summary=summary,
                advisory="Created from a detection case draft. Review the evidence before containment.",
                severity=severity,
                status=CaseStatus.triage,
                owner=owner,
                affected_entity_ids=list(affected_entity_ids),
                evidence_count=max(0, evidence_count),
                created_at=now,
                updated_at=now,
                version=1,
            )
            self._cases[case_id] = case
            return case, True

    # ------------------------------------------------------------------
    # Timeline and evidence
    # ------------------------------------------------------------------
    def timeline(
        self,
        case_id: str,
        *,
        event_type: str = "",
        source_id: str = "",
        source_type: str = "",
        page: int = 1,
        page_size: int = 100,
        tenant_ids: tuple[str, ...] = (),
    ) -> tuple[list[TimelineEvent], int]:
        case = self.get_case(case_id, tenant_ids=tenant_ids)
        if case is None:
            return [], 0
        with self._lock:
            events = [event for event in self._events if event.case_id == case_id]
        if event_type:
            events = [event for event in events if event.event_type == event_type]
        if source_id:
            events = [event for event in events if event.source_id == source_id]
        if source_type:
            events = [event for event in events if event.source_type == source_type]
        events.sort(key=lambda event: (event.observed_at, event.timeline_id))
        total = len(events)
        offset = max(0, (page - 1) * page_size)
        return events[offset : offset + page_size], total

    # ------------------------------------------------------------------
    # Entities
    # ------------------------------------------------------------------
    def get_entity(self, entity_id: str, *, tenant_ids: tuple[str, ...] = ()) -> EntityRecord | None:
        with self._lock:
            entity = self._entities.get(entity_id)
        if entity is None or (tenant_ids and entity.tenant_id not in tenant_ids):
            return None
        return entity

    def neighbors(
        self,
        entity_id: str,
        *,
        relation: str = "",
        limit: int = 100,
        tenant_ids: tuple[str, ...] = (),
    ) -> list[NeighborRecord]:
        if self.get_entity(entity_id, tenant_ids=tenant_ids) is None:
            return []
        with self._lock:
            edges = list(self._edges)
            entities = dict(self._entities)
        records: list[NeighborRecord] = []
        for edge in edges:
            if edge.src_entity_id == entity_id:
                other_id, direction = edge.dst_entity_id, "outbound"
            elif edge.dst_entity_id == entity_id:
                other_id, direction = edge.src_entity_id, "inbound"
            else:
                continue
            if relation and edge.relation != relation:
                continue
            other = entities.get(other_id)
            if other is None:
                continue
            records.append(
                NeighborRecord(
                    entity=other,
                    relation=edge.relation,
                    direction=direction,
                    confidence=edge.confidence,
                    last_seen=edge.last_seen,
                )
            )
        records.sort(key=lambda item: (item.last_seen, item.entity.entity_id), reverse=True)
        return records[: max(1, limit)]

    def cases_for_entity(
        self,
        entity_id: str,
        *,
        limit: int = 50,
        tenant_ids: tuple[str, ...] = (),
    ) -> list[CaseRecord]:
        with self._lock:
            cases = list(self._cases.values())
        matched = [
            case
            for case in cases
            if entity_id in case.affected_entity_ids and (not tenant_ids or case.tenant_id in tenant_ids)
        ]
        matched.sort(key=lambda case: (case.updated_at, case.case_id), reverse=True)
        return matched[: max(1, limit)]

    # ------------------------------------------------------------------
    # Hunt
    # ------------------------------------------------------------------
    def query_events(
        self,
        *,
        tenant_id: str,
        source_id: str = "",
        event_class: str = "",
        event_type: str = "",
        entity_id: str = "",
        compatibility_mode: str = "",
        agent_id: str = "",
        tool_id: str = "",
        agent_decision: str = "",
        keyword: str = "",
        start_time: str = "",
        end_time: str = "",
        limit: int = 100,
        deadline: float | None = None,
    ) -> list[TimelineEvent]:
        with self._lock:
            events = list(self._events)
        results: list[TimelineEvent] = []
        needle = keyword.strip().lower()
        for event in events:
            if deadline is not None and time.monotonic() > deadline:
                break
            if tenant_id and event.tenant_id and event.tenant_id != tenant_id:
                continue
            if source_id and event.source_id != source_id:
                continue
            if event_class and event.event_class != event_class:
                continue
            if event_type and event.event_type != event_type:
                continue
            if entity_id and entity_id not in event.entity_ids:
                continue
            if compatibility_mode and (
                event.compatibility_mode is None
                or event.compatibility_mode.value != compatibility_mode
            ):
                continue
            if agent_id and (event.agent is None or event.agent.agent_id != agent_id):
                continue
            if tool_id and (event.agent is None or event.agent.tool_id != tool_id):
                continue
            if agent_decision and (
                event.agent is None
                or event.agent.decision.value != agent_decision
            ):
                continue
            if start_time and event.observed_at < start_time:
                continue
            if end_time and event.observed_at > end_time:
                continue
            if needle and not self._event_matches_keyword(event, needle):
                continue
            results.append(event)
        results.sort(key=lambda event: (event.observed_at, event.event_id), reverse=True)
        return results[:limit]

    @staticmethod
    def _event_matches_keyword(event: TimelineEvent, needle: str) -> bool:
        agent_values = (
            " ".join(
                str(value)
                for value in event.agent.model_dump(mode="json").values()
            )
            if event.agent is not None
            else ""
        )
        haystack = " ".join(
            [
                event.title,
                event.description,
                event.event_id,
                event.source_id,
                " ".join(event.rule_ids),
                " ".join(event.entity_ids),
                (
                    event.compatibility_mode.value
                    if event.compatibility_mode is not None
                    else ""
                ),
                agent_values,
            ]
        ).lower()
        return needle in haystack

    # ------------------------------------------------------------------
    # Approvals
    # ------------------------------------------------------------------
    def list_approvals(
        self,
        *,
        status: str = "",
        page: int = 1,
        page_size: int = 25,
        tenant_ids: tuple[str, ...] = (),
    ) -> tuple[list[ApprovalRecord], int]:
        with self._lock:
            approvals = list(self._approvals.values())
        if tenant_ids:
            approvals = [item for item in approvals if item.tenant_id in tenant_ids]
        if status:
            approvals = [item for item in approvals if item.status == ApprovalStatus(status)]
        approvals.sort(key=lambda item: (item.created_at, item.approval_id), reverse=True)
        total = len(approvals)
        offset = max(0, (page - 1) * page_size)
        return approvals[offset : offset + page_size], total

    def get_approval(self, approval_id: str, *, tenant_ids: tuple[str, ...] = ()) -> ApprovalRecord | None:
        with self._lock:
            approval = self._approvals.get(approval_id)
        if approval is None or (tenant_ids and approval.tenant_id not in tenant_ids):
            return None
        return approval

    def create_approval(
        self,
        approval: ApprovalRecord,
        *,
        tenant_ids: tuple[str, ...] = (),
        audit_factory: Callable[[ApprovalRecord], AuditIntent] | None = None,
    ) -> tuple[ApprovalRecord, bool]:
        del audit_factory
        if tenant_ids and approval.tenant_id not in tenant_ids:
            raise NotFound("The response plan tenant is outside the caller scope.")
        with self._lock:
            existing = self._approvals.get(approval.approval_id)
            if existing is not None:
                return existing, False
            self._approvals[approval.approval_id] = approval
            return approval, True

    def decide_approval(
        self,
        approval_id: str,
        *,
        decision: str,
        comment: str,
        plan_sha256: str,
        actor: str = "",
        tenant_ids: tuple[str, ...] = (),
        audit_factory: Callable[[ApprovalRecord, ApprovalRecord, str], AuditIntent] | None = None,
    ) -> tuple[ApprovalRecord, ApprovalRecord, str]:
        del audit_factory
        with self._lock:
            current = self._approvals.get(approval_id)
            if current is None or (tenant_ids and current.tenant_id not in tenant_ids):
                raise NotFound("The requested response plan does not exist.")
            if current.status != ApprovalStatus.pending:
                return current, current, "already_decided"
            if current.expires_at <= utc_now():
                expired = current.model_copy(
                    update={"status": ApprovalStatus.expired, "execution_status": ExecutionStatus.blocked}
                )
                self._approvals[approval_id] = expired
                return expired, current, "expired"
            if not plan_sha256 or plan_sha256 != compute_plan_hash(current):
                return current, current, "plan_hash_mismatch"
            status = ApprovalStatus.approved if decision == "approve" else ApprovalStatus.rejected
            updated = current.model_copy(
                update={
                    "status": status,
                    "decided_at": utc_now(),
                    "decided_by": actor,
                    "decision_comment": comment,
                    "execution_status": ExecutionStatus.not_started,
                }
            )
            self._approvals[approval_id] = updated
            return updated, current, "ok"

    def begin_response_execution(
        self,
        approval_id: str,
        *,
        plan_sha256: str,
        actor: str,
        tenant_ids: tuple[str, ...] = (),
        audit_factory: Callable[[ApprovalRecord, ResponseExecutionRecord], AuditIntent] | None = None,
    ) -> tuple[ApprovalRecord, ResponseExecutionRecord]:
        del audit_factory
        with self._lock:
            approval = self._approvals.get(approval_id)
            if approval is None or (tenant_ids and approval.tenant_id not in tenant_ids):
                raise NotFound("The requested response plan does not exist.")
            if approval.status != ApprovalStatus.approved:
                raise Conflict(
                    "Only an approved response plan can be executed.",
                    code="approval_not_approved",
                    fields={"status": approval.status.value},
                )
            current_plan = compute_plan_hash(approval)
            if plan_sha256 != current_plan:
                raise Conflict(
                    "The response plan changed since it was approved.",
                    code="plan_hash_mismatch",
                    fields={"plan_sha256": "does not match the approved plan"},
                )
            existing = next(
                (
                    item
                    for item in self._response_executions.values()
                    if item.tenant_id == approval.tenant_id and item.approval_id == approval_id
                ),
                None,
            )
            if existing is not None and existing.status == ExecutionStatus.succeeded:
                return approval, existing
            if existing is not None and existing.status == ExecutionStatus.queued:
                raise Conflict(
                    "A response execution is already in progress.",
                    code="response_execution_in_progress",
                )
            now = utc_now()
            attempt = 1 if existing is None else existing.attempt + 1
            execution = ResponseExecutionRecord(
                execution_id=(
                    compute_execution_id(
                        tenant_id=approval.tenant_id,
                        approval_id=approval_id,
                        plan_sha256=current_plan,
                    )
                    if existing is None
                    else existing.execution_id
                ),
                tenant_id=approval.tenant_id,
                approval_id=approval_id,
                action_type=approval.action_type,
                plan_sha256=current_plan,
                status=ExecutionStatus.queued,
                attempt=attempt,
                requested_by=actor,
                started_at=now,
                updated_at=now,
            )
            updated = approval.model_copy(update={"execution_status": ExecutionStatus.queued})
            self._approvals[approval_id] = updated
            self._response_executions[execution.execution_id] = execution
            return updated, execution

    def finish_response_execution(
        self,
        execution_id: str,
        *,
        status: str,
        result_summary: str = "",
        error_code: str = "",
        tenant_ids: tuple[str, ...] = (),
        audit_factory: Callable[[ApprovalRecord, ResponseExecutionRecord], AuditIntent] | None = None,
    ) -> tuple[ApprovalRecord, ResponseExecutionRecord]:
        del audit_factory
        final_status = ExecutionStatus(status)
        if final_status not in {
            ExecutionStatus.succeeded,
            ExecutionStatus.failed,
            ExecutionStatus.unknown,
        }:
            raise ValueError("response execution status must be succeeded, failed or unknown")
        with self._lock:
            execution = self._response_executions.get(execution_id)
            if execution is None or (tenant_ids and execution.tenant_id not in tenant_ids):
                raise NotFound("The requested response execution does not exist.")
            if execution.status == final_status:
                approval = self._approvals[execution.approval_id]
                return approval, execution
            if execution.status != ExecutionStatus.queued:
                raise Conflict(
                    "The response execution is not in a finishable state.",
                    code="response_execution_not_finishable",
                )
            approval = self._approvals[execution.approval_id]
            now = utc_now()
            finished = execution.model_copy(
                update={
                    "status": final_status,
                    "updated_at": now,
                    "completed_at": now,
                    "result_summary": result_summary,
                    "error_code": error_code,
                }
            )
            updated_approval = approval.model_copy(update={"execution_status": final_status})
            self._response_executions[execution_id] = finished
            self._approvals[approval.approval_id] = updated_approval
            return updated_approval, finished

    def get_response_execution(
        self,
        approval_id: str,
        *,
        tenant_ids: tuple[str, ...] = (),
    ) -> ResponseExecutionRecord | None:
        with self._lock:
            executions = list(self._response_executions.values())
        matches = [
            item
            for item in executions
            if item.approval_id == approval_id and (not tenant_ids or item.tenant_id in tenant_ids)
        ]
        if not matches:
            return None
        return max(matches, key=lambda item: (item.updated_at, item.execution_id))

    # ------------------------------------------------------------------
    # Saved queries and health
    # ------------------------------------------------------------------
    def list_saved_queries(self, *, tenant_ids: tuple[str, ...] = ()) -> list[SavedQuery]:
        with self._lock:
            queries = list(self._saved_queries.values())
        if tenant_ids:
            queries = [item for item in queries if item.tenant_id in tenant_ids]
        queries.sort(key=lambda item: (item.updated_at, item.query_id), reverse=True)
        return queries

    def save_query(
        self,
        *,
        name: str,
        parameters: dict[str, Any],
        actor: str,
        tenant_id: str = "",
        audit_factory: Callable[[SavedQuery], AuditIntent] | None = None,
    ) -> SavedQuery:
        del audit_factory
        with self._lock:
            now = utc_now()
            for existing in self._saved_queries.values():
                if (
                    existing.name == name
                    and existing.created_by == actor
                    and (not tenant_id or existing.tenant_id == tenant_id)
                ):
                    updated = existing.model_copy(update={"parameters": dict(parameters), "updated_at": now})
                    self._saved_queries[existing.query_id] = updated
                    return updated
            query = SavedQuery(
                query_id="qry_" + secrets.token_hex(6),
                tenant_id=tenant_id or self._tenant_id,
                name=name,
                created_by=actor,
                created_at=now,
                updated_at=now,
                parameters=dict(parameters),
            )
            self._saved_queries[query.query_id] = query
            return query

    def health_components(self) -> list[HealthComponent]:
        with self._lock:
            return list(self._health)


__all__ = ["FixtureWorkbenchRepository"]
