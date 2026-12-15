"""Repository protocols for the console API.

The API layer only depends on these protocols so that demo fixtures can be
replaced by live stores (PostgreSQL entity graph, ClickHouse telemetry)
without changing the contract.

Every list operation accepts the tenant scope of the caller. Every query
accepts an optional deadline so a slow adapter can be interrupted.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Protocol

from ..audit import AuditIntent
from ..models import (
    ApprovalRecord,
    CaseRecord,
    EntityRecord,
    HealthComponent,
    NeighborRecord,
    ResponseExecutionRecord,
    SavedQuery,
    Severity,
    TimelineEvent,
)


class WorkbenchRepository(Protocol):
    """Read and write access to the workbench investigation data."""

    supports_atomic_audit: bool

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
        ...

    def list_owners(self, *, tenant_ids: tuple[str, ...] = ()) -> list[str]:
        """Return the distinct owners of the cases inside the tenant scope."""

    def get_case(self, case_id: str, *, tenant_ids: tuple[str, ...] = ()) -> CaseRecord | None:
        ...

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
        """Return ``(updated_case, previous_case)``; raises on unknown case or version conflict."""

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
        """Create a case idempotently and return ``(case, created)``."""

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
        ...

    def get_entity(self, entity_id: str, *, tenant_ids: tuple[str, ...] = ()) -> EntityRecord | None:
        ...

    def neighbors(
        self,
        entity_id: str,
        *,
        relation: str = "",
        limit: int = 100,
        tenant_ids: tuple[str, ...] = (),
    ) -> list[NeighborRecord]:
        ...

    def cases_for_entity(
        self,
        entity_id: str,
        *,
        limit: int = 50,
        tenant_ids: tuple[str, ...] = (),
    ) -> list[CaseRecord]:
        ...

    def query_events(
        self,
        *,
        tenant_id: str,
        source_id: str = "",
        event_class: str = "",
        event_type: str = "",
        entity_id: str = "",
        keyword: str = "",
        start_time: str = "",
        end_time: str = "",
        limit: int = 100,
        deadline: float | None = None,
    ) -> list[TimelineEvent]:
        ...

    def list_approvals(
        self,
        *,
        status: str = "",
        page: int = 1,
        page_size: int = 25,
        tenant_ids: tuple[str, ...] = (),
    ) -> tuple[list[ApprovalRecord], int]:
        ...

    def get_approval(self, approval_id: str, *, tenant_ids: tuple[str, ...] = ()) -> ApprovalRecord | None:
        ...

    def create_approval(
        self,
        approval: ApprovalRecord,
        *,
        tenant_ids: tuple[str, ...] = (),
        audit_factory: Callable[[ApprovalRecord], AuditIntent] | None = None,
    ) -> tuple[ApprovalRecord, bool]:
        """Create a pending response plan idempotently."""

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
        """Return ``(updated, previous, outcome)``; ``outcome`` is ``ok`` or a failure reason."""

    def begin_response_execution(
        self,
        approval_id: str,
        *,
        plan_sha256: str,
        actor: str,
        tenant_ids: tuple[str, ...] = (),
        audit_factory: Callable[[ApprovalRecord, ResponseExecutionRecord], AuditIntent] | None = None,
    ) -> tuple[ApprovalRecord, ResponseExecutionRecord]:
        ...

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
        ...

    def get_response_execution(
        self,
        approval_id: str,
        *,
        tenant_ids: tuple[str, ...] = (),
    ) -> ResponseExecutionRecord | None:
        ...

    def list_saved_queries(self, *, tenant_ids: tuple[str, ...] = ()) -> list[SavedQuery]:
        ...

    def save_query(
        self,
        *,
        name: str,
        parameters: dict[str, object],
        actor: str,
        tenant_id: str = "",
        audit_factory: Callable[[SavedQuery], AuditIntent] | None = None,
    ) -> SavedQuery:
        ...

    def health_components(self) -> list[HealthComponent]:
        ...
