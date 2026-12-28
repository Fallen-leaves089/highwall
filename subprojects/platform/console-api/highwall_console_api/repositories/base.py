"""Repository protocols for the console API.

The API layer depends on focused capabilities instead of one monolithic
storage interface. The composite ``WorkbenchRepository`` remains the runtime
contract for the demo and live implementations.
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


class CaseRepository(Protocol):
    """Case queue, ownership and lifecycle operations."""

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
        ...

    def get_case(
        self,
        case_id: str,
        *,
        tenant_ids: tuple[str, ...] = (),
    ) -> CaseRecord | None:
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
        ...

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
        ...


class InvestigationRepository(Protocol):
    """Timeline, entity and local graph investigation reads."""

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

    def get_entity(
        self,
        entity_id: str,
        *,
        tenant_ids: tuple[str, ...] = (),
    ) -> EntityRecord | None:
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


class CaseInvestigationRepository(CaseRepository, InvestigationRepository, Protocol):
    """Case reads that also resolve linked entities or timelines."""


class EventQueryRepository(Protocol):
    """Bounded telemetry search."""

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
        ...


class ApprovalRepository(Protocol):
    """Typed response plan approval and execution persistence."""

    def list_approvals(
        self,
        *,
        status: str = "",
        page: int = 1,
        page_size: int = 25,
        tenant_ids: tuple[str, ...] = (),
    ) -> tuple[list[ApprovalRecord], int]:
        ...

    def get_approval(
        self,
        approval_id: str,
        *,
        tenant_ids: tuple[str, ...] = (),
    ) -> ApprovalRecord | None:
        ...

    def create_approval(
        self,
        approval: ApprovalRecord,
        *,
        tenant_ids: tuple[str, ...] = (),
        audit_factory: Callable[[ApprovalRecord], AuditIntent] | None = None,
    ) -> tuple[ApprovalRecord, bool]:
        ...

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
        ...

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


class SavedQueryRepository(Protocol):
    """Named hunt query persistence."""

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


class HealthRepository(Protocol):
    def health_components(self) -> list[HealthComponent]:
        ...


class AuditCapableRepository(Protocol):
    supports_atomic_audit: bool


class WorkbenchRepository(
    AuditCapableRepository,
    CaseRepository,
    InvestigationRepository,
    EventQueryRepository,
    ApprovalRepository,
    SavedQueryRepository,
    HealthRepository,
    Protocol,
):
    """Composite storage contract retained for the application state."""
