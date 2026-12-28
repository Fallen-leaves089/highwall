"""Live workbench repository built from platform storage adapters.

The repository deliberately stays independent from the adapter implementations.
ClickHouse telemetry and PostgreSQL entities can be injected as structural
sources, which keeps the API tests fast and makes the storage boundary explicit.
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Protocol

from ..audit import AuditIntent
from ..errors import DependencyFailure
from ..models import (
    AgentEventContext,
    ApprovalRecord,
    CaseRecord,
    CompatibilityMode,
    Decision,
    EntityAlias,
    EntityRecord,
    HealthComponent,
    HealthStatus,
    NeighborRecord,
    ResponseExecutionRecord,
    SavedQuery,
    Severity,
    TimelineEvent,
    TimelineEventType,
)

_ENTITY_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")


@dataclass(frozen=True)
class LiveEventQuery:
    """The bounded event query passed to a telemetry backend."""

    tenant_id: str
    source_id: str = ""
    event_class: str = ""
    event_type: str = ""
    entity_id: str = ""
    keyword: str = ""
    start_time: str = ""
    end_time: str = ""
    limit: int = 100
    deadline: float | None = None
    case_id: str = ""
    compatibility_mode: str = ""
    agent_id: str = ""
    tool_id: str = ""
    agent_decision: str = ""


class LiveEventSource(Protocol):
    def query_events(self, query: LiveEventQuery) -> list[object]:
        ...

    def health(self) -> Mapping[str, object]:
        ...


class LiveEntitySource(Protocol):
    def get_entity(self, tenant_id: str, entity_id: str) -> object | None:
        ...

    def neighbors(
        self,
        tenant_id: str,
        entity_id: str,
        *,
        relation: str = "",
        limit: int = 100,
    ) -> list[object]:
        ...

    def health(self) -> Mapping[str, object]:
        ...


class LiveWorkbenchRepository:
    """Use real telemetry/entity stores and refuse missing control-plane data.

    Cases, approvals and saved-query tables are part of the injected
    control-plane store. Until that store is configured those endpoints fail
    explicitly rather than falling back to fixtures.
    """

    supports_atomic_audit = True

    def __init__(
        self,
        event_source: LiveEventSource | None = None,
        entity_source: LiveEntitySource | None = None,
        control_store: Any | None = None,
    ) -> None:
        self._event_source = event_source
        self._entity_source = entity_source
        self._control_store = control_store

    def _control_failure(self) -> DependencyFailure:
        return DependencyFailure(
            "The live workbench control-plane store is not configured. Demo fixtures are never served in live mode.",
            code="live_store_unavailable",
        )

    def _event_failure(self) -> DependencyFailure:
        return DependencyFailure(
            "The live telemetry store is not configured. Demo fixtures are never served in live mode.",
            code="live_store_unavailable",
        )

    def _entity_failure(self) -> DependencyFailure:
        return DependencyFailure(
            "The live entity store is not configured. Demo fixtures are never served in live mode.",
            code="live_store_unavailable",
        )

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
        if self._control_store is None:
            raise self._control_failure()
        return self._control_store.list_cases(
            severity=severity,
            status=status,
            owner=owner,
            query=query,
            start=start,
            end=end,
            page=page,
            page_size=page_size,
            tenant_ids=tenant_ids,
        )

    def list_owners(self, *, tenant_ids: tuple[str, ...] = ()) -> list[str]:
        if self._control_store is None:
            raise self._control_failure()
        return self._control_store.list_owners(tenant_ids=tenant_ids)

    def get_case(self, case_id: str, *, tenant_ids: tuple[str, ...] = ()) -> CaseRecord | None:
        if self._control_store is None:
            raise self._control_failure()
        return self._control_store.get_case(case_id, tenant_ids=tenant_ids)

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
        if self._control_store is None:
            raise self._control_failure()
        return self._control_store.update_case(
            case_id,
            status=status,
            owner=owner,
            expected_version=expected_version,
            tenant_ids=tenant_ids,
            audit_factory=audit_factory,
        )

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
        if self._control_store is None:
            raise self._control_failure()
        return self._control_store.create_case(
            case_id=case_id,
            tenant_id=tenant_id,
            title=title,
            summary=summary,
            severity=severity,
            owner=owner,
            affected_entity_ids=affected_entity_ids,
            evidence_count=evidence_count,
            tenant_ids=tenant_ids,
            audit_factory=audit_factory,
        )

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
        del source_type
        if self._event_source is None:
            raise self._event_failure()
        tenants = tenant_ids or ("",)
        matches: dict[str, TimelineEvent] = {}
        try:
            for tenant_id in tenants:
                if not tenant_id:
                    continue
                events = self._event_source.query_events(
                    LiveEventQuery(
                        tenant_id=tenant_id,
                        source_id=source_id,
                        event_type=event_type,
                        limit=max(page_size, 1),
                        case_id=case_id,
                    )
                )
                for raw in events:
                    event = _to_timeline_event(raw)
                    if event.case_id != case_id:
                        continue
                    if event_type and event.event_type.value != event_type:
                        continue
                    if source_id and event.source_id != source_id:
                        continue
                    matches[event.timeline_id] = event
        except Exception as exc:
            raise self._event_failure() from exc
        ordered = sorted(matches.values(), key=lambda item: (item.observed_at, item.timeline_id))
        offset = max(0, (page - 1) * page_size)
        return ordered[offset : offset + page_size], len(ordered)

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
        if self._event_source is None:
            raise self._event_failure()
        try:
            raw_events = self._event_source.query_events(
                LiveEventQuery(
                    tenant_id=tenant_id,
                    source_id=source_id,
                    event_class=event_class,
                    event_type=event_type,
                    entity_id=entity_id,
                    compatibility_mode=compatibility_mode,
                    agent_id=agent_id,
                    tool_id=tool_id,
                    agent_decision=agent_decision,
                    keyword=keyword,
                    start_time=start_time,
                    end_time=end_time,
                    limit=limit,
                    deadline=deadline,
                )
            )
        except Exception as exc:
            if deadline is not None and time.monotonic() >= deadline:
                raise DependencyFailure(
                    "The query exceeded its time budget. Narrow the filters and retry.",
                    code="query_timeout",
                ) from exc
            raise self._event_failure() from exc
        results: list[TimelineEvent] = []
        needle = keyword.strip().lower()
        for raw in raw_events:
            event = _to_timeline_event(raw)
            if source_id and event.source_id != source_id:
                continue
            if event_class and event.event_class != event_class:
                continue
            if event_type and event.event_type.value != event_type:
                continue
            if entity_id and entity_id not in event.entity_ids:
                continue
            if (
                compatibility_mode
                and (
                    event.compatibility_mode is None
                    or event.compatibility_mode.value != compatibility_mode
                )
            ):
                continue
            if agent_id and (event.agent is None or event.agent.agent_id != agent_id):
                continue
            if tool_id and (event.agent is None or event.agent.tool_id != tool_id):
                continue
            if (
                agent_decision
                and (event.agent is None or event.agent.decision.value != agent_decision)
            ):
                continue
            if start_time and event.observed_at < start_time:
                continue
            if end_time and event.observed_at > end_time:
                continue
            if needle and not _event_matches_keyword(event, needle):
                continue
            results.append(event)
        results.sort(key=lambda item: (item.observed_at, item.event_id), reverse=True)
        return results[:limit]

    def get_entity(self, entity_id: str, *, tenant_ids: tuple[str, ...] = ()) -> EntityRecord | None:
        if self._entity_source is None:
            raise self._entity_failure()
        try:
            for tenant_id in tenant_ids or ():
                raw = self._entity_source.get_entity(tenant_id, entity_id)
                if raw is not None:
                    return _to_entity_record(raw)
        except Exception as exc:
            raise self._entity_failure() from exc
        return None

    def neighbors(
        self,
        entity_id: str,
        *,
        relation: str = "",
        limit: int = 100,
        tenant_ids: tuple[str, ...] = (),
    ) -> list[NeighborRecord]:
        if self._entity_source is None:
            raise self._entity_failure()
        results: list[NeighborRecord] = []
        try:
            for tenant_id in tenant_ids or ():
                for raw in self._entity_source.neighbors(
                    tenant_id,
                    entity_id,
                    relation=relation,
                    limit=limit,
                ):
                    results.append(_to_neighbor_record(raw))
        except Exception as exc:
            raise self._entity_failure() from exc
        results.sort(key=lambda item: (item.last_seen, item.entity.entity_id), reverse=True)
        return results[:limit]

    def cases_for_entity(
        self,
        entity_id: str,
        *,
        limit: int = 50,
        tenant_ids: tuple[str, ...] = (),
    ) -> list[CaseRecord]:
        if self._control_store is None:
            raise self._control_failure()
        return self._control_store.cases_for_entity(
            entity_id,
            limit=limit,
            tenant_ids=tenant_ids,
        )

    def list_approvals(
        self,
        *,
        status: str = "",
        page: int = 1,
        page_size: int = 25,
        tenant_ids: tuple[str, ...] = (),
    ) -> tuple[list[ApprovalRecord], int]:
        if self._control_store is None:
            raise self._control_failure()
        return self._control_store.list_approvals(
            status=status,
            page=page,
            page_size=page_size,
            tenant_ids=tenant_ids,
        )

    def get_approval(self, approval_id: str, *, tenant_ids: tuple[str, ...] = ()) -> ApprovalRecord | None:
        if self._control_store is None:
            raise self._control_failure()
        return self._control_store.get_approval(approval_id, tenant_ids=tenant_ids)

    def create_approval(
        self,
        approval: ApprovalRecord,
        *,
        tenant_ids: tuple[str, ...] = (),
        audit_factory: Callable[[ApprovalRecord], AuditIntent] | None = None,
    ) -> tuple[ApprovalRecord, bool]:
        if self._control_store is None:
            raise self._control_failure()
        return self._control_store.create_approval(
            approval,
            tenant_ids=tenant_ids,
            audit_factory=audit_factory,
        )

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
        if self._control_store is None:
            raise self._control_failure()
        return self._control_store.decide_approval(
            approval_id,
            decision=decision,
            comment=comment,
            plan_sha256=plan_sha256,
            actor=actor,
            tenant_ids=tenant_ids,
            audit_factory=audit_factory,
        )

    def begin_response_execution(
        self,
        approval_id: str,
        *,
        plan_sha256: str,
        actor: str,
        tenant_ids: tuple[str, ...] = (),
        audit_factory: Callable[[ApprovalRecord, ResponseExecutionRecord], AuditIntent] | None = None,
    ) -> tuple[ApprovalRecord, ResponseExecutionRecord]:
        if self._control_store is None:
            raise self._control_failure()
        return self._control_store.begin_response_execution(
            approval_id,
            plan_sha256=plan_sha256,
            actor=actor,
            tenant_ids=tenant_ids,
            audit_factory=audit_factory,
        )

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
        if self._control_store is None:
            raise self._control_failure()
        return self._control_store.finish_response_execution(
            execution_id,
            status=status,
            result_summary=result_summary,
            error_code=error_code,
            tenant_ids=tenant_ids,
            audit_factory=audit_factory,
        )

    def get_response_execution(
        self,
        approval_id: str,
        *,
        tenant_ids: tuple[str, ...] = (),
    ) -> ResponseExecutionRecord | None:
        if self._control_store is None:
            raise self._control_failure()
        return self._control_store.get_response_execution(
            approval_id,
            tenant_ids=tenant_ids,
        )

    def list_saved_queries(self, *, tenant_ids: tuple[str, ...] = ()) -> list[SavedQuery]:
        if self._control_store is None:
            raise self._control_failure()
        return self._control_store.list_saved_queries(tenant_ids=tenant_ids)

    def save_query(
        self,
        *,
        name: str,
        parameters: dict[str, object],
        actor: str,
        tenant_id: str = "",
        audit_factory: Callable[[SavedQuery], AuditIntent] | None = None,
    ) -> SavedQuery:
        if self._control_store is None:
            raise self._control_failure()
        return self._control_store.save_query(
            name=name,
            parameters=parameters,
            actor=actor,
            tenant_id=tenant_id,
            audit_factory=audit_factory,
        )

    def health_components(self) -> list[HealthComponent]:
        components: list[HealthComponent] = []
        if self._event_source is None:
            components.append(_health_component("clickhouse", "ClickHouse", "telemetry", HealthStatus.broken))
        else:
            components.append(
                _health_component("clickhouse", "ClickHouse", "telemetry", _safe_health(self._event_source))
            )
        if self._entity_source is None:
            components.append(_health_component("postgresql", "PostgreSQL", "entity", HealthStatus.broken))
        else:
            components.append(
                _health_component("postgresql", "PostgreSQL", "entity", _safe_health(self._entity_source))
            )
        if self._control_store is None:
            components.append(_health_component("control-plane", "Control plane", "storage", HealthStatus.broken))
        else:
            components.append(
                _health_component("control-plane", "Control plane", "storage", _safe_health(self._control_store))
            )
        return components


def _value(item: object, name: str, default: object = "") -> object:
    if isinstance(item, Mapping):
        return item.get(name, default)
    return getattr(item, name, default)


def _to_timeline_event(raw: object) -> TimelineEvent:
    event_id = str(_value(raw, "event_id"))
    event_class = str(_value(raw, "event_class", "detection_finding"))
    extensions = _value(raw, "extensions", {})
    extensions = dict(extensions) if isinstance(extensions, Mapping) else {}
    entities = _value(raw, "entities", {})
    entity_ids = _entity_ids(entities)
    title = extensions.get("title") or event_class.replace("_", " ")
    description = extensions.get("description") or ""
    rule_ids = extensions.get("rule_ids", [])
    if not isinstance(rule_ids, list):
        rule_ids = []
    highwall_extensions = extensions.get("highwall")
    compatibility_mode = None
    if isinstance(highwall_extensions, Mapping):
        raw_mode = highwall_extensions.get("compatibility_mode")
        try:
            compatibility_mode = CompatibilityMode(str(raw_mode))
        except ValueError:
            compatibility_mode = None
    agent_value = extensions.get("agent")
    agent = None
    if isinstance(agent_value, Mapping):
        try:
            agent = AgentEventContext.model_validate(agent_value)
        except ValueError:
            agent = None
    return TimelineEvent(
        timeline_id=f"tl_{event_id}",
        case_id=str(extensions.get("case_id") or extensions.get("workbench_case_id") or ""),
        event_id=event_id,
        tenant_id=str(_value(raw, "tenant_id")),
        observed_at=str(_value(raw, "observed_at")),
        event_type=_event_type(event_class),
        event_class=event_class,
        title=str(title)[:200],
        description=str(description)[:4000],
        source_id=str(_value(raw, "source_id")),
        source_type=str(_value(raw, "source_type", "highwall.workbench")),
        compatibility_mode=compatibility_mode,
        agent=agent,
        rule_ids=[str(item) for item in rule_ids],
        entity_ids=entity_ids,
        decision=_decision(extensions.get("decision")),
        severity=_severity(extensions.get("severity")),
        evidence_digest=str(_value(raw, "integrity_digest")),
        technique_candidates=_string_list(_value(raw, "technique_candidates", [])),
        normalized=_mapping(_value(raw, "to_mapping", None)),
    )


def _to_entity_record(raw: object) -> EntityRecord:
    aliases_value = _value(raw, "aliases", [])
    if not isinstance(aliases_value, (list, tuple)):
        aliases_value = []
    aliases = [
        EntityAlias(
            alias_type=str(_value(alias, "alias_type")),
            alias_value=str(_value(alias, "alias_value")),
            confidence=_float_value(_value(alias, "confidence", 1.0)),
        )
        for alias in aliases_value
    ]
    attributes = _value(raw, "attributes", {})
    return EntityRecord(
        tenant_id=str(_value(raw, "tenant_id")),
        entity_id=str(_value(raw, "entity_id")),
        entity_type=str(_value(raw, "entity_type")),
        display_name=str(_value(raw, "display_name", "")),
        aliases=aliases,
        attributes=dict(attributes) if isinstance(attributes, Mapping) else {},
        first_seen=str(_value(raw, "first_seen")),
        last_seen=str(_value(raw, "last_seen")),
        source_id=str(_value(raw, "source_id", "")),
    )


def _to_neighbor_record(raw: object) -> NeighborRecord:
    return NeighborRecord(
        entity=_to_entity_record(_value(raw, "entity")),
        relation=str(_value(raw, "relation")),
        direction=_direction(_value(raw, "direction")),
        confidence=_float_value(_value(raw, "confidence", 1.0)),
        last_seen=str(_value(raw, "last_seen")),
    )


def _entity_ids(value: object) -> list[str]:
    found: list[str] = []

    def visit(item: object) -> None:
        if isinstance(item, Mapping):
            for value_item in item.values():
                visit(value_item)
        elif isinstance(item, (list, tuple)):
            for value_item in item:
                visit(value_item)
        elif isinstance(item, str) and _ENTITY_ID_RE.fullmatch(item) and item not in found:
            found.append(item)

    visit(value)
    return found


def _event_type(event_class: str) -> TimelineEventType:
    prefixes = (
        ("detection", TimelineEventType.detection),
        ("agent", TimelineEventType.agent),
        ("authentication", TimelineEventType.identity),
        ("identity", TimelineEventType.identity),
        ("session", TimelineEventType.access),
        ("network", TimelineEventType.network),
        ("process", TimelineEventType.endpoint),
        ("file", TimelineEventType.endpoint),
        ("registry", TimelineEventType.endpoint),
        ("response", TimelineEventType.response),
        ("access", TimelineEventType.access),
    )
    for prefix, event_type in prefixes:
        if event_class.startswith(prefix):
            return event_type
    if event_class.startswith(("policy", "security")):
        return TimelineEventType.policy
    return TimelineEventType.detection


def _decision(value: object) -> Decision:
    try:
        return Decision(str(value))
    except ValueError:
        return Decision.observed


def _severity(value: object) -> Severity:
    try:
        return Severity(str(value))
    except ValueError:
        return Severity.informational


def _mapping(value: object) -> dict[str, Any]:
    if callable(value):
        value = value()
    return dict(value) if isinstance(value, Mapping) else {}


def _string_list(value: object) -> list[str]:
    if not isinstance(value, (list, tuple)):
        return []
    return [str(item) for item in value]


def _float_value(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 1.0
    return float(value)


def _direction(value: object) -> str:
    direction = str(value).strip().lower()
    return "inbound" if direction in {"in", "inbound"} else "outbound"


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


def _health_component(
    component_id: str,
    name: str,
    kind: str,
    health: HealthStatus | Mapping[str, object],
) -> HealthComponent:
    if isinstance(health, HealthStatus):
        return HealthComponent(component_id=component_id, name=name, kind=kind, status=health)
    status = HealthStatus.healthy
    message = ""
    if health.get("status") != "ok":
        status = HealthStatus.broken
        message = str(health.get("message", "backend health check failed"))
    return HealthComponent(component_id=component_id, name=name, kind=kind, status=status, message=message)


def _safe_health(source: Any) -> Mapping[str, object]:
    try:
        value = source.health()
    except Exception:
        return {"status": "broken"}
    return value if isinstance(value, Mapping) else {"status": "broken"}


__all__ = ["LiveEventQuery", "LiveEventSource", "LiveEntitySource", "LiveWorkbenchRepository"]
