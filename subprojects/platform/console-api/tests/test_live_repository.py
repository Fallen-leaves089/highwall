"""Contract tests for the live telemetry/entity repository seam."""

from __future__ import annotations

import time
import unittest
from dataclasses import dataclass
from typing import Any

from highwall_console_api.errors import DependencyFailure
from highwall_console_api.repositories.live import (
    LiveEventQuery,
    LiveWorkbenchRepository,
    _to_timeline_event,
)
from highwall_console_api.repositories.live_adapters import PlatformEventSource


@dataclass
class RawEvent:
    event_id: str
    tenant_id: str
    source_id: str
    source_type: str
    event_class: str
    observed_at: str
    ingested_at: str
    entities: dict[str, Any]
    technique_candidates: tuple[str, ...]
    integrity_digest: str
    extensions: dict[str, Any]

    def to_mapping(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "tenant_id": self.tenant_id,
            "source_id": self.source_id,
            "source_type": self.source_type,
            "event_class": self.event_class,
            "observed_at": self.observed_at,
            "entities": self.entities,
            "extensions": self.extensions,
        }


class RawAlias:
    def __init__(self, value: str) -> None:
        self.alias_type = "string"
        self.alias_value = value
        self.confidence = 0.9


class RawEntity:
    tenant_id = "tenant-demo"
    entity_id = "asset-web-public"
    entity_type = "asset"
    display_name = "Public web"
    attributes = {"criticality": "high"}
    aliases = (RawAlias("web"),)
    first_seen = "2026-12-09T00:00:00.000Z"
    last_seen = "2026-12-09T01:00:00.000Z"
    source_id = "edge-main"


class RawNeighbor:
    entity = RawEntity()
    relation = "connected_to"
    direction = "out"
    confidence = 0.8
    last_seen = "2026-12-09T01:00:00.000Z"


class FakeEventSource:
    def __init__(self) -> None:
        self.queries: list[LiveEventQuery] = []

    def query_events(self, query: LiveEventQuery) -> list[object]:
        self.queries.append(query)
        return [
            RawEvent(
                event_id="evt_live-0001",
                tenant_id=query.tenant_id,
                source_id="edge-main",
                source_type="highwall.edge",
                event_class="detection_finding",
                observed_at="2026-12-09T00:30:00.000Z",
                ingested_at="2026-12-09T00:30:01.000Z",
                entities={"asset": "asset-web-public"},
                technique_candidates=("T1190",),
                integrity_digest="sha256:" + "a" * 64,
                extensions={
                    "case_id": "case-live-0001",
                    "title": "Blocked probe",
                    "description": "A blocked request",
                    "rule_ids": ["HW-WAF-001"],
                    "decision": "blocked",
                    "severity": "high",
                },
            )
        ]

    def health(self) -> dict[str, object]:
        return {"status": "ok"}


class StaticEventSource:
    def __init__(self, events: list[object]) -> None:
        self.events = events
        self.queries: list[LiveEventQuery] = []

    def query_events(self, query: LiveEventQuery) -> list[object]:
        self.queries.append(query)
        return list(self.events)

    def health(self) -> dict[str, object]:
        return {"status": "ok"}


def _agent_context_payload(*, decision: str = "deny") -> dict[str, Any]:
    return {
        "action_id": "act_0123456789abcdef0123456789abcdef",
        "policy_id": "agent-policy",
        "policy_sha256": "a" * 64,
        "agent_id": "analysis-agent",
        "agent_version": "1.0.0",
        "session_id": "session-1",
        "principal_id": "alice@example.com",
        "tool_id": "http/send",
        "operation": "upload",
        "resource_sha256": "b" * 64,
        "destination": "https://safe.example/upload",
        "data_classification": "confidential",
        "risk": "high",
        "decision": decision,
        "reason_code": "rule_denied",
        "matched_rule_id": "rules/http.send@prod",
        "approval_id": "",
        "audit_sequence": 7,
        "previous_hash": "c" * 64,
        "record_hash": "d" * 64,
    }


def _agent_event() -> RawEvent:
    return RawEvent(
        event_id="evt_agent-0001",
        tenant_id="tenant-demo",
        source_id="agent-gateway-main",
        source_type="agent",
        event_class="agent_activity",
        observed_at="2026-12-09T00:35:00.000Z",
        ingested_at="2026-12-09T00:35:01.000Z",
        entities={
            "agent": "agent:analysis-agent",
            "user": "subject:alice@example.com",
        },
        technique_candidates=(),
        integrity_digest="sha256:" + "e" * 64,
        extensions={
            "case_id": "case-agent-0001",
            "title": "Agent tool call denied",
            "description": "Policy denied the outbound upload.",
            "highwall": {"compatibility_mode": "business_compatible"},
            "agent": _agent_context_payload(),
        },
    )


class FakeEntitySource:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    def get_entity(self, tenant_id: str, entity_id: str) -> object | None:
        self.calls.append((tenant_id, entity_id))
        return RawEntity() if tenant_id == "tenant-demo" else None

    def neighbors(
        self,
        tenant_id: str,
        entity_id: str,
        *,
        relation: str = "",
        limit: int = 100,
    ) -> list[object]:
        del entity_id, relation, limit
        return [RawNeighbor()] if tenant_id == "tenant-demo" else []

    def health(self) -> dict[str, object]:
        return {"status": "ok"}


class FakeControlStore:
    def health(self) -> dict[str, object]:
        return {"status": "ok"}


class BrokenSource:
    def query_events(self, query: LiveEventQuery) -> list[object]:
        del query
        raise RuntimeError("backend unavailable")

    def health(self) -> dict[str, object]:
        raise RuntimeError("backend unavailable")


class FilterSink:
    def __init__(self) -> None:
        self.queries: list[Any] = []

    def query_events(self, query: Any) -> list[object]:
        self.queries.append(query)
        return []

    def health(self) -> dict[str, object]:
        return {"status": "ok"}


class LiveRepositoryTests(unittest.TestCase):
    def test_query_maps_events_and_filters_by_scope_and_entity(self) -> None:
        events = FakeEventSource()
        repository = LiveWorkbenchRepository(event_source=events)

        result = repository.query_events(
            tenant_id="tenant-demo",
            event_type="detection",
            entity_id="asset-web-public",
            keyword="blocked",
            limit=10,
            deadline=123.0,
        )

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].event_id, "evt_live-0001")
        self.assertEqual(result[0].case_id, "case-live-0001")
        self.assertEqual(result[0].event_type.value, "detection")
        self.assertEqual(result[0].decision.value, "blocked")
        self.assertEqual(events.queries[0].tenant_id, "tenant-demo")
        self.assertEqual(events.queries[0].deadline, 123.0)

    def test_timeline_maps_case_and_entity_data(self) -> None:
        repository = LiveWorkbenchRepository(
            event_source=FakeEventSource(),
            entity_source=FakeEntitySource(),
        )

        events, total = repository.timeline(
            "case-live-0001",
            tenant_ids=("tenant-demo",),
            page_size=25,
        )
        entity = repository.get_entity(
            "asset-web-public",
            tenant_ids=("tenant-demo",),
        )
        neighbors = repository.neighbors(
            "asset-web-public",
            tenant_ids=("tenant-demo",),
        )

        self.assertEqual(total, 1)
        self.assertEqual(events[0].case_id, "case-live-0001")
        self.assertIsNotNone(entity)
        self.assertEqual(entity.aliases[0].alias_value, "web")
        self.assertEqual(neighbors[0].relation, "connected_to")
        self.assertEqual(neighbors[0].direction, "outbound")

    def test_query_projects_and_pushes_down_agent_evidence(self) -> None:
        events = StaticEventSource([_agent_event()])
        repository = LiveWorkbenchRepository(event_source=events)

        result = repository.query_events(
            tenant_id="tenant-demo",
            compatibility_mode="business_compatible",
            agent_id="analysis-agent",
            tool_id="http/send",
            agent_decision="deny",
            keyword="safe.example",
            limit=25,
        )

        self.assertEqual(len(result), 1)
        event = result[0]
        self.assertEqual(event.event_type.value, "agent")
        self.assertIsNotNone(event.compatibility_mode)
        self.assertEqual(
            event.compatibility_mode.value,
            "business_compatible",
        )
        self.assertIsNotNone(event.agent)
        self.assertEqual(event.agent.tool_id, "http/send")
        self.assertEqual(event.agent.decision.value, "deny")
        self.assertEqual(event.agent.record_hash, "d" * 64)
        query = events.queries[0]
        self.assertEqual(query.compatibility_mode, "business_compatible")
        self.assertEqual(query.agent_id, "analysis-agent")
        self.assertEqual(query.tool_id, "http/send")
        self.assertEqual(query.agent_decision, "deny")
        self.assertEqual(query.keyword, "safe.example")
        self.assertEqual(query.limit, 25)

    def test_invalid_agent_or_mode_extensions_project_to_none(self) -> None:
        raw = _agent_event()
        raw.extensions["highwall"] = {"compatibility_mode": "permissive"}
        raw.extensions["agent"] = {
            **_agent_context_payload(),
            "resource": "must never be projected",
        }

        event = _to_timeline_event(raw)

        self.assertIsNone(event.compatibility_mode)
        self.assertIsNone(event.agent)

    def test_platform_adapter_forwards_typed_filters_to_event_filter(self) -> None:
        sink = FilterSink()
        source = PlatformEventSource(sink)

        source.query_events(
            LiveEventQuery(
                tenant_id="tenant-demo",
                compatibility_mode="business_compatible",
                agent_id="analysis-agent",
                tool_id="http/send",
                agent_decision="deny",
                limit=25,
            )
        )

        query = sink.queries[0]
        self.assertEqual(query.compatibility_mode, "business_compatible")
        self.assertEqual(query.agent_id, "analysis-agent")
        self.assertEqual(query.tool_id, "http/send")
        self.assertEqual(query.agent_decision, "deny")
        self.assertEqual(query.limit, 25)

    def test_missing_sources_never_fall_back_to_fixtures(self) -> None:
        repository = LiveWorkbenchRepository()
        with self.assertRaises(DependencyFailure) as context:
            repository.query_events(tenant_id="tenant-demo")
        self.assertEqual(context.exception.code, "live_store_unavailable")

    def test_health_reports_missing_backends_as_broken(self) -> None:
        components = LiveWorkbenchRepository().health_components()
        statuses = {component.component_id: component.status.value for component in components}
        self.assertEqual(statuses["clickhouse"], "broken")
        self.assertEqual(statuses["postgresql"], "broken")
        self.assertEqual(statuses["control-plane"], "broken")

    def test_control_plane_health_is_reported_when_configured(self) -> None:
        repository = LiveWorkbenchRepository(
            event_source=FakeEventSource(),
            entity_source=FakeEntitySource(),
            control_store=FakeControlStore(),
        )
        components = repository.health_components()
        statuses = {component.component_id: component.status.value for component in components}
        self.assertEqual(statuses["control-plane"], "healthy")

    def test_backend_failures_map_to_live_store_unavailable(self) -> None:
        repository = LiveWorkbenchRepository(event_source=BrokenSource())
        with self.assertRaises(DependencyFailure) as context:
            repository.query_events(tenant_id="tenant-demo")
        self.assertEqual(context.exception.code, "live_store_unavailable")
        components = repository.health_components()
        clickhouse = next(item for item in components if item.component_id == "clickhouse")
        self.assertEqual(clickhouse.status.value, "broken")

    def test_deadline_exhaustion_maps_to_query_timeout(self) -> None:
        repository = LiveWorkbenchRepository(event_source=BrokenSource())
        with self.assertRaises(DependencyFailure) as context:
            repository.query_events(
                tenant_id="tenant-demo",
                deadline=time.monotonic() - 1,
            )
        self.assertEqual(context.exception.code, "query_timeout")


if __name__ == "__main__":
    unittest.main()
