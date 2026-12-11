"""Contract tests for the live telemetry/entity repository seam."""

from __future__ import annotations

import time
import unittest
from dataclasses import dataclass
from typing import Any

from highwall_console_api.errors import DependencyFailure
from highwall_console_api.repositories.live import LiveEventQuery, LiveWorkbenchRepository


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
