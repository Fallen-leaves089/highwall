from __future__ import annotations

import unittest

from highwall_platform.entities import EntityAlias, EntityEdge, EntityRecord, EntityValidationError


class EntityValidationTests(unittest.TestCase):
    def test_valid_entity_and_edge(self) -> None:
        entity = EntityRecord(
            tenant_id="tenant_demo",
            entity_id="asset-1",
            entity_type="asset",
            display_name="Public Web",
            attributes={"criticality": "high"},
            aliases=(EntityAlias("hostname", "web.example.test"),),
            first_seen="2026-12-09T04:00:00Z",
            last_seen="2026-12-09T05:00:00Z",
            source_id="edge-main",
        )
        self.assertEqual(entity.entity_type, "asset")
        edge = EntityEdge(
            tenant_id="tenant_demo",
            src_entity_id="asset-1",
            dst_entity_id="ip-203.0.113.10",
            relation="connects_to",
            first_seen="2026-12-09T04:30:00Z",
            last_seen="2026-12-09T04:40:00Z",
            evidence_event_id="evt_12345678",
        )
        self.assertEqual(edge.relation, "connects_to")

    def test_invalid_entity_values_are_rejected(self) -> None:
        cases = [
            {"tenant_id": "bad tenant"},
            {"entity_type": "Bad Type"},
            {"attributes": {"value": float("nan")}},
            {"aliases": (EntityAlias("hostname", "a"), EntityAlias("hostname", "a"))},
            {"first_seen": "2026-12-09T05:00:00Z", "last_seen": "2026-12-09T04:00:00Z"},
        ]
        base = {
            "tenant_id": "tenant_demo",
            "entity_id": "asset-1",
            "entity_type": "asset",
            "first_seen": "2026-12-09T04:00:00Z",
            "last_seen": "2026-12-09T05:00:00Z",
        }
        for override in cases:
            with self.subTest(override=override):
                value = dict(base)
                value.update(override)
                with self.assertRaises(EntityValidationError):
                    EntityRecord(**value)

    def test_invalid_alias_and_edge_values_are_rejected(self) -> None:
        with self.assertRaises(EntityValidationError):
            EntityAlias("hostname", "")
        with self.assertRaises(EntityValidationError):
            EntityAlias("hostname", "value", confidence=2)
        with self.assertRaises(EntityValidationError):
            EntityEdge(
                tenant_id="tenant_demo",
                src_entity_id="asset-1",
                dst_entity_id="asset-2",
                relation="Bad Relation",
            )


if __name__ == "__main__":
    unittest.main()
