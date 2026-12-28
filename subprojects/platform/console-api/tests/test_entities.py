"""Entity summary, neighbour and related case tests."""

from __future__ import annotations

import unittest

from fastapi.testclient import TestClient

from tests.helpers import build_client


class EntityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client: TestClient = build_client()

    def test_entity_exposes_identity_aliases_and_attributes(self) -> None:
        payload = self.client.get("/api/v1/entities/user-service-acct").json()["data"]
        self.assertEqual(payload["entity_id"], "user-service-acct")
        self.assertEqual(payload["entity_type"], "user")
        self.assertTrue(payload["display_name"])
        self.assertTrue(payload["aliases"])
        self.assertTrue(payload["attributes"])
        self.assertTrue(payload["first_seen"])
        self.assertTrue(payload["last_seen"])
        self.assertEqual(payload["source_id"], "idp-sim")

    def test_entity_not_found(self) -> None:
        response = self.client.get("/api/v1/entities/entity-does-not-exist")
        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.json()["error"]["code"], "not_found")

    def test_same_name_entities_are_not_merged(self) -> None:
        first = self.client.get("/api/v1/entities/user-analyst-l1").json()["data"]
        second = self.client.get("/api/v1/entities/user-analyst-l2").json()["data"]
        self.assertNotEqual(first["entity_id"], second["entity_id"])
        self.assertNotEqual(first["display_name"], second["display_name"])
        self.assertTrue(first["entity_id"])
        self.assertTrue(first["source_id"])

    def test_neighbors_expose_relation_direction_and_confidence(self) -> None:
        payload = self.client.get("/api/v1/entities/device-lt-4412/neighbors").json()
        self.assertGreaterEqual(payload["meta"]["total"], 2)
        for neighbor in payload["data"]:
            self.assertIn(neighbor["direction"], {"inbound", "outbound"})
            self.assertTrue(neighbor["relation"])
            self.assertGreaterEqual(neighbor["confidence"], 0.0)
            self.assertLessEqual(neighbor["confidence"], 1.0)
            self.assertTrue(neighbor["last_seen"])
            self.assertIn("entity_id", neighbor["entity"])

    def test_neighbors_can_be_filtered_by_relation(self) -> None:
        payload = self.client.get(
            "/api/v1/entities/device-lt-4412/neighbors",
            params={"relation": "communicated_with"},
        ).json()
        self.assertGreaterEqual(payload["meta"]["total"], 1)
        for neighbor in payload["data"]:
            self.assertEqual(neighbor["relation"], "communicated_with")

    def test_neighbors_limit_is_bounded(self) -> None:
        response = self.client.get("/api/v1/entities/device-lt-4412/neighbors", params={"limit": 5000})
        self.assertEqual(response.status_code, 422)
        self.assertEqual(response.json()["error"]["code"], "validation_failed")

    def test_neighbors_404_for_unknown_entity(self) -> None:
        response = self.client.get("/api/v1/entities/entity-does-not-exist/neighbors")
        self.assertEqual(response.status_code, 404)

    def test_entity_cases_are_listed(self) -> None:
        payload = self.client.get("/api/v1/entities/asset-web-public/cases").json()
        self.assertGreaterEqual(payload["meta"]["total"], 1)
        for case in payload["data"]:
            self.assertIn("asset-web-public", case["affected_entity_ids"])

    def test_entity_cases_404_for_unknown_entity(self) -> None:
        response = self.client.get("/api/v1/entities/entity-does-not-exist/cases")
        self.assertEqual(response.status_code, 404)


if __name__ == "__main__":
    unittest.main()
