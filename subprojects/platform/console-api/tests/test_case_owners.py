"""Tests for the owner filter facet."""

from __future__ import annotations

import unittest

from fastapi.testclient import TestClient

from highwall_console_api.app import create_app
from tests.helpers import build_settings, role_headers


class CaseOwnerFacetTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client: TestClient = TestClient(create_app(build_settings()), raise_server_exceptions=False)

    def test_the_owner_facet_lists_the_known_owners(self) -> None:
        response = self.client.get("/api/v1/cases/owners", headers=role_headers("analyst"))
        self.assertEqual(response.status_code, 200)
        owners = response.json()["data"]["owners"]
        self.assertIn("analyst-l1", owners)
        self.assertIn("unassigned", owners)
        self.assertEqual(owners, sorted(owners))

    def test_the_owner_facet_is_not_captured_by_the_case_route(self) -> None:
        response = self.client.get("/api/v1/cases/owners", headers=role_headers("analyst"))
        self.assertNotIn("case_id", response.json()["data"])

    def test_the_owner_facet_respects_the_tenant_scope(self) -> None:
        client = TestClient(
            create_app(build_settings(demo_tenant="tenant-other")),
            raise_server_exceptions=False,
        )
        response = client.get("/api/v1/cases/owners", headers=role_headers("analyst"))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["data"]["owners"], [])

    def test_the_owner_filter_still_selects_cases(self) -> None:
        response = self.client.get(
            "/api/v1/cases",
            params={"owner": "analyst-l1"},
            headers=role_headers("analyst"),
        )
        self.assertEqual(response.status_code, 200)
        payload = response.json()
        self.assertGreaterEqual(payload["meta"]["total"], 1)
        for case in payload["data"]:
            self.assertEqual(case["owner"], "analyst-l1")


if __name__ == "__main__":
    unittest.main()
