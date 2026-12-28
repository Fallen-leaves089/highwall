"""Audit access control tests."""

from __future__ import annotations

import unittest

from fastapi.testclient import TestClient

from tests.helpers import build_client, role_headers


class AuditTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client: TestClient = build_client()

    def test_audit_requires_the_admin_role(self) -> None:
        for role in ("viewer", "analyst", "responder"):
            with self.subTest(role=role):
                response = self.client.get("/api/v1/audit", headers=role_headers(role))
                self.assertEqual(response.status_code, 403)

    def test_admin_can_read_the_audit_trail(self) -> None:
        response = self.client.get("/api/v1/audit", headers=role_headers("admin"))
        self.assertEqual(response.status_code, 200)
        payload = response.json()
        self.assertIn("data", payload)
        for entry in payload["data"]:
            for field in (
                "audit_id",
                "request_id",
                "actor",
                "role",
                "action",
                "scope",
                "object_id",
                "old_summary",
                "new_summary",
                "result",
                "created_at",
            ):
                self.assertIn(field, entry)

    def test_denied_requests_are_audited(self) -> None:
        self.client.get("/api/v1/audit", headers=role_headers("viewer"))
        payload = self.client.get("/api/v1/audit", params={"scope": "security"}, headers=role_headers("admin")).json()
        self.assertGreaterEqual(payload["meta"]["total"], 1)
        self.assertEqual(payload["data"][0]["action"], "authorization.denied")
        self.assertEqual(payload["data"][0]["result"], "denied")


if __name__ == "__main__":
    unittest.main()
