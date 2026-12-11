"""Detection finding and case-draft API tests."""

from __future__ import annotations

import unittest

from fastapi.testclient import TestClient

from tests.helpers import build_client, role_headers


class FakeDetectionRepository:
    available = True

    def __init__(self) -> None:
        self.findings = [
            {
                "finding_id": "finding_test",
                "tenant_id": "tenant-demo",
                "rule_id": "HW-APT-T1595-001",
                "priority": "P0",
                "window_start": "2026-12-10T10:00:00.000Z",
            }
        ]
        self.drafts = [
            {
                "case_draft_id": "case_draft_test",
                "tenant_id": "tenant-demo",
                "title": "Multi-stage activity involving asset-web",
                "summary": "Correlated findings: HW-APT-T1595-001, HW-APT-T1059-001",
                "severity": "critical",
                "finding_ids": ["finding_a", "finding_b"],
                "entity_ids": ["asset-web"],
                "window_start": "2026-12-10T10:00:00.000Z",
                "window_end": "2026-12-10T10:05:00.000Z",
                "status": "draft",
                "created_at": "2026-12-10T10:05:01.000Z",
            }
        ]

    def list_findings(self, *, tenant_ids, status="", rule_id="", limit=100):
        del status, rule_id, limit
        return self.findings if "tenant-demo" in tenant_ids else []

    def list_case_drafts(self, *, tenant_ids, status="", limit=100):
        del status, limit
        return self.drafts if "tenant-demo" in tenant_ids else []

    def get_case_draft(self, draft_id, *, tenant_ids):
        if "tenant-demo" not in tenant_ids:
            return None
        return next((item for item in self.drafts if item["case_draft_id"] == draft_id), None)

    def close(self):
        return None


class DetectionApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client: TestClient = build_client()
        self.detection = FakeDetectionRepository()
        self.client.app.state.detection_repository = self.detection

    def test_findings_are_tenant_scoped(self) -> None:
        response = self.client.get("/api/v1/findings", headers=role_headers("viewer"))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["data"][0]["finding_id"], "finding_test")

    def test_case_drafts_are_tenant_scoped(self) -> None:
        response = self.client.get("/api/v1/case-drafts", headers=role_headers("viewer"))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["data"][0]["case_draft_id"], "case_draft_test")

    def test_analyst_promotes_a_draft_idempotently(self) -> None:
        first = self.client.post(
            "/api/v1/case-drafts/case_draft_test/promote",
            headers=role_headers("analyst"),
        )
        self.assertEqual(first.status_code, 200, first.text)
        payload = first.json()["data"]
        self.assertTrue(payload["created"])
        self.assertEqual(payload["case"]["status"], "triage")
        self.assertEqual(payload["case"]["severity"], "critical")

        second = self.client.post(
            "/api/v1/case-drafts/case_draft_test/promote",
            headers=role_headers("analyst"),
        )
        self.assertEqual(second.status_code, 200, second.text)
        self.assertFalse(second.json()["data"]["created"])
        self.assertEqual(second.json()["data"]["case"]["case_id"], payload["case"]["case_id"])

        audit = self.client.get(
            "/api/v1/audit",
            params={"scope": "case", "object_id": payload["case"]["case_id"]},
            headers=role_headers("admin"),
        ).json()["data"]
        self.assertEqual([item["action"] for item in audit], ["case.created"])

    def test_viewer_cannot_promote(self) -> None:
        response = self.client.post(
            "/api/v1/case-drafts/case_draft_test/promote",
            headers=role_headers("viewer"),
        )
        self.assertEqual(response.status_code, 403)

    def test_unknown_draft_is_not_found(self) -> None:
        response = self.client.post(
            "/api/v1/case-drafts/missing/promote",
            headers=role_headers("analyst"),
        )
        self.assertEqual(response.status_code, 404)

    def test_empty_detection_repository_is_safe(self) -> None:
        client = build_client()
        self.assertEqual(client.get("/api/v1/findings").status_code, 200)
        self.assertEqual(client.get("/api/v1/case-drafts").status_code, 200)


if __name__ == "__main__":
    unittest.main()
