"""Case queue, case detail, mutation and timeline tests."""

from __future__ import annotations

import unittest

from fastapi.testclient import TestClient

from tests.helpers import build_client, role_headers


class CaseQueueTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client: TestClient = build_client()

    def test_queue_is_sorted_by_last_update(self) -> None:
        payload = self.client.get("/api/v1/cases").json()
        cases = payload["data"]
        self.assertTrue(cases)
        updated = [case["updated_at"] for case in cases]
        self.assertEqual(updated, sorted(updated, reverse=True))
        self.assertEqual(payload["meta"]["page"], 1)
        self.assertEqual(payload["meta"]["page_size"], 25)
        self.assertEqual(payload["meta"]["total"], len(cases))

    def test_queue_exposes_the_required_columns(self) -> None:
        case = self.client.get("/api/v1/cases").json()["data"][0]
        for field in (
            "case_id",
            "title",
            "severity",
            "status",
            "owner",
            "affected_entity_ids",
            "evidence_count",
            "updated_at",
        ):
            self.assertIn(field, case)

    def test_queue_filters_by_severity_and_status(self) -> None:
        payload = self.client.get("/api/v1/cases", params={"severity": "critical", "status": "open"}).json()
        self.assertGreaterEqual(payload["meta"]["total"], 1)
        for case in payload["data"]:
            self.assertEqual(case["severity"], "critical")
            self.assertEqual(case["status"], "open")

    def test_queue_filters_by_owner(self) -> None:
        payload = self.client.get("/api/v1/cases", params={"owner": "analyst-l1"}).json()
        self.assertGreaterEqual(payload["meta"]["total"], 1)
        for case in payload["data"]:
            self.assertEqual(case["owner"], "analyst-l1")

    def test_owner_me_resolves_to_the_current_identity(self) -> None:
        payload = self.client.get(
            "/api/v1/cases",
            params={"owner": "me"},
            headers=role_headers("analyst"),
        ).json()
        self.assertEqual(payload["meta"]["total"], 0)

    def test_queue_supports_text_search_over_entity_names(self) -> None:
        payload = self.client.get("/api/v1/cases", params={"q": "Public Web Frontend"}).json()
        self.assertGreaterEqual(payload["meta"]["total"], 1)

    def test_queue_supports_text_search_over_case_id(self) -> None:
        payload = self.client.get("/api/v1/cases", params={"q": "case-2026-0006"}).json()
        self.assertEqual(payload["meta"]["total"], 1)
        self.assertEqual(payload["data"][0]["case_id"], "case-2026-0006")

    def test_queue_pagination_is_bounded(self) -> None:
        first = self.client.get("/api/v1/cases", params={"page": 1, "page_size": 5}).json()
        second = self.client.get("/api/v1/cases", params={"page": 2, "page_size": 5}).json()
        self.assertEqual(len(first["data"]), 5)
        self.assertEqual(first["meta"]["total"], second["meta"]["total"])
        first_ids = {case["case_id"] for case in first["data"]}
        second_ids = {case["case_id"] for case in second["data"]}
        self.assertEqual(first_ids & second_ids, set())

    def test_queue_rejects_invalid_filters(self) -> None:
        response = self.client.get("/api/v1/cases", params={"severity": "urgent"})
        self.assertEqual(response.status_code, 422)
        self.assertEqual(response.json()["error"]["code"], "validation_failed")

    def test_queue_rejects_oversized_page(self) -> None:
        response = self.client.get("/api/v1/cases", params={"page_size": 5000})
        self.assertEqual(response.status_code, 422)

    def test_queue_rejects_invalid_pagination(self) -> None:
        response = self.client.get("/api/v1/cases", params={"page": 0})
        self.assertEqual(response.status_code, 422)


class CaseDetailTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client: TestClient = build_client()

    def test_case_detail_returns_summary_and_entities(self) -> None:
        payload = self.client.get("/api/v1/cases/case-2026-0001").json()["data"]
        self.assertEqual(payload["case_id"], "case-2026-0001")
        self.assertTrue(payload["summary"])
        self.assertTrue(payload["advisory"])
        self.assertTrue(payload["affected_entities"])

    def test_case_detail_404(self) -> None:
        response = self.client.get("/api/v1/cases/case-does-not-exist")
        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.json()["error"]["code"], "not_found")

    def test_timeline_is_ordered_and_filterable(self) -> None:
        payload = self.client.get("/api/v1/cases/case-2026-0001/timeline").json()
        events = payload["data"]
        self.assertGreaterEqual(len(events), 5)
        observed = [event["observed_at"] for event in events]
        self.assertEqual(observed, sorted(observed))
        for event in events:
            for field in (
                "observed_at",
                "source_id",
                "title",
                "decision",
                "compatibility_mode",
                "agent",
                "rule_ids",
                "evidence_digest",
            ):
                self.assertIn(field, event)

        filtered = self.client.get(
            "/api/v1/cases/case-2026-0001/timeline",
            params={"event_type": "detection"},
        ).json()
        self.assertTrue(filtered["data"])
        for event in filtered["data"]:
            self.assertEqual(event["event_type"], "detection")

    def test_timeline_404_for_unknown_case(self) -> None:
        response = self.client.get("/api/v1/cases/case-does-not-exist/timeline")
        self.assertEqual(response.status_code, 404)

    def test_timeline_can_be_filtered_by_sensor_role(self) -> None:
        payload = self.client.get(
            "/api/v1/cases/case-2026-0001/timeline",
            params={"source_type": "highwall.edge"},
        ).json()
        self.assertGreaterEqual(payload["meta"]["total"], 1)
        for event in payload["data"]:
            self.assertEqual(event["source_type"], "highwall.edge")

    def test_timeline_page_size_is_bounded(self) -> None:
        response = self.client.get("/api/v1/cases/case-2026-0001/timeline", params={"page_size": 5000})
        self.assertEqual(response.status_code, 422)


class CaseMutationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client: TestClient = build_client()

    def test_viewer_cannot_update_a_case(self) -> None:
        response = self.client.patch(
            "/api/v1/cases/case-2026-0001",
            json={"owner": "analyst-l1"},
            headers=role_headers("viewer"),
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json()["error"]["code"], "forbidden")

    def test_analyst_can_update_owner_and_status(self) -> None:
        response = self.client.patch(
            "/api/v1/cases/case-2026-0001",
            json={"status": "triage", "owner": "analyst-l1"},
            headers=role_headers("analyst"),
        )
        self.assertEqual(response.status_code, 200)
        payload = response.json()["data"]
        self.assertEqual(payload["status"], "triage")
        self.assertEqual(payload["owner"], "analyst-l1")
        self.assertEqual(payload["version"], 2)

        reloaded = self.client.get("/api/v1/cases/case-2026-0001").json()["data"]
        self.assertEqual(reloaded["owner"], "analyst-l1")

    def test_update_writes_an_audit_entry(self) -> None:
        self.client.patch(
            "/api/v1/cases/case-2026-0001",
            json={"owner": "responder-1"},
            headers=role_headers("analyst"),
        )
        audit = self.client.get(
            "/api/v1/audit",
            params={"scope": "case", "object_id": "case-2026-0001"},
            headers=role_headers("admin"),
        ).json()
        self.assertGreaterEqual(audit["meta"]["total"], 1)
        entry = audit["data"][0]
        self.assertEqual(entry["action"], "case.updated")
        self.assertEqual(entry["actor"], "demo-analyst")
        self.assertIn("owner=", entry["old_summary"])

    def test_update_rejects_a_stale_version(self) -> None:
        response = self.client.patch(
            "/api/v1/cases/case-2026-0001",
            json={"owner": "analyst-l1", "version": 99},
            headers=role_headers("analyst"),
        )
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()["error"]["code"], "version_conflict")

    def test_update_requires_at_least_one_field(self) -> None:
        response = self.client.patch(
            "/api/v1/cases/case-2026-0001",
            json={},
            headers=role_headers("analyst"),
        )
        self.assertEqual(response.status_code, 422)

    def test_update_rejects_unknown_fields(self) -> None:
        response = self.client.patch(
            "/api/v1/cases/case-2026-0001",
            json={"severity": "critical"},
            headers=role_headers("analyst"),
        )
        self.assertEqual(response.status_code, 422)


if __name__ == "__main__":
    unittest.main()
