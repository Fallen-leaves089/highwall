"""Hunt query, export, saved query and replay tests."""

from __future__ import annotations

import json
import unittest

from fastapi.testclient import TestClient

from tests.helpers import build_client, role_headers

WIDE_WINDOW = {
    "tenant_id": "tenant-demo",
    "start_time": "2026-01-01T00:00:00.000Z",
    "end_time": "2026-12-09T00:00:00.000Z",
    "limit": 100,
}


class CaptureQueryRepository:
    def __init__(self) -> None:
        self.calls: list[dict[str, object]] = []

    def query_events(self, **kwargs: object) -> list[object]:
        self.calls.append(kwargs)
        return []


class HuntTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client: TestClient = build_client()

    def test_query_returns_normalized_events(self) -> None:
        response = self.client.post(
            "/api/v1/query",
            json={"tenant_id": "tenant-demo", "source_id": "edge-main", "limit": 100},
        )
        self.assertEqual(response.status_code, 200)
        payload = response.json()["data"]
        self.assertGreaterEqual(payload["summary"]["matched"], 1)
        event = payload["events"][0]
        for field in (
            "observed_at",
            "event_class",
            "source_id",
            "entity_ids",
            "decision",
            "compatibility_mode",
            "agent",
            "event_id",
        ):
            self.assertIn(field, event)

    def test_query_filters_by_time_source_and_entity(self) -> None:
        payload = self.client.post(
            "/api/v1/query",
            json={
                "tenant_id": "tenant-demo",
                "source_id": "idp-sim",
                "entity_id": "user-service-acct",
                "start_time": "2026-12-08T00:00:00.000Z",
                "end_time": "2026-12-09T23:00:00.000Z",
                "limit": 100,
            },
        ).json()["data"]
        self.assertGreaterEqual(payload["summary"]["matched"], 1)
        for event in payload["events"]:
            self.assertEqual(event["source_id"], "idp-sim")
            self.assertIn("user-service-acct", event["entity_ids"])

    def test_query_supports_keyword_search(self) -> None:
        payload = self.client.post(
            "/api/v1/query",
            json={"tenant_id": "tenant-demo", "keyword": "injection", "limit": 50},
        ).json()["data"]
        self.assertGreaterEqual(payload["summary"]["matched"], 1)

    def test_query_forwards_typed_mode_and_agent_filters(self) -> None:
        repository = CaptureQueryRepository()
        self.client.app.state.repository = repository
        response = self.client.post(
            "/api/v1/query",
            json={
                "tenant_id": "tenant-demo",
                "compatibility_mode": "business_compatible",
                "agent_id": "analysis-agent",
                "tool_id": "http/send",
                "agent_decision": "require_approval",
                "limit": 25,
            },
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(repository.calls), 1)
        call = repository.calls[0]
        self.assertEqual(call["compatibility_mode"], "business_compatible")
        self.assertEqual(call["agent_id"], "analysis-agent")
        self.assertEqual(call["tool_id"], "http/send")
        self.assertEqual(call["agent_decision"], "require_approval")
        self.assertEqual(call["limit"], 25)

    def test_query_rejects_unknown_mode_or_agent_decision(self) -> None:
        response = self.client.post(
            "/api/v1/query",
            json={
                "tenant_id": "tenant-demo",
                "compatibility_mode": "permissive",
                "agent_decision": "blocked",
            },
        )
        self.assertEqual(response.status_code, 422)
        response = self.client.post(
            "/api/v1/query",
            json={
                "tenant_id": "tenant-demo",
                "agent_id": "contains whitespace",
                "tool_id": "http\nsend",
            },
        )
        self.assertEqual(response.status_code, 422)

    def test_query_contains_blocked_and_allowed_events(self) -> None:
        payload = self.client.post(
            "/api/v1/query",
            json={"tenant_id": "tenant-demo", "limit": 100},
        ).json()["data"]
        decisions = {event["decision"] for event in payload["events"]}
        self.assertIn("blocked", decisions)
        self.assertIn("allowed", decisions)

    def test_query_rejects_raw_sql_fields(self) -> None:
        response = self.client.post(
            "/api/v1/query",
            json={"tenant_id": "tenant-demo", "sql": "DROP TABLE events"},
        )
        self.assertEqual(response.status_code, 422)
        self.assertEqual(response.json()["error"]["code"], "validation_failed")

    def test_query_treats_sql_keywords_as_literal_text(self) -> None:
        response = self.client.post(
            "/api/v1/query",
            json={"tenant_id": "tenant-demo", "keyword": "DROP TABLE events; --", "limit": 10},
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["data"]["summary"]["matched"], 0)

    def test_query_limit_is_bounded(self) -> None:
        response = self.client.post("/api/v1/query", json={"tenant_id": "tenant-demo", "limit": 5000})
        self.assertEqual(response.status_code, 422)

    def test_query_rejects_a_wide_window_for_analysts(self) -> None:
        response = self.client.post(
            "/api/v1/query",
            json=WIDE_WINDOW,
            headers=role_headers("analyst"),
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["error"]["code"], "query_window_too_wide")

    def test_query_window_requires_admin_confirmation(self) -> None:
        response = self.client.post(
            "/api/v1/query",
            json=WIDE_WINDOW,
            headers=role_headers("admin"),
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["error"]["code"], "wide_window_confirmation_required")

    def test_admin_can_run_a_confirmed_wide_window(self) -> None:
        payload = dict(WIDE_WINDOW)
        payload["confirm_wide_window"] = True
        response = self.client.post(
            "/api/v1/query",
            json=payload,
            headers=role_headers("admin"),
        )
        self.assertEqual(response.status_code, 200)

    def test_query_rejects_an_inverted_window(self) -> None:
        response = self.client.post(
            "/api/v1/query",
            json={
                "tenant_id": "tenant-demo",
                "start_time": "2026-12-09T00:00:00.000Z",
                "end_time": "2026-12-01T00:00:00.000Z",
            },
        )
        self.assertEqual(response.status_code, 400)

    def test_export_requires_the_analyst_role(self) -> None:
        response = self.client.post(
            "/api/v1/query/export",
            json={"tenant_id": "tenant-demo", "max_rows": 10},
            headers=role_headers("viewer"),
        )
        self.assertEqual(response.status_code, 403)

    def test_export_returns_bounded_jsonl(self) -> None:
        response = self.client.post(
            "/api/v1/query/export",
            json={"tenant_id": "tenant-demo", "max_rows": 5},
            headers=role_headers("analyst"),
        )
        self.assertEqual(response.status_code, 200)
        payload = response.json()["data"]
        self.assertLessEqual(payload["row_count"], 5)
        rows = [line for line in payload["content"].splitlines() if line]
        for row in rows:
            record = json.loads(row)
            self.assertIn("event_id", record)

    def test_export_preserves_typed_mode_and_agent_filters(self) -> None:
        repository = CaptureQueryRepository()
        self.client.app.state.repository = repository
        response = self.client.post(
            "/api/v1/query/export",
            json={
                "tenant_id": "tenant-demo",
                "compatibility_mode": "strict",
                "agent_id": "analysis-agent",
                "tool_id": "http/send",
                "agent_decision": "deny",
                "max_rows": 5,
            },
            headers=role_headers("analyst"),
        )

        self.assertEqual(response.status_code, 200)
        call = repository.calls[0]
        self.assertEqual(call["compatibility_mode"], "strict")
        self.assertEqual(call["agent_id"], "analysis-agent")
        self.assertEqual(call["tool_id"], "http/send")
        self.assertEqual(call["agent_decision"], "deny")

    def test_export_is_audited(self) -> None:
        self.client.post(
            "/api/v1/query/export",
            json={"tenant_id": "tenant-demo", "max_rows": 5},
            headers=role_headers("analyst"),
        )
        audit = self.client.get("/api/v1/audit", params={"scope": "query"}, headers=role_headers("admin")).json()
        actions = {entry["action"] for entry in audit["data"]}
        self.assertIn("query.exported", actions)

    def test_saved_query_can_be_created_and_listed(self) -> None:
        response = self.client.post(
            "/api/v1/queries",
            json={"name": "Demo hunt", "parameters": {"tenant_id": "tenant-demo", "limit": 25}},
            headers=role_headers("analyst"),
        )
        self.assertEqual(response.status_code, 200)
        payload = response.json()["data"]
        self.assertEqual(payload["name"], "Demo hunt")
        self.assertEqual(payload["created_by"], "demo-analyst")
        self.assertTrue(payload["created_at"])
        self.assertTrue(payload["updated_at"])

        listed = self.client.get("/api/v1/queries", headers=role_headers("analyst")).json()
        names = {query["name"] for query in listed["data"]}
        self.assertIn("Demo hunt", names)

    def test_saved_query_requires_the_analyst_role(self) -> None:
        response = self.client.post(
            "/api/v1/queries",
            json={"name": "Demo hunt", "parameters": {}},
            headers=role_headers("viewer"),
        )
        self.assertEqual(response.status_code, 403)

    def test_saved_query_drops_unsupported_parameters(self) -> None:
        parameters = {
            "compatibility_mode": "business_compatible",
            "agent_id": "analysis-agent",
            "tool_id": "http/send",
            "agent_decision": "require_approval",
            "sql": "DROP TABLE events",
            "limit": 10,
        }
        response = self.client.post(
            "/api/v1/queries",
            json={"name": "Injected", "parameters": parameters},
            headers=role_headers("analyst"),
        )
        self.assertEqual(response.status_code, 200)
        saved = response.json()["data"]["parameters"]
        self.assertNotIn("sql", saved)
        for key in (
            "compatibility_mode",
            "agent_id",
            "tool_id",
            "agent_decision",
        ):
            self.assertEqual(saved[key], parameters[key])


class ReplayTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client: TestClient = build_client()

    def test_preview_is_read_only_and_reports_the_plan(self) -> None:
        response = self.client.post(
            "/api/v1/replays/preview",
            json={"tenant_id": "tenant-demo", "limit": 50},
            headers=role_headers("analyst"),
        )
        self.assertEqual(response.status_code, 200)
        payload = response.json()["data"]
        self.assertTrue(payload["dry_run"])
        self.assertGreaterEqual(payload["matched"], 1)
        self.assertIn("targets", payload)
        self.assertIn("sources", payload)
        self.assertTrue(payload["plan_sha256"].startswith("sha256:"))

    def test_preview_is_available_to_viewers(self) -> None:
        response = self.client.post(
            "/api/v1/replays/preview",
            json={"tenant_id": "tenant-demo", "limit": 10},
            headers=role_headers("viewer"),
        )
        self.assertEqual(response.status_code, 200)

    def test_preview_is_audited(self) -> None:
        self.client.post(
            "/api/v1/replays/preview",
            json={"tenant_id": "tenant-demo", "limit": 10},
            headers=role_headers("analyst"),
        )
        audit = self.client.get("/api/v1/audit", params={"scope": "replay"}, headers=role_headers("admin")).json()
        self.assertGreaterEqual(audit["meta"]["total"], 1)
        self.assertEqual(audit["data"][0]["action"], "replay.previewed")

    def test_real_replay_is_refused_without_an_executor(self) -> None:
        response = self.client.post(
            "/api/v1/replays",
            json={"tenant_id": "tenant-demo", "dry_run": False, "limit": 10},
            headers=role_headers("responder"),
        )
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()["error"]["code"], "replay_executor_unavailable")

    def test_real_replay_is_refused_for_a_viewer(self) -> None:
        response = self.client.post(
            "/api/v1/replays",
            json={"tenant_id": "tenant-demo", "dry_run": False, "limit": 10},
            headers=role_headers("viewer"),
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json()["error"]["code"], "forbidden")

    def test_real_replay_requires_the_responder_role_when_enabled(self) -> None:
        client = build_client(replay_enabled=True)
        response = client.post(
            "/api/v1/replays",
            json={"tenant_id": "tenant-demo", "dry_run": False, "limit": 10},
            headers=role_headers("analyst"),
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json()["error"]["code"], "forbidden")

    def test_real_replay_requires_the_plan_hash_confirmation(self) -> None:
        client = build_client(replay_enabled=True)
        response = client.post(
            "/api/v1/replays",
            json={"tenant_id": "tenant-demo", "dry_run": False, "limit": 10, "confirmation": "sha256:bad"},
            headers=role_headers("responder"),
        )
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()["error"]["code"], "replay_executor_unavailable")

    def test_real_replay_requires_a_confirmation_value(self) -> None:
        client = build_client(replay_enabled=True)
        response = client.post(
            "/api/v1/replays",
            json={"tenant_id": "tenant-demo", "dry_run": False, "limit": 10},
            headers=role_headers("responder"),
        )
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()["error"]["code"], "replay_executor_unavailable")


if __name__ == "__main__":
    unittest.main()
