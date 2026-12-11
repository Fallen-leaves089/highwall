"""Health and session endpoint tests."""

from __future__ import annotations

import unittest

from fastapi.testclient import TestClient

from tests.helpers import build_client, role_headers


class HealthTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client: TestClient = build_client()

    def test_health_reports_every_component(self) -> None:
        response = self.client.get("/api/v1/health")
        self.assertEqual(response.status_code, 200)
        payload = response.json()
        self.assertIn("data", payload)
        self.assertIn("meta", payload)
        self.assertEqual(payload["meta"]["request_id"], response.headers["x-request-id"])
        components = payload["data"]["components"]
        identifiers = {component["component_id"] for component in components}
        self.assertTrue({"edge-main", "collector-gateway", "event-bus", "telemetry-store", "entity-store", "console-api"} <= identifiers)
        for component in components:
            self.assertIn(
                component["status"],
                {"healthy", "degraded", "stale", "broken", "disabled"},
            )
            self.assertIn("last_success_at", component)
            self.assertIn("latency_ms", component)
            self.assertIn("error_count", component)
            self.assertIn("backlog", component)

    def test_health_reports_degraded_and_stale_sources(self) -> None:
        payload = self.client.get("/api/v1/health").json()
        summary = payload["data"]["summary"]
        self.assertGreaterEqual(summary.get("degraded", 0), 1)
        self.assertGreaterEqual(summary.get("stale", 0), 1)

    def test_health_config_summary_hides_credentials(self) -> None:
        payload = self.client.get("/api/v1/health").json()
        serialized = str(payload)
        self.assertNotIn("postgres://", serialized)
        self.assertNotIn("password=", serialized)
        for component in payload["data"]["components"]:
            for value in component["config_summary"].values():
                if isinstance(value, str):
                    self.assertNotIn("://", value)

    def test_health_failure_returns_error_envelope(self) -> None:
        def broken() -> list[object]:
            raise RuntimeError("dependency is unavailable")

        app = self.client.app
        app.state.repository.health_components = broken  # type: ignore[method-assign]
        response = self.client.get("/api/v1/health")
        self.assertEqual(response.status_code, 500)
        payload = response.json()
        self.assertEqual(payload["error"]["code"], "internal_error")
        self.assertNotIn("Traceback", str(payload))
        self.assertNotIn("dependency is unavailable", str(payload))

    def test_session_reports_mode_and_role(self) -> None:
        response = self.client.get("/api/v1/session", headers=role_headers("analyst"))
        self.assertEqual(response.status_code, 200)
        payload = response.json()["data"]
        self.assertEqual(payload["mode"], "demo")
        self.assertTrue(payload["demo"])
        self.assertEqual(payload["role"], "analyst")
        self.assertEqual(payload["limits"]["max_query_limit"], 1000)

    def test_session_rejects_unknown_demo_role(self) -> None:
        response = self.client.get("/api/v1/session", headers=role_headers("superuser"))
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json()["error"]["code"], "invalid_role")


if __name__ == "__main__":
    unittest.main()
