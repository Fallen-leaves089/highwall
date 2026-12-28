"""Kubernetes-style liveness and readiness probe tests."""

from __future__ import annotations

import unittest

from fastapi.testclient import TestClient

from highwall_console_api.app import create_app
from highwall_console_api.config import Settings
from highwall_console_api.models import HealthComponent, HealthStatus
from tests.helpers import build_client


class StubHealthRepository:
    def __init__(self, components: list[HealthComponent] | None = None, *, fail: bool = False) -> None:
        self._components = components or []
        self._fail = fail

    def health_components(self) -> list[HealthComponent]:
        if self._fail:
            raise RuntimeError("secret dependency failure")
        return self._components


def component(status: HealthStatus, component_id: str = "postgresql") -> HealthComponent:
    return HealthComponent(
        component_id=component_id,
        name=component_id,
        kind="storage",
        status=status,
    )


class ProbeTests(unittest.TestCase):
    def test_demo_liveness_and_readiness_do_not_depend_on_fixture_health(self) -> None:
        client: TestClient = build_client()

        live = client.get("/healthz/live")
        ready = client.get("/healthz/ready")

        self.assertEqual(live.status_code, 200)
        self.assertEqual(live.json()["status"], "alive")
        self.assertEqual(ready.status_code, 200)
        payload = ready.json()
        self.assertEqual(payload["status"], "ready")
        self.assertEqual(payload["mode"], "demo")
        self.assertEqual(payload["dependencies"], [])

    def test_existing_business_health_contract_is_unchanged(self) -> None:
        client: TestClient = build_client()
        response = client.get("/api/v1/health")

        self.assertEqual(response.status_code, 200)
        self.assertIn("data", response.json())
        self.assertNotIn("/healthz/live", client.app.openapi()["paths"])
        self.assertNotIn("/healthz/ready", client.app.openapi()["paths"])

    def test_live_readiness_accepts_healthy_dependencies(self) -> None:
        repository = StubHealthRepository([component(HealthStatus.healthy)])
        client = self._live_client(repository)

        response = client.get("/healthz/ready")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["status"], "ready")
        self.assertEqual(response.json()["dependencies"][0]["component_id"], "postgresql")

    def test_live_readiness_fails_closed_for_broken_dependencies(self) -> None:
        repository = StubHealthRepository(
            [
                component(HealthStatus.healthy, "control-plane"),
                component(HealthStatus.broken, "clickhouse"),
            ]
        )
        client = self._live_client(repository)

        response = client.get("/healthz/ready")
        payload = response.json()

        self.assertEqual(response.status_code, 503)
        self.assertEqual(payload["status"], "not_ready")
        self.assertEqual(payload["failed_dependencies"], ["clickhouse"])

    def test_live_readiness_hides_dependency_exception_details(self) -> None:
        client = self._live_client(StubHealthRepository(fail=True))

        response = client.get("/healthz/ready")
        payload = response.json()

        self.assertEqual(response.status_code, 503)
        self.assertEqual(payload["reason"], "dependency_health_unavailable")
        self.assertNotIn("secret dependency failure", str(payload))

    def test_live_readiness_requires_reported_dependencies(self) -> None:
        client = self._live_client(StubHealthRepository([]))

        response = client.get("/healthz/ready")

        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json()["reason"], "dependencies_unreported")

    def _live_client(self, repository: StubHealthRepository) -> TestClient:
        settings = Settings(
            mode="live",
            host="127.0.0.1",
            trusted_identity_header="x-live-user",
        )
        app = create_app(settings, repository=repository)
        return TestClient(app, raise_server_exceptions=False)


if __name__ == "__main__":
    unittest.main()
