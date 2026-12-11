"""Hardening tests for the review findings.

The cases cover the tenant scope, the request body budget, the live mode
fail-fast behaviour, the replay executor gate, the approval audit trail and
the query deadline.
"""

from __future__ import annotations

import time
import unittest
from typing import Any

from fastapi.testclient import TestClient

from highwall_console_api.app import create_app
from highwall_console_api.config import Settings, SettingsError
from highwall_console_api.models import TimelineEvent
from highwall_console_api.services import ReplayExecution
from tests.helpers import FIXTURE_DIR, build_settings, role_headers


class SlowRepository:
    """Repository stub whose query blocks past the time budget."""

    def __init__(self, delay: float) -> None:
        self._delay = delay

    def query_events(self, **kwargs: Any) -> list[TimelineEvent]:
        time.sleep(self._delay)
        return []


class FakeExecutor:
    """Replay executor that reports what it actually replayed."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    def execute(self, events: list[TimelineEvent], *, plan_sha256: str) -> ReplayExecution:
        self.calls.append(plan_sha256)
        return ReplayExecution(matched=len(events), replayed=len(events), duplicates=0)


def build_client(**overrides: Any) -> TestClient:
    return TestClient(create_app(build_settings(**overrides)), raise_server_exceptions=False)


class LiveModeTests(unittest.TestCase):
    def test_live_mode_requires_an_identity_header(self) -> None:
        with self.assertRaises(SettingsError):
            Settings.from_env({"WORKBENCH_MODE": "live"})

    def test_live_mode_refuses_to_claim_the_replay_feature(self) -> None:
        with self.assertRaises(SettingsError):
            Settings.from_env(
                {
                    "WORKBENCH_MODE": "live",
                    "WORKBENCH_TRUSTED_IDENTITY_HEADER": "x-forwarded-user",
                    "WORKBENCH_CLICKHOUSE_URL": "http://127.0.0.1:8123",
                    "WORKBENCH_POSTGRES_DSN": "postgresql://highwall@127.0.0.1/highwall",
                    "WORKBENCH_REPLAY_ENABLED": "true",
                }
            )

    def test_live_mode_never_serves_fixture_data(self) -> None:
        client = TestClient(
            create_app(
                Settings(
                    mode="live",
                    host="127.0.0.1",
                    port=18093,
                    fixture_dir=FIXTURE_DIR,
                    replay_enabled=False,
                    console_dist=None,
                    trusted_identity_header="x-forwarded-user",
                    trusted_tenant_header="x-forwarded-tenant",
                    allowed_origins=(),
                )
            ),
            raise_server_exceptions=False,
        )
        headers = {
            "x-forwarded-user": "operator@example.test",
            "x-forwarded-role": "analyst",
            "x-forwarded-tenant": "tenant-demo",
        }
        response = client.get("/api/v1/cases", headers=headers)
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json()["error"]["code"], "live_store_unavailable")
        self.assertNotIn("case-2026-0001", response.text)

    def test_live_mode_does_not_read_the_fixture_directory(self) -> None:
        settings = Settings(
            mode="live",
            fixture_dir=FIXTURE_DIR / "does-not-exist",
            trusted_identity_header="x-forwarded-user",
            trusted_tenant_header="x-forwarded-tenant",
            allowed_origins=(),
        )
        self.assertEqual(settings.mode, "live")
        client = TestClient(create_app(settings), raise_server_exceptions=False)
        response = client.get(
            "/api/v1/health",
            headers={
                "x-forwarded-user": "operator@example.test",
                "x-forwarded-role": "analyst",
                "x-forwarded-tenant": "tenant-demo",
            },
        )
        self.assertEqual(response.status_code, 200)
        payload = response.json()["data"]
        statuses = {item["component_id"]: item["status"] for item in payload["components"]}
        self.assertEqual(statuses["clickhouse"], "broken")
        self.assertEqual(statuses["postgresql"], "broken")


class RequestBudgetTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client = build_client()

    def test_declared_body_over_the_budget_is_rejected(self) -> None:
        response = self.client.post(
            "/api/v1/query",
            content=b'{"tenant_id": "' + b"a" * 200000 + b'"}',
            headers={"content-type": "application/json"},
        )
        self.assertEqual(response.status_code, 413)
        self.assertEqual(response.json()["error"]["code"], "payload_too_large")

    def test_chunked_body_over_the_budget_is_rejected(self) -> None:
        payload = b'{"tenant_id": "' + b"a" * 200000 + b'"}'
        chunks = [payload[index : index + 8192] for index in range(0, len(payload), 8192)]

        def receive() -> dict[str, Any]:
            if chunks:
                chunk = chunks.pop(0)
                return {"type": "http.request", "body": chunk, "more_body": bool(chunks)}
            return {"type": "http.request", "body": b"", "more_body": False}

        async def receive_message() -> dict[str, Any]:
            return receive()

        sent: list[dict[str, Any]] = []

        async def send(message: dict[str, Any]) -> None:
            sent.append(message)

        async def call() -> None:
            scope = {
                "type": "http",
                "method": "POST",
                "path": "/api/v1/query",
                "headers": [(b"content-type", b"application/json")],
                "query_string": b"",
            }
            await self.client.app(scope, receive_message, send)

        import asyncio

        asyncio.run(call())
        statuses = [message["status"] for message in sent if message["type"] == "http.response.start"]
        self.assertEqual(statuses, [413])
        body = b"".join(message.get("body", b"") for message in sent if message["type"] == "http.response.body")
        self.assertIn(b"payload_too_large", body)


class QueryDeadlineTests(unittest.TestCase):
    def test_a_blocking_query_returns_within_the_budget(self) -> None:
        client = build_client()
        client.app.state.repository = SlowRepository(delay=2.0)
        client.app.state.settings = build_settings(
            limits=build_settings().limits.__class__(query_timeout_ms=250)
        )

        started = time.monotonic()
        response = client.post("/api/v1/query", json={"tenant_id": "tenant-demo", "limit": 10})
        elapsed = time.monotonic() - started

        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json()["error"]["code"], "query_timeout")
        self.assertLess(elapsed, 1.5)


class ReplayExecutorTests(unittest.TestCase):
    def test_real_replay_is_refused_without_an_executor(self) -> None:
        client = build_client()
        response = client.post(
            "/api/v1/replays",
            json={"tenant_id": "tenant-demo", "dry_run": False, "limit": 10, "confirmation": "sha256:x"},
            headers=role_headers("responder"),
        )
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()["error"]["code"], "replay_executor_unavailable")

        audit = client.get("/api/v1/audit", params={"scope": "replay"}, headers=role_headers("admin")).json()
        self.assertGreaterEqual(audit["meta"]["total"], 1)
        self.assertEqual(audit["data"][0]["action"], "replay.refused")
        self.assertEqual(audit["data"][0]["result"], "denied")

    def test_real_replay_reports_success_only_when_the_executor_ran(self) -> None:
        client = build_client()
        executor = FakeExecutor()
        client.app.state.replay_executor = executor

        preview = client.post(
            "/api/v1/replays/preview",
            json={"tenant_id": "tenant-demo", "limit": 50},
            headers=role_headers("responder"),
        ).json()["data"]
        plan_hash = preview["plan_sha256"]

        response = client.post(
            "/api/v1/replays",
            json={
                "tenant_id": "tenant-demo",
                "dry_run": False,
                "limit": 50,
                "confirmation": plan_hash,
            },
            headers=role_headers("responder"),
        )
        self.assertEqual(response.status_code, 200)
        payload = response.json()["data"]
        self.assertFalse(payload["dry_run"])
        self.assertGreater(payload["replayed"], 0)
        self.assertEqual(executor.calls, [plan_hash])

        audit = client.get("/api/v1/audit", params={"scope": "replay"}, headers=role_headers("admin")).json()
        actions = {entry["action"] for entry in audit["data"]}
        self.assertIn("replay.executed", actions)

    def test_real_replay_requires_the_plan_hash_when_an_executor_exists(self) -> None:
        client = build_client()
        client.app.state.replay_executor = FakeExecutor()
        response = client.post(
            "/api/v1/replays",
            json={"tenant_id": "tenant-demo", "dry_run": False, "limit": 50, "confirmation": "sha256:bad"},
            headers=role_headers("responder"),
        )
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()["error"]["code"], "plan_hash_mismatch")


class TenantScopeTests(unittest.TestCase):
    def test_a_case_outside_the_scope_is_refused(self) -> None:
        client = build_client(demo_tenant="tenant-other")
        response = client.get("/api/v1/cases/case-2026-0001")
        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.json()["error"]["code"], "not_found")

    def test_the_case_queue_is_scoped_to_the_tenant(self) -> None:
        client = build_client(demo_tenant="tenant-other")
        response = client.get("/api/v1/cases")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["meta"]["total"], 0)

    def test_a_hunt_outside_the_scope_is_refused(self) -> None:
        client = build_client(demo_tenant="tenant-other")
        response = client.post("/api/v1/query", json={"tenant_id": "tenant-demo", "limit": 10})
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json()["error"]["code"], "tenant_not_allowed")

    def test_an_approval_outside_the_scope_is_refused(self) -> None:
        client = build_client(demo_tenant="tenant-other")
        response = client.get("/api/v1/approvals/apr-2026-0041")
        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.json()["error"]["code"], "not_found")

    def test_the_scope_is_reported_in_the_session(self) -> None:
        client = build_client()
        payload = client.get("/api/v1/session").json()["data"]
        self.assertEqual(payload["tenants"], ["tenant-demo"])


class CorsTests(unittest.TestCase):
    def test_an_allowed_origin_is_allowed(self) -> None:
        client = build_client(allowed_origins=("https://console.example.test",))
        response = client.get("/api/v1/session", headers={"origin": "https://console.example.test"})
        self.assertEqual(response.headers.get("access-control-allow-origin"), "https://console.example.test")

    def test_an_unknown_origin_is_not_allowed(self) -> None:
        client = build_client(allowed_origins=("https://console.example.test",))
        response = client.get("/api/v1/session", headers={"origin": "https://evil.example.test"})
        self.assertIsNone(response.headers.get("access-control-allow-origin"))

    def test_no_cors_headers_without_a_configured_origin(self) -> None:
        client = build_client()
        response = client.get("/api/v1/session", headers={"origin": "https://console.example.test"})
        self.assertIsNone(response.headers.get("access-control-allow-origin"))


class LiveAuditTests(unittest.TestCase):
    def test_the_audit_actor_ignores_the_forgeable_subject_header(self) -> None:
        client = TestClient(
            create_app(
                Settings(
                    mode="live",
                    host="127.0.0.1",
                    port=18093,
                    fixture_dir=FIXTURE_DIR,
                    replay_enabled=False,
                    console_dist=None,
                    trusted_identity_header="x-forwarded-user",
                    trusted_tenant_header="x-forwarded-tenant",
                    allowed_origins=(),
                )
            ),
            raise_server_exceptions=False,
        )
        response = client.get(
            "/api/v1/audit",
            headers={
                "x-workbench-subject": "forged-operator",
                "x-forwarded-user": "operator@example.test",
                "x-forwarded-role": "viewer",
                "x-forwarded-tenant": "tenant-demo",
            },
        )
        self.assertEqual(response.status_code, 403)

        audit = client.app.state.audit.list(scope="security")
        self.assertTrue(audit)
        for entry in audit:
            self.assertNotEqual(entry.actor, "forged-operator")
            self.assertEqual(entry.actor, "operator@example.test")


if __name__ == "__main__":
    unittest.main()
