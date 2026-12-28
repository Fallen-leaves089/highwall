"""Tests for the route fallback, the body budget and the log filter."""

from __future__ import annotations

import asyncio
import logging
import unittest
from typing import Any

from fastapi.testclient import TestClient

from highwall_console_api.app import RedactingFilter, create_app, install_redaction_filter
from tests.helpers import FIXTURE_DIR, build_settings, role_headers

CONSOLE_DIST = FIXTURE_DIR.parent.parent / "console" / "dist"


class ApiNamespaceTests(unittest.TestCase):
    """The API namespace never falls back to the application shell."""

    def setUp(self) -> None:
        if not (CONSOLE_DIST / "index.html").is_file():
            self.skipTest("the console bundle is not built")
        self.client: TestClient = TestClient(
            create_app(build_settings(console_dist=CONSOLE_DIST)),
            raise_server_exceptions=False,
        )

    def test_an_unknown_api_route_returns_the_json_error_contract(self) -> None:
        response = self.client.get("/api/v1/does-not-exist")
        self.assertEqual(response.status_code, 404)
        self.assertIn("application/json", response.headers["content-type"])
        payload = response.json()
        self.assertIn("error", payload)
        self.assertEqual(payload["error"]["code"], "not_found")
        self.assertNotIn("<div id=\"root\">", response.text)

    def test_an_unknown_api_route_is_not_served_as_html(self) -> None:
        response = self.client.get("/api/v1/cases/does-not-exist/../../etc/passwd")
        self.assertNotIn("<div id=\"root\">", response.text)

    def test_a_client_route_returns_the_application_shell(self) -> None:
        for route in ("/cases", "/cases/case-2026-0001", "/hunt", "/approvals", "/system"):
            with self.subTest(route=route):
                response = self.client.get(route)
                self.assertEqual(response.status_code, 200)
                self.assertIn("<div id=\"root\">", response.text)

    def test_an_unknown_page_is_not_served_as_html(self) -> None:
        response = self.client.get("/not-a-console-route")
        self.assertEqual(response.status_code, 404)
        self.assertNotIn("<div id=\"root\">", response.text)


class BodyBudgetTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client: TestClient = TestClient(create_app(build_settings()), raise_server_exceptions=False)

    def test_the_read_stops_as_soon_as_the_budget_is_exceeded(self) -> None:
        chunks = [b"a" * 8192 for _ in range(64)]
        consumed = 0

        async def receive() -> dict[str, Any]:
            nonlocal consumed
            if consumed >= len(chunks):
                return {"type": "http.disconnect"}
            chunk = chunks[consumed]
            consumed += 1
            return {"type": "http.request", "body": chunk, "more_body": True}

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
            await self.client.app(scope, receive, send)

        asyncio.run(call())

        statuses = [message["status"] for message in sent if message["type"] == "http.response.start"]
        self.assertEqual(statuses, [413])
        # The service must not drain the whole body. The budget is 64 KiB, so
        # nine 8 KiB chunks are enough to trip it.
        self.assertLessEqual(consumed, 10)
        self.assertLess(consumed, len(chunks))


class LogRedactionTests(unittest.TestCase):
    def test_the_redaction_filter_is_installed_on_the_loggers(self) -> None:
        install_redaction_filter()
        package_logger = logging.getLogger("highwall_console_api")
        self.assertTrue(any(isinstance(item, RedactingFilter) for item in package_logger.filters))
        root = logging.getLogger()
        self.assertTrue(any(isinstance(item, RedactingFilter) for item in root.filters))
        for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
            logger = logging.getLogger(name)
            self.assertTrue(any(isinstance(item, RedactingFilter) for item in logger.filters))

    def test_a_logged_secret_is_scrubbed(self) -> None:
        records: list[str] = []

        class Capture(logging.Handler):
            def emit(self, record: logging.LogRecord) -> None:
                records.append(self.format(record))

        handler = Capture()
        handler.setFormatter(logging.Formatter("%(message)s"))
        handler.addFilter(RedactingFilter())
        logger = logging.getLogger("highwall_console_api.test")
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        try:
            logger.info("calling the store with dsn=postgres://demo:demo@db.example.test:5432/x")
        finally:
            logger.removeHandler(handler)
        self.assertTrue(records)
        self.assertNotIn("demo:demo", records[0])
        self.assertIn("<redacted>", records[0])


class QueryResponseTests(unittest.TestCase):
    """The query endpoint has to answer with data, not with a budget error."""

    def setUp(self) -> None:
        self.client: TestClient = TestClient(create_app(build_settings()), raise_server_exceptions=False)

    def test_a_hunt_returns_events(self) -> None:
        response = self.client.post("/api/v1/query", json={"tenant_id": "tenant-demo", "limit": 10})
        self.assertEqual(response.status_code, 200)
        self.assertGreaterEqual(response.json()["data"]["summary"]["matched"], 1)

    def test_an_export_returns_rows(self) -> None:
        response = self.client.post(
            "/api/v1/query/export",
            json={"tenant_id": "tenant-demo", "max_rows": 10},
            headers=role_headers("analyst"),
        )
        self.assertEqual(response.status_code, 200)
        self.assertGreaterEqual(response.json()["data"]["row_count"], 1)

    def test_a_replay_preview_returns_a_plan(self) -> None:
        response = self.client.post(
            "/api/v1/replays/preview",
            json={"tenant_id": "tenant-demo", "limit": 10},
            headers=role_headers("analyst"),
        )
        self.assertEqual(response.status_code, 200)
        self.assertGreaterEqual(response.json()["data"]["matched"], 1)


if __name__ == "__main__":
    unittest.main()
