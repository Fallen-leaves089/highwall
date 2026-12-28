"""Test the single page application fallback of the static console mount."""

from __future__ import annotations

import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from highwall_console_api.app import create_app
from tests.helpers import build_settings, role_headers

CONSOLE_DIST = Path(__file__).resolve().parent.parent.parent / "console" / "dist"


class ConsoleFallbackTests(unittest.TestCase):
    def setUp(self) -> None:
        if not (CONSOLE_DIST / "index.html").is_file():
            self.skipTest("the console bundle is not built")
        self.client: TestClient = TestClient(
            create_app(build_settings(console_dist=CONSOLE_DIST)),
            raise_server_exceptions=False,
        )

    def test_client_routes_return_the_application_shell(self) -> None:
        for route in ("/", "/cases", "/cases/case-2026-0001", "/hunt", "/approvals", "/system"):
            with self.subTest(route=route):
                response = self.client.get(route)
                self.assertEqual(response.status_code, 200)
                self.assertIn("<div id=\"root\">", response.text)

    def test_missing_static_files_still_return_404(self) -> None:
        response = self.client.get("/assets/does-not-exist.js")
        self.assertEqual(response.status_code, 404)

    def test_api_routes_are_not_shadowed(self) -> None:
        response = self.client.get("/api/v1/health", headers=role_headers("analyst"))
        self.assertEqual(response.status_code, 200)
        self.assertIn("components", response.json()["data"])


if __name__ == "__main__":
    unittest.main()
