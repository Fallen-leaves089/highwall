"""Prometheus metrics endpoint tests."""

from __future__ import annotations

import re
import unittest

from highwall_console_api.metrics import record_query_rejection
from tests.helpers import build_client


def metric_value(text: str, name: str, labels: str = "") -> float:
    suffix = labels
    match = re.search(
        rf"^{re.escape(name)}{re.escape(suffix)}\s+([0-9.]+)$",
        text,
        flags=re.MULTILINE,
    )
    if match is None:
        raise AssertionError(f"metric not found: {name}{suffix}")
    return float(match.group(1))


class MetricsTests(unittest.TestCase):
    def test_metrics_endpoint_is_plain_text_and_unauthenticated(self) -> None:
        client = build_client()

        response = client.get("/metrics")

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.headers["content-type"].startswith("text/plain"))
        self.assertIn("highwall_console_http_requests_total", response.text)
        self.assertIn("highwall_console_query_capacity_limit 8", response.text)
        self.assertIn("highwall_console_process_uptime_seconds", response.text)

    def test_completed_requests_and_errors_are_counted(self) -> None:
        client = build_client()
        before = metric_value(client.get("/metrics").text, "highwall_console_http_requests_total")
        errors_before = metric_value(
            client.get("/metrics").text,
            "highwall_console_http_request_errors_total",
        )

        client.get("/api/v1/session")
        client.get("/api/v1/does-not-exist")
        after_payload = client.get("/metrics").text

        self.assertGreater(
            metric_value(after_payload, "highwall_console_http_requests_total"),
            before + 1,
        )
        self.assertGreater(
            metric_value(after_payload, "highwall_console_http_request_errors_total"),
            errors_before,
        )
        self.assertIn('le="+Inf"', after_payload)

    def test_query_rejections_are_counted_by_reason(self) -> None:
        client = build_client()
        selector = '{reason="timeout"}'
        before = metric_value(
            client.get("/metrics").text,
            "highwall_console_query_rejections_total",
            selector,
        )

        record_query_rejection("timeout")
        after = metric_value(
            client.get("/metrics").text,
            "highwall_console_query_rejections_total",
            selector,
        )

        self.assertEqual(after, before + 1)

    def test_metrics_endpoint_is_not_part_of_openapi_contract(self) -> None:
        client = build_client()

        self.assertNotIn("/metrics", client.app.openapi()["paths"])


if __name__ == "__main__":
    unittest.main()
