from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path

from highwall.audit import AuditLogger, AuditRecord
from highwall.config import parse_config
from tests.support import (
    GatewayHarness,
    StubUpstream,
    base_config,
    build_request,
    parse_response,
    send_raw,
)


class BusinessCompatibilityModeTests(unittest.TestCase):
    def test_audit_records_compatibility_mode_for_atp(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = parse_config(
                {
                    "version": 1,
                    "mode": "business_compatible",
                    "upstream": {
                        "scheme": "http",
                        "host": "127.0.0.1",
                        "port": 8080,
                    },
                    "policy": {
                        "allowed_hosts": ["example.test"],
                        "allowed_methods": ["GET", "HEAD"],
                    },
                    "audit": {"path": str(root / "audit.jsonl")},
                },
                root,
            )
            logger = AuditLogger(config.audit, config.mode)
            self.assertTrue(
                logger.write(
                    AuditRecord(
                        event="request_allowed",
                        request_id="abcd1234",
                        method="GET",
                        path="/legacy;jsessionid=dev",
                        status=200,
                        outcome="allowed",
                    )
                )
            )
            event = json.loads((root / "audit.jsonl").read_text("utf-8"))

        self.assertEqual(event["compatibility_mode"], "business_compatible")

    def test_business_mode_keeps_legacy_traffic_visible_to_upstream_and_atp(self) -> None:
        with tempfile.TemporaryDirectory() as directory, StubUpstream() as upstream:
            root = Path(directory)
            config = base_config(
                root,
                upstream.port,
                overrides={
                    "mode": "business_compatible",
                    "policy": {"waf_mode": "detect"},
                },
            )
            with GatewayHarness(config) as gateway:
                legacy = parse_response(
                    send_raw(
                        gateway.port,
                        build_request(path="/admin;jsessionid=abc."),
                    )
                )
                waf_detect = parse_response(
                    send_raw(
                        gateway.port,
                        build_request(path="/ok?q=%27%20OR%201%3D1"),
                    )
                )
            time.sleep(0.05)
            audit = [
                json.loads(line)
                for line in (root / "audit.jsonl")
                .read_text("utf-8")
                .splitlines()
            ]
            paths = [item["path"] for item in upstream.state.snapshot()]

        self.assertEqual(legacy[0], 200)
        self.assertEqual(waf_detect[0], 200)
        self.assertIn("/admin;jsessionid=abc.", paths)
        self.assertIn("/ok?q=%27%20OR%201%3D1", paths)
        self.assertTrue(
            all(item["compatibility_mode"] == "business_compatible" for item in audit)
        )
        self.assertTrue(
            any(item.get("rule_id") == "HW-WAF-SQLI-1001" for item in audit)
        )

    def test_strict_mode_rejects_the_same_legacy_and_waf_traffic_before_upstream(self) -> None:
        with tempfile.TemporaryDirectory() as directory, StubUpstream() as upstream:
            root = Path(directory)
            config = base_config(root, upstream.port)
            with GatewayHarness(config) as gateway:
                legacy = parse_response(
                    send_raw(
                        gateway.port,
                        build_request(path="/admin;jsessionid=abc."),
                    )
                )
                waf = parse_response(
                    send_raw(
                        gateway.port,
                        build_request(path="/ok?q=%27%20OR%201%3D1"),
                    )
                )
            paths = [item["path"] for item in upstream.state.snapshot()]

        self.assertEqual(legacy[0], 400)
        self.assertEqual(waf[0], 403)
        self.assertEqual(paths, [])


if __name__ == "__main__":
    unittest.main()
