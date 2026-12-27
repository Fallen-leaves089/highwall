from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from highwall.audit import AuditLogger, AuditRecord
from highwall.config import parse_config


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


if __name__ == "__main__":
    unittest.main()
