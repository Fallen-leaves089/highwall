"""Command-line backup adapter configuration tests."""

from __future__ import annotations

import os
import unittest
from unittest.mock import patch

from highwall_console_api.__main__ import _clickhouse_sink_from_env


class ClickHouseBackupCliTests(unittest.TestCase):
    def test_backup_cli_honors_explicit_insecure_http_override(self) -> None:
        environment = {
            "WORKBENCH_CLICKHOUSE_URL": "http://clickhouse:8123",
            "WORKBENCH_CLICKHOUSE_DATABASE": "highwall",
            "WORKBENCH_CLICKHOUSE_USER": "highwall",
            "WORKBENCH_CLICKHOUSE_PASSWORD": "lab-only",
            "WORKBENCH_CLICKHOUSE_ALLOW_INSECURE_HTTP": "true",
        }
        with patch.dict(os.environ, environment, clear=True):
            sink = _clickhouse_sink_from_env()

        self.assertEqual(sink.config.endpoint_scheme, "http")
        self.assertTrue(sink.config.allow_insecure_http)

    def test_backup_cli_keeps_secure_default(self) -> None:
        environment = {
            "WORKBENCH_CLICKHOUSE_URL": "http://clickhouse:8123",
        }
        with patch.dict(os.environ, environment, clear=True):
            with self.assertRaisesRegex(ValueError, "HTTPS"):
                _clickhouse_sink_from_env()


if __name__ == "__main__":
    unittest.main()
