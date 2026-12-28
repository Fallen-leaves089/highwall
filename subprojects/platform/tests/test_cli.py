from __future__ import annotations

import io
import json
import os
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

from highwall_platform.cli import _load_token, _validate_listen_address, main
from highwall_platform.collector import CollectorConfig, CollectorServer
from highwall_platform.detection_store import DetectionStore
from highwall_platform.event import build_event
from highwall_platform.store import EventStore

TOKEN = "collector-token-1234567890"


def _now_timestamp():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _audit_record():
    return {
        "event": "request_blocked",
        "request_id": "abcd1234",
        "client_ip": "203.0.113.10",
        "method": "POST",
        "path": "/admin",
        "status": 403,
        "outcome": "blocked",
        "rule_id": "HW-WAF-001",
        "duration_ms": 12,
        "request_bytes": 128,
        "response_bytes": 64,
        "detail": "policy match",
        "timestamp": "2026-12-07T10:00:00.000Z",
    }


class CliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)

    def test_normalize_check_and_export(self) -> None:
        audit = self.directory / "audit.jsonl"
        audit.write_text(json.dumps(_audit_record()) + "\n", encoding="utf-8")
        events = self.directory / "events.jsonl"
        database = self.directory / "events.sqlite3"
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            self.assertEqual(
                main(
                    [
                        "normalize",
                        "--input",
                        str(audit),
                        "--output",
                        str(events),
                        "--database",
                        str(database),
                        "--tenant-id",
                        "tenant_demo",
                        "--source-id",
                        "edge-main",
                        "--asset-id",
                        "asset_public_web",
                    ]
                ),
                0,
            )
            self.assertEqual(
                main(["check", "--input", str(events), "--json"]),
                0,
            )
            exported = self.directory / "exported.jsonl"
            self.assertEqual(
                main(["export", "--database", str(database), "--output", str(exported)]),
                0,
            )
        self.assertEqual(len(exported.read_text(encoding="utf-8").splitlines()), 1)
        self.assertIn('"events":1', stdout.getvalue())

    def test_normalize_requires_sink(self) -> None:
        audit = self.directory / "audit.jsonl"
        audit.write_text(json.dumps(_audit_record()) + "\n", encoding="utf-8")
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            status = main(
                [
                    "normalize",
                    "--input",
                    str(audit),
                    "--tenant-id",
                    "tenant_demo",
                    "--source-id",
                    "edge-main",
                ]
            )
        self.assertEqual(status, 2)
        self.assertIn("requires --output", stderr.getvalue())

    def test_invalid_audit_reports_line_number(self) -> None:
        audit = self.directory / "audit.jsonl"
        audit.write_text("{bad-json}\n", encoding="utf-8")
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            status = main(
                [
                    "normalize",
                    "--input",
                    str(audit),
                    "--output",
                    str(self.directory / "events.jsonl"),
                    "--tenant-id",
                    "tenant_demo",
                    "--source-id",
                    "edge-main",
                ]
            )
        self.assertEqual(status, 2)
        self.assertIn(":1:", stderr.getvalue())

    def test_output_and_database_must_differ(self) -> None:
        audit = self.directory / "audit.jsonl"
        audit.write_text(json.dumps(_audit_record()) + "\n", encoding="utf-8")
        same_path = self.directory / "events.jsonl"
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            status = main(
                [
                    "normalize",
                    "--input",
                    str(audit),
                    "--output",
                    str(same_path),
                    "--database",
                    str(same_path),
                    "--tenant-id",
                    "tenant_demo",
                    "--source-id",
                    "edge-main",
                ]
            )
        self.assertEqual(status, 2)
        self.assertIn("must be different", stderr.getvalue())

    def test_ship_once_to_collector(self) -> None:
        audit = self.directory / "audit.jsonl"
        audit.write_text(json.dumps(_audit_record()) + "\n", encoding="utf-8")
        store = EventStore(self.directory / "events.sqlite3")
        server = CollectorServer(
            ("127.0.0.1", 0),
            CollectorConfig(source_id="edge-main", tenant_id="tenant_demo", token=TOKEN),
            store,
        )
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def stop() -> None:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)
            store.close()

        self.addCleanup(stop)
        stdout = io.StringIO()
        with patch.dict(os.environ, {"TEST_COLLECTOR_TOKEN": TOKEN}, clear=False):
            with redirect_stdout(stdout):
                status = main(
                    [
                        "ship",
                        "--audit-file",
                        str(audit),
                        "--collector-url",
                        f"http://127.0.0.1:{server.server_address[1]}",
                        "--token-env",
                        "TEST_COLLECTOR_TOKEN",
                        "--state-database",
                        str(self.directory / "state.sqlite3"),
                        "--tenant-id",
                        "tenant_demo",
                        "--source-id",
                        "edge-main",
                        "--asset-id",
                        "asset_public_web",
                        "--start-at",
                        "beginning",
                        "--once",
                    ]
                )
        self.assertEqual(status, 0)
        self.assertIn('"records":1', stdout.getvalue())
        self.assertEqual(store.count(), 1)

    def test_token_and_listen_validation(self) -> None:
        with patch.dict(os.environ, {"TEST_COLLECTOR_TOKEN": "abcdefghijklmnop"}, clear=False):
            self.assertEqual(_load_token("TEST_COLLECTOR_TOKEN"), "abcdefghijklmnop")
        with patch.dict(os.environ, {"TEST_COLLECTOR_TOKEN": ""}, clear=False):
            with self.assertRaisesRegex(ValueError, "empty"):
                _load_token("TEST_COLLECTOR_TOKEN")
        _validate_listen_address("127.0.0.1", allow_remote=False)
        _validate_listen_address("localhost", allow_remote=False)
        with self.assertRaisesRegex(ValueError, "non-loopback"):
            _validate_listen_address("0.0.0.0", allow_remote=False)
        _validate_listen_address("0.0.0.0", allow_remote=True)
        with self.assertRaisesRegex(ValueError, "IP literal"):
            _validate_listen_address("example.test", allow_remote=False)

    def test_detect_persists_findings(self) -> None:
        database = self.directory / "events.sqlite3"
        detection_database = self.directory / "detections.sqlite3"
        with EventStore(database) as store:
            store.put_many(
                [
                    build_event(
                        event_id=f"evt_detect{index:04d}",
                        tenant_id="tenant_demo",
                        source_id="edge-main",
                        source_type="highwall.edge",
                        event_class="policy_decision",
                        observed_at=f"2026-12-10T12:00:{index:02d}.000Z",
                        entities={"asset": "asset_web"},
                        extensions={"highwall": {"status": 404, "path": f"/missing/{index}", "client_ip": "203.0.113.10"}},
                    )
                    for index in range(5)
                ]
            )
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            status = main(
                [
                    "detect",
                    "--database",
                    str(database),
                    "--tenant-id",
                    "tenant_demo",
                    "--detection-database",
                    str(detection_database),
                    "--json",
                ]
            )
        self.assertEqual(status, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["findings"], 1)
        with DetectionStore(detection_database) as store:
            self.assertEqual(len(store.list_findings(tenant_id="tenant_demo")), 1)

    def test_normalize_source_writes_platform_events(self) -> None:
        input_path = self.directory / "idp.jsonl"
        output_path = self.directory / "normalized.jsonl"
        input_path.write_text(
            json.dumps(
                {
                    "source_event_id": "idp-cli-1",
                    "observed_at": "2026-12-10T17:00:00.000Z",
                    "event_type": "authentication",
                    "result": "failed",
                    "subject_id": "user-1",
                    "source_ip": "203.0.113.10",
                }
            )
            + "\n",
            encoding="utf-8",
        )
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            status = main(
                [
                    "normalize-source",
                    "--source-type",
                    "idp",
                    "--input",
                    str(input_path),
                    "--output",
                    str(output_path),
                    "--tenant-id",
                    "tenant_demo",
                    "--source-id",
                    "idp-main",
                ]
            )
        self.assertEqual(status, 0)
        event = json.loads(output_path.read_text(encoding="utf-8").splitlines()[0])
        self.assertEqual(event["source_type"], "idp")
        self.assertEqual(event["entities"]["user"], "user-1")

    def test_connect_source_once_ingests_and_advances_cursor(self) -> None:
        input_path = self.directory / "idp-connect.jsonl"
        input_path.write_text(
            json.dumps(
                {
                    "source_event_id": "idp-connect-1",
                    "observed_at": _now_timestamp(),
                    "event_type": "authentication",
                    "result": "failed",
                    "subject_id": "user-connect",
                    "source_ip": "203.0.113.11",
                }
            )
            + "\n",
            encoding="utf-8",
        )
        database = self.directory / "connect-events.sqlite3"
        state_database = self.directory / "connect-state.sqlite3"
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            status = main(
                [
                    "connect-source",
                    "--source-type",
                    "idp",
                    "--input",
                    str(input_path),
                    "--tenant-id",
                    "tenant_demo",
                    "--source-id",
                    "idp-main",
                    "--database",
                    str(database),
                    "--state-database",
                    str(state_database),
                    "--start-at",
                    "beginning",
                    "--once",
                ]
            )
        self.assertEqual(status, 0)
        self.assertIn('"accepted":1', stdout.getvalue())
        with EventStore(database) as store:
            self.assertEqual(store.count(), 1)
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            status = main(
                [
                    "source-status",
                    "--state-database",
                    str(state_database),
                    "--json",
                    "--summary-only",
                ]
            )
        self.assertEqual(status, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["status"], "healthy")
        self.assertEqual(payload["connectors"][0]["source_accepted_total"], 1)
        self.assertNotIn("source_path", payload["connectors"][0])

        input_path.unlink()
        with redirect_stdout(io.StringIO()):
            status = main(
                [
                    "source-status",
                    "--state-database",
                    str(state_database),
                    "--fail-on-unhealthy",
                ]
            )
        self.assertEqual(status, 1)

    def test_connect_source_can_use_clickhouse_sink(self) -> None:
        source = self.directory / "idp-clickhouse.jsonl"
        source.write_text(
            json.dumps(
                {
                    "source_event_id": "idp-clickhouse-1",
                    "observed_at": _now_timestamp(),
                    "event_type": "authentication",
                    "result": "failed",
                    "subject_id": "user-clickhouse",
                    "source_ip": "203.0.113.13",
                }
            )
            + "\n",
            encoding="utf-8",
        )
        state_database = self.directory / "clickhouse-state.sqlite3"
        sink = MagicMock()
        sink.put_many.return_value = (1, 0)
        with patch.dict(os.environ, {"TEST_CLICKHOUSE_PASSWORD": "test-secret"}, clear=False):
            with patch(
                "highwall_platform.cli.ClickHouseEventSink",
                return_value=sink,
            ) as constructor:
                stdout = io.StringIO()
                with redirect_stdout(stdout):
                    status = main(
                        [
                            "connect-source",
                            "--source-type",
                            "idp",
                            "--input",
                            str(source),
                            "--tenant-id",
                            "tenant_demo",
                            "--source-id",
                            "idp-clickhouse",
                            "--state-database",
                            str(state_database),
                            "--start-at",
                            "beginning",
                            "--event-store",
                            "clickhouse",
                            "--clickhouse-url",
                            "http://127.0.0.1:18124",
                            "--clickhouse-database",
                            "highwall",
                            "--clickhouse-user",
                            "collector",
                            "--clickhouse-password-env",
                            "TEST_CLICKHOUSE_PASSWORD",
                            "--clickhouse-allow-insecure-http",
                            "--once",
                        ]
                    )
        self.assertEqual(status, 0)
        self.assertIn('"accepted":1', stdout.getvalue())
        config = constructor.call_args.args[0]
        self.assertEqual(config.endpoint, "http://127.0.0.1:18124")
        self.assertEqual(config.database, "highwall")
        self.assertEqual(config.user, "collector")
        self.assertEqual(config.password, "test-secret")
        self.assertTrue(config.allow_insecure_http)
        sink.put_many.assert_called_once()
        sink.close.assert_called_once()

    def test_run_connectors_once_uses_manifest(self) -> None:
        source = self.directory / "idp-runtime.jsonl"
        source.write_text(
            json.dumps(
                {
                    "source_event_id": "idp-runtime-1",
                    "observed_at": _now_timestamp(),
                    "event_type": "authentication",
                    "result": "failed",
                    "subject_id": "user-runtime",
                    "source_ip": "203.0.113.12",
                }
            )
            + "\n",
            encoding="utf-8",
        )
        manifest = self.directory / "connectors.json"
        manifest.write_text(
            json.dumps(
                {
                    "schema_version": "highwall.connector-manifest.v1",
                    "connectors": [
                        {
                            "connector_id": "idp-runtime",
                            "source_type": "idp",
                            "tenant_id": "tenant_demo",
                            "source_id": "idp-runtime",
                            "input": source.name,
                            "start_at": "beginning",
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        database = self.directory / "runtime-events.sqlite3"
        state_database = self.directory / "runtime-state.sqlite3"
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            status = main(
                [
                    "run-connectors",
                    "--manifest",
                    str(manifest),
                    "--database",
                    str(database),
                    "--state-database",
                    str(state_database),
                    "--once",
                    "--json",
                    "--fail-on-degraded",
                    "--summary-only",
                ]
            )
        self.assertEqual(status, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["status"], "healthy")
        self.assertEqual(payload["connectors"][0]["accepted"], 1)
        self.assertNotIn("health", payload["connectors"][0])
        with EventStore(database) as store:
            self.assertEqual(store.count(), 1)

        source.unlink()
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            status = main(
                [
                    "run-connectors",
                    "--manifest",
                    str(manifest),
                    "--database",
                    str(database),
                    "--state-database",
                    str(state_database),
                    "--once",
                    "--json",
                ]
            )
        self.assertEqual(status, 1)
        self.assertEqual(json.loads(stdout.getvalue())["status"], "broken")


if __name__ == "__main__":
    unittest.main()
