from __future__ import annotations

import json
import threading
import time
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from highwall_platform.clickhouse import (
    ClickHouseConfig,
    ClickHouseEventSink,
    ClickHouseStoreError,
)
from highwall_platform.event import build_event
from highwall_platform.query import EventFilter


class _ClickHouseHandler(BaseHTTPRequestHandler):
    requests: list[dict[str, object]] = []
    response_status = 200
    select_payload = b'{"event_count":1,"latest_observed_at":"2026-12-07 10:00:00.000"}\n'

    def do_POST(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        query_values = urllib.parse.parse_qs(parsed.query)
        query = query_values.get("query", [""])[0]
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        self.__class__.requests.append(
            {
                "query": query,
                "parameters": {
                    key: values[-1]
                    for key, values in query_values.items()
                    if key not in {"query", "output_format_json_quote_64bit_integers", "database"}
                },
                "body": body,
                "user": self.headers.get("X-ClickHouse-User"),
                "password": self.headers.get("X-ClickHouse-Key"),
            }
        )
        if self.__class__.response_status != 200:
            payload = b"backend error"
            self.send_response(self.__class__.response_status)
        elif query.lstrip().startswith("SELECT"):
            payload = self.__class__.select_payload
            self.send_response(200)
        else:
            payload = b""
            self.send_response(200)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format: str, *args: object) -> None:
        return None


def _event():
    return build_event(
        event_id="evt_12345678",
        tenant_id="tenant_demo",
        source_id="edge-main",
        source_type="highwall.edge",
        event_class="http_activity",
        observed_at="2026-12-07T10:00:00Z",
        entities={"asset": "asset_public_web"},
    )


class ClickHouseTests(unittest.TestCase):
    def setUp(self) -> None:
        _ClickHouseHandler.requests = []
        _ClickHouseHandler.response_status = 200
        _ClickHouseHandler.select_payload = (
            b'{"event_count":1,"latest_observed_at":"2026-12-07 10:00:00.000"}\n'
        )
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _ClickHouseHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self._stop)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def _stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def test_schema_insert_health_and_authentication(self) -> None:
        sink = ClickHouseEventSink(
            ClickHouseConfig(
                endpoint=self.url,
                database="highwall",
                table="events",
                user="collector",
                password="secret",
                ttl_days=30,
            )
        )
        queries = [request["query"] for request in _ClickHouseHandler.requests]
        schema_query = next(query for query in queries if "CREATE TABLE" in query)
        self.assertTrue(any("CREATE DATABASE IF NOT EXISTS highwall" in query for query in queries))
        self.assertIn("CREATE TABLE IF NOT EXISTS highwall.events", schema_query)
        self.assertIn("ReplacingMergeTree", schema_query)
        self.assertIn("INTERVAL 30 DAY", schema_query)
        self.assertTrue(all(request["user"] == "collector" for request in _ClickHouseHandler.requests))
        self.assertTrue(all(request["password"] == "secret" for request in _ClickHouseHandler.requests))

        self.assertEqual(sink.put_many([_event()]), (1, 0))
        insert = _ClickHouseHandler.requests[-1]
        self.assertIn("INSERT INTO highwall.events", insert["query"])
        row = json.loads(bytes(insert["body"]).decode("utf-8"))
        self.assertEqual(row["event_id"], "evt_12345678")
        self.assertEqual(row["observed_at"], "2026-12-07 10:00:00.000")
        self.assertIn('"schema_version":"highwall.apt.event.v1"', row["payload"])

        health = sink.health()
        self.assertEqual(health["count"], 1)
        self.assertEqual(health["backend"], "clickhouse")
        self.assertEqual(sink.count(), 1)

    def test_backend_error_is_surfaced(self) -> None:
        _ClickHouseHandler.response_status = 500
        with self.assertRaisesRegex(ClickHouseStoreError, "status 500"):
            ClickHouseEventSink(ClickHouseConfig(endpoint=self.url, ensure_schema=True))

    def test_put_and_empty_batch(self) -> None:
        sink = ClickHouseEventSink(ClickHouseConfig(endpoint=self.url, ensure_schema=False))
        self.assertEqual(sink.put_many([]), (0, 0))
        self.assertTrue(sink.put(_event()))
        self.assertIn("INSERT INTO highwall.events", _ClickHouseHandler.requests[-1]["query"])

    def test_native_backup_and_restore_commands(self) -> None:
        sink = ClickHouseEventSink(
            ClickHouseConfig(
                endpoint=self.url,
                database="highwall",
                table="events",
                ensure_schema=False,
            )
        )

        sink.backup_to_disk("backups", "workbench/2026-12-22")
        backup_query = str(_ClickHouseHandler.requests[-1]["query"])
        self.assertEqual(
            backup_query,
            "BACKUP TABLE highwall.events TO Disk('backups', 'workbench/2026-12-22')",
        )

        sink.restore_from_disk("backups", "workbench/2026-12-22")
        restore_query = str(_ClickHouseHandler.requests[-1]["query"])
        self.assertEqual(
            restore_query,
            "RESTORE TABLE highwall.events FROM Disk('backups', 'workbench/2026-12-22')",
        )

        sink.restore_from_disk(
            "backups",
            "workbench/2026-12-22",
            allow_non_empty=True,
        )
        self.assertTrue(
            str(_ClickHouseHandler.requests[-1]["query"]).endswith(
                "SETTINGS allow_non_empty_tables=1"
            )
        )
        with self.assertRaisesRegex(ValueError, "disk"):
            sink.backup_to_disk("bad-disk", "workbench/backup")
        with self.assertRaisesRegex(ValueError, "path"):
            sink.backup_to_disk("backups", "../escape")

    def test_invalid_health_response_is_rejected(self) -> None:
        _ClickHouseHandler.select_payload = b'{"event_count":"bad","latest_observed_at":1}\n'
        sink = ClickHouseEventSink(ClickHouseConfig(endpoint=self.url, ensure_schema=False))
        with self.assertRaisesRegex(ClickHouseStoreError, "invalid count"):
            sink.health()

    def test_batch_size_is_bounded(self) -> None:
        sink = ClickHouseEventSink(
            ClickHouseConfig(endpoint=self.url, ensure_schema=False, max_body_bytes=1024)
        )
        with self.assertRaisesRegex(ClickHouseStoreError, "max_body_bytes"):
            sink.put_many([_event() for _ in range(10)])

    def test_query_events_uses_clickhouse_parameters(self) -> None:
        event = _event()
        _ClickHouseHandler.select_payload = (
            json.dumps({"payload": event.to_json()}, separators=(",", ":")) + "\n"
        ).encode()
        sink = ClickHouseEventSink(ClickHouseConfig(endpoint=self.url, ensure_schema=False))
        events = sink.query_events(
            EventFilter(
                "tenant_demo",
                source_id="edge-main",
                entity_id="asset-web-public",
                compatibility_mode="business_compatible",
                agent_id="analysis-agent",
                tool_id="http/send",
                agent_decision="require_approval",
                keyword="blocked",
                limit=10,
            )
        )
        self.assertEqual([item.event_id for item in events], [event.event_id])
        query = str(_ClickHouseHandler.requests[-1]["query"])
        self.assertIn("{tenant:String}", query)
        self.assertIn("{source:String}", query)
        self.assertIn("{entity:String}", query)
        self.assertIn("{keyword:String}", query)
        self.assertIn("{compatibility_mode:String}", query)
        self.assertIn("{agent_id:String}", query)
        self.assertIn("{tool_id:String}", query)
        self.assertIn("{agent_decision:String}", query)
        parameters = _ClickHouseHandler.requests[-1]["parameters"]
        self.assertEqual(
            parameters["param_compatibility_mode"],
            "business_compatible",
        )
        self.assertEqual(parameters["param_agent_id"], "analysis-agent")
        self.assertEqual(parameters["param_tool_id"], "http/send")
        self.assertEqual(parameters["param_agent_decision"], "require_approval")

    def test_query_deadline_is_enforced_before_http(self) -> None:
        sink = ClickHouseEventSink(ClickHouseConfig(endpoint=self.url, ensure_schema=False))
        with self.assertRaisesRegex(ClickHouseStoreError, "deadline"):
            sink.query_events(EventFilter("tenant_demo", deadline=time.monotonic() - 1))

    def test_query_deadline_is_forwarded_as_server_execution_budget(self) -> None:
        _ClickHouseHandler.select_payload = b""
        sink = ClickHouseEventSink(ClickHouseConfig(endpoint=self.url, ensure_schema=False))
        deadline = time.monotonic() + 0.75

        events = sink.query_events(EventFilter("tenant_demo", deadline=deadline))

        self.assertEqual(events, [])
        parameters = _ClickHouseHandler.requests[-1]["parameters"]
        self.assertIn("max_execution_time", parameters)
        budget = float(str(parameters["max_execution_time"]))
        self.assertGreater(budget, 0)
        self.assertLessEqual(budget, 0.75)

    def test_configuration_validation(self) -> None:
        with self.assertRaisesRegex(ValueError, "HTTPS"):
            ClickHouseConfig(endpoint="http://clickhouse.example.test")
        ClickHouseConfig(
            endpoint="http://clickhouse.example.test",
            allow_insecure_http=True,
        )
        with self.assertRaisesRegex(ValueError, "credentials"):
            ClickHouseConfig(endpoint="https://user:pass@clickhouse.example.test")
        with self.assertRaisesRegex(ValueError, "identifier"):
            ClickHouseConfig(endpoint=self.url, database="bad-name")
        with self.assertRaisesRegex(ValueError, "without path"):
            ClickHouseConfig(endpoint=f"{self.url}/clickhouse")
        with self.assertRaisesRegex(ValueError, "user"):
            ClickHouseConfig(endpoint=self.url, user="")
        with self.assertRaisesRegex(ValueError, "timeout"):
            ClickHouseConfig(endpoint=self.url, timeout_seconds=0)
        with self.assertRaisesRegex(ValueError, "ttl_days"):
            ClickHouseConfig(endpoint=self.url, ttl_days=-1)


if __name__ == "__main__":
    unittest.main()
