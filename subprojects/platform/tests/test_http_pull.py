"""Bounded HTTP pull connector tests."""

from __future__ import annotations

import io
import json
import os
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from highwall_platform.cli import main
from highwall_platform.connector_health import HEALTH_KEY_PREFIX, connector_health_report, utc_now
from highwall_platform.http_pull import HttpJsonPullConnector, HttpJsonTransport, HttpPullError
from highwall_platform.state import SQLiteStateStore
from highwall_platform.storage import StorageError
from highwall_platform.store import EventStore

TOKEN = "http-pull-token-1234567890"


def _idp_record(index: int) -> dict[str, object]:
    return {
        "source_event_id": f"http-idp-{index}",
        "observed_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "event_type": "authentication",
        "result": "failed",
        "subject_id": "http-user",
        "source_ip": "203.0.113.15",
    }


class _TestServer(ThreadingHTTPServer):
    responses: list[tuple[int, dict[str, str], bytes]]
    requests: list[dict[str, object]]


class _Handler(BaseHTTPRequestHandler):
    server: _TestServer

    def do_GET(self) -> None:
        self.server.requests.append(
            {
                "path": self.path,
                "authorization": self.headers.get("Authorization"),
            }
        )
        status, headers, body = self.server.responses.pop(0)
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        if "Content-Length" not in headers:
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


class HttpPullTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.server = _TestServer(("127.0.0.1", 0), _Handler)
        self.server.responses = []
        self.server.requests = []
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self._stop_server)
        self.endpoint = f"http://127.0.0.1:{self.server.server_address[1]}/events"

    def _stop_server(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def _queue_json(self, value: object, *, status: int = 200, headers=None) -> None:
        merged = {"Content-Type": "application/json"}
        merged.update(headers or {})
        self.server.responses.append((status, merged, json.dumps(value).encode("utf-8")))

    def test_transport_requires_allowlist_and_tls_outside_loopback(self) -> None:
        with self.assertRaisesRegex(HttpPullError, "allowlisted"):
            HttpJsonTransport(self.endpoint, allowed_hosts={"api.example.test"})
        with self.assertRaisesRegex(HttpPullError, "require TLS"):
            HttpJsonTransport("http://api.example.test/events", allowed_hosts={"api.example.test"})

    def test_transport_sends_auth_cursor_and_page_size(self) -> None:
        self._queue_json({"records": [], "checkpoint": "cursor-2", "has_more": False})
        transport = HttpJsonTransport(
            self.endpoint,
            allowed_hosts={"127.0.0.1"},
            credential_env="TEST_HTTP_TOKEN",
            cursor_parameter="after",
            page_size_parameter="count",
            page_size=25,
        )
        with patch.dict(os.environ, {"TEST_HTTP_TOKEN": TOKEN}, clear=False):
            page = transport.fetch("cursor-1")
        request = self.server.requests[0]
        query = parse_qs(urlsplit(str(request["path"])).query)
        self.assertEqual(query, {"count": ["25"], "after": ["cursor-1"]})
        self.assertEqual(request["authorization"], f"Bearer {TOKEN}")
        self.assertEqual(page.checkpoint, "cursor-2")

    def test_transport_rejects_large_and_redirected_responses(self) -> None:
        self._queue_json(
            {"records": [], "checkpoint": "c1", "has_more": False},
            headers={"Content-Length": "4096"},
        )
        transport = HttpJsonTransport(
            self.endpoint,
            allowed_hosts={"127.0.0.1"},
            max_response_bytes=1024,
        )
        with self.assertRaisesRegex(HttpPullError, "size limit"):
            transport.fetch("")

        self.server.responses.append((302, {"Location": "/other"}, b""))
        with self.assertRaises(HttpPullError) as context:
            transport.fetch("")
        self.assertEqual(context.exception.status, 302)

    def test_retryable_status_carries_retry_after(self) -> None:
        self._queue_json({"error": "busy"}, status=429, headers={"Retry-After": "7"})
        transport = HttpJsonTransport(self.endpoint, allowed_hosts={"127.0.0.1"})
        with self.assertRaises(HttpPullError) as context:
            transport.fetch("")
        self.assertTrue(context.exception.retryable)
        self.assertEqual(context.exception.retry_after_seconds, 7)

    def test_connector_ingests_page_and_persists_checkpoint(self) -> None:
        self._queue_json({"records": [_idp_record(1)], "checkpoint": "c1", "has_more": False})
        self._queue_json({"records": [], "checkpoint": "c2", "has_more": False})
        state_path = self.root / "state.sqlite3"
        events_path = self.root / "events.sqlite3"
        dead_letter = self.root / "idp.dlq"
        with SQLiteStateStore(state_path) as state, EventStore(events_path) as event_store:
            connector = HttpJsonPullConnector(
                self.endpoint,
                source_type="idp",
                tenant_id="tenant-demo",
                source_id="http-idp",
                allowed_hosts={"127.0.0.1"},
                state_store=state,
                event_store=event_store,
                dead_letter_path=dead_letter,
            )
            first = connector.run_once()
            second = connector.run_once()
            health = connector.health()
            count = event_store.count()
        self.assertEqual(first.accepted, 1)
        self.assertEqual(first.checkpoint, "c1")
        self.assertEqual(second.accepted, 0)
        self.assertEqual(second.checkpoint, "c2")
        self.assertEqual(health["connector_state"], "healthy")
        self.assertEqual(health["source_transport"], "http_json")
        self.assertEqual(count, 1)

    def test_connector_failure_does_not_advance_checkpoint(self) -> None:
        self._queue_json({"records": [_idp_record(1)], "checkpoint": "c1", "has_more": False})
        state_path = self.root / "state.sqlite3"
        with SQLiteStateStore(state_path) as state:
            connector = HttpJsonPullConnector(
                self.endpoint,
                source_type="idp",
                tenant_id="tenant-demo",
                source_id="http-idp",
                allowed_hosts={"127.0.0.1"},
                state_store=state,
                event_store=_FailingSink(),
                dead_letter_path=self.root / "idp.dlq",
            )
            with self.assertRaises(StorageError):
                connector.run_once()
            checkpoint_key = connector._checkpoint_key()
            checkpoint = state.get(checkpoint_key)
            health = connector.health()
        self.assertIsNone(checkpoint)
        self.assertEqual(health["connector_state"], "broken")

    def test_http_dead_letter_path_must_be_a_regular_file(self) -> None:
        self._queue_json({"records": [{}], "checkpoint": "c1", "has_more": False})
        dead_letter = self.root / "idp.dlq"
        dead_letter.mkdir()
        with SQLiteStateStore(self.root / "state.sqlite3") as state, EventStore(
            self.root / "events.sqlite3"
        ) as event_store:
            connector = HttpJsonPullConnector(
                self.endpoint,
                source_type="idp",
                tenant_id="tenant-demo",
                source_id="http-idp",
                allowed_hosts={"127.0.0.1"},
                state_store=state,
                event_store=event_store,
                dead_letter_path=dead_letter,
            )
            with self.assertRaises(HttpPullError) as context:
                connector.run_once()
        self.assertEqual(context.exception.code, "dead_letter_path_invalid")

    def test_source_status_reports_http_transport_without_path_probe(self) -> None:
        self._queue_json({"records": [_idp_record(1)], "checkpoint": "c1", "has_more": False})
        state_path = self.root / "state.sqlite3"
        with SQLiteStateStore(state_path) as state, EventStore(self.root / "events.sqlite3") as event_store:
            connector = HttpJsonPullConnector(
                self.endpoint,
                source_type="idp",
                tenant_id="tenant-demo",
                source_id="http-idp",
                allowed_hosts={"127.0.0.1"},
                state_store=state,
                event_store=event_store,
                dead_letter_path=self.root / "idp.dlq",
            )
            connector.run_once()
            report = connector_health_report(
                state.list_prefix(HEALTH_KEY_PREFIX),
                stale_after_seconds=300,
                now=utc_now(),
            )
        self.assertEqual(report["status"], "healthy")

    def test_more_pages_mark_http_health_degraded(self) -> None:
        self._queue_json({"records": [], "checkpoint": "c1", "has_more": True})
        with SQLiteStateStore(self.root / "state.sqlite3") as state, EventStore(
            self.root / "events.sqlite3"
        ) as event_store:
            connector = HttpJsonPullConnector(
                self.endpoint,
                source_type="idp",
                tenant_id="tenant-demo",
                source_id="http-idp",
                allowed_hosts={"127.0.0.1"},
                state_store=state,
                event_store=event_store,
                dead_letter_path=self.root / "idp.dlq",
                max_pages_per_run=1,
            )
            result = connector.run_once()
            health = connector.health()
        self.assertTrue(result.has_more)
        self.assertEqual(health["connector_state"], "degraded")
        self.assertIn("backlog_pending", health["connector_reasons"])

    def test_pull_http_cli_once(self) -> None:
        self._queue_json({"records": [_idp_record(1)], "checkpoint": "cli-c1", "has_more": False})
        database = self.root / "cli-events.sqlite3"
        state_database = self.root / "cli-state.sqlite3"
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            status = main(
                [
                    "pull-http",
                    "--endpoint",
                    self.endpoint,
                    "--allowed-host",
                    "127.0.0.1",
                    "--source-type",
                    "idp",
                    "--tenant-id",
                    "tenant-demo",
                    "--source-id",
                    "http-cli",
                    "--database",
                    str(database),
                    "--state-database",
                    str(state_database),
                    "--dead-letter",
                    str(self.root / "http-cli.dlq"),
                    "--once",
                    "--json",
                    "--summary-only",
                ]
            )
        self.assertEqual(status, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["accepted"], 1)
        self.assertNotIn("health", payload)


class _FailingSink:
    def put(self, event):
        raise StorageError("forced")

    def put_many(self, events):
        raise StorageError("forced")

    def count(self):
        return 0

    def health(self):
        return {"status": "broken"}

    def close(self):
        return None


if __name__ == "__main__":
    unittest.main()
