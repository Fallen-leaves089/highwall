from __future__ import annotations

import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path

from highwall_platform.bus import EventBusError, PublishResult
from highwall_platform.collector import CollectorConfig, CollectorServer
from highwall_platform.connector_health import ConnectorHealth, health_key, utc_now
from highwall_platform.event import build_event
from highwall_platform.state import SQLiteStateStore
from highwall_platform.store import EventStore

TOKEN = "collector-token-1234567890"


def _event(source_id: str = "edge-main", tenant_id: str = "tenant_demo"):
    return build_event(
        event_id="evt_12345678",
        tenant_id=tenant_id,
        source_id=source_id,
        source_type="highwall.edge",
        event_class="http_activity",
        observed_at="2026-12-07T10:00:00Z",
        request_id="request_123",
        entities={"asset": "asset_public_web"},
    ).to_mapping()


class CollectorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = EventStore(Path(self.temp.name) / "events.sqlite3")
        self.server = CollectorServer(
            ("127.0.0.1", 0),
            CollectorConfig(
                source_id="edge-main",
                tenant_id="tenant_demo",
                token=TOKEN,
                max_body_bytes=4096,
                max_events_per_batch=4,
            ),
            self.store,
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = int(self.server.server_address[1])
        self.addCleanup(self._stop)

    def _stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.store.close()

    def _request(self, method: str, path: str, body: bytes = b"", token: str | None = TOKEN):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        headers = {"Content-Type": "application/json"}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        payload = json.loads(response.read().decode("utf-8"))
        connection.close()
        return response.status, payload

    def test_health_requires_token(self) -> None:
        status, payload = self._request("GET", "/healthz", token=None)
        self.assertEqual(status, 401)
        self.assertEqual(payload["status"], "unauthorized")
        status, payload = self._request("GET", "/healthz")
        self.assertEqual(status, 200)
        self.assertEqual(payload["count"], 0)

    def test_health_reports_connector_state(self) -> None:
        source = Path(self.temp.name) / "idp.jsonl"
        source.write_text('{"source_event_id":"one"}\n', encoding="utf-8")
        dead_letter = Path(self.temp.name) / "idp.dlq"
        source_info = source.stat()
        size = source_info.st_size
        health = ConnectorHealth(
            source_type="idp",
            tenant_id="tenant_demo",
            source_id="idp-main",
            source_path=str(source.resolve()),
            dead_letter_path=str(dead_letter.resolve()),
        ).record_success(
            timestamp=utc_now(),
            cursor_identity=f"{source_info.st_dev}:{source_info.st_ino}",
            cursor_offset=size,
            source_size_bytes=size,
            records=1,
            accepted=1,
            duplicates=0,
            schema_errors=0,
            json_errors=0,
            event_timestamp="",
            event_identity=f"{source_info.st_dev}:{source_info.st_ino}",
        )
        state_path = Path(self.temp.name) / "connector-state.sqlite3"
        with SQLiteStateStore(state_path) as state:
            state.set(
                health_key(
                    source_type="idp",
                    tenant_id="tenant_demo",
                    source_id="idp-main",
                    source_path=str(source.resolve()),
                ),
                health.to_state_value(),
            )
        self.server.connector_state_store = SQLiteStateStore(state_path, read_only=True)
        self.addCleanup(self.server.connector_state_store.close)

        status, payload = self._request("GET", "/healthz")
        self.assertEqual(status, 200)
        self.assertEqual(payload["connectors"]["status"], "healthy")
        self.assertEqual(payload["connectors"]["connectors"][0]["source_accepted_total"], 1)

        source.unlink()
        status, payload = self._request("GET", "/healthz")
        self.assertEqual(status, 200)
        self.assertEqual(payload["connectors"]["status"], "broken")

    def test_accepts_and_deduplicates_event(self) -> None:
        body = json.dumps({"events": [_event()]}, separators=(",", ":")).encode()
        status, payload = self._request("POST", "/v1/events/json", body)
        self.assertEqual(status, 202)
        self.assertEqual(payload["accepted"], 1)
        status, payload = self._request("POST", "/v1/events/json", body)
        self.assertEqual(status, 202)
        self.assertEqual(payload["accepted"], 0)
        self.assertEqual(payload["duplicates"], 1)
        self.assertEqual(self.store.count(), 1)

    def test_source_mismatch_is_rejected(self) -> None:
        body = json.dumps({"events": [_event(source_id="other-source")]}, separators=(",", ":")).encode()
        status, payload = self._request("POST", "/v1/events/json", body)
        self.assertEqual(status, 400)
        self.assertEqual(payload["rejected"], 1)
        self.assertEqual(self.store.count(), 0)

    def test_duplicate_json_key_is_rejected(self) -> None:
        body = b'{"events":[],"events":[]}'
        status, payload = self._request("POST", "/v1/events/json", body)
        self.assertEqual(status, 400)
        self.assertEqual(payload["status"], "invalid_json")

    def test_oversized_body_is_rejected_before_store(self) -> None:
        body = b"x" * 5000
        status, payload = self._request("POST", "/v1/events/json", body)
        self.assertEqual(status, 413)
        self.assertEqual(payload["status"], "body_too_large")
        self.assertEqual(self.store.count(), 0)

    def test_partial_batch_is_accepted_with_errors(self) -> None:
        body = json.dumps(
            {"events": [_event(), _event(source_id="other-source")]},
            separators=(",", ":"),
        ).encode()
        status, payload = self._request("POST", "/v1/events/json", body)
        self.assertEqual(status, 207)
        self.assertEqual(payload["accepted"], 1)
        self.assertEqual(payload["rejected"], 1)
        self.assertEqual(self.store.count(), 1)

    def test_invalid_routes_and_methods(self) -> None:
        self.assertEqual(self._request("GET", "/missing")[0], 404)
        self.assertEqual(self._request("GET", "/healthz?x=1")[0], 400)
        self.assertEqual(self._request("PUT", "/healthz")[0], 405)
        self.assertEqual(self._request("DELETE", "/healthz")[0], 405)

    def test_content_type_and_length_are_required(self) -> None:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        connection.request(
            "POST",
            "/v1/events/json",
            body=b"{}",
            headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "text/plain"},
        )
        response = connection.getresponse()
        self.assertEqual(response.status, 415)
        response.read()
        connection.close()

        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        connection.putrequest("POST", "/v1/events/json")
        connection.putheader("Authorization", f"Bearer {TOKEN}")
        connection.putheader("Content-Type", "application/json")
        connection.endheaders()
        response = connection.getresponse()
        self.assertEqual(response.status, 411)
        response.read()
        connection.close()

    def test_too_many_events_are_rejected(self) -> None:
        body = json.dumps(
            {"events": [_event() for _ in range(5)]},
            separators=(",", ":"),
        ).encode()
        status, payload = self._request("POST", "/v1/events/json", body)
        self.assertEqual(status, 400)
        self.assertEqual(payload["status"], "invalid_json")


class CollectorBusTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = EventStore(Path(self.temp.name) / "events.sqlite3")
        self.bus = _FakeBus()
        self.server = CollectorServer(
            ("127.0.0.1", 0),
            CollectorConfig(source_id="edge-main", tenant_id="tenant_demo", token=TOKEN),
            self.store,
            bus=self.bus,
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = int(self.server.server_address[1])
        self.addCleanup(self._stop)

    def _stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.store.close()

    def _post(self):
        body = json.dumps({"events": [_event()]}, separators=(",", ":")).encode()
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        connection.request(
            "POST",
            "/v1/events/json",
            body=body,
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {TOKEN}"},
        )
        response = connection.getresponse()
        payload = json.loads(response.read().decode("utf-8"))
        connection.close()
        return response.status, payload

    def test_bus_publish_precedes_store(self) -> None:
        status, payload = self._post()
        self.assertEqual(status, 202)
        self.assertEqual(payload["bus_published"], 1)
        self.assertEqual(len(self.bus.events), 1)
        self.assertEqual(self.store.count(), 1)

    def test_bus_failure_does_not_store(self) -> None:
        self.bus.fail_publish = True
        status, payload = self._post()
        self.assertEqual(status, 503)
        self.assertEqual(payload["status"], "bus_unavailable")
        self.assertEqual(self.store.count(), 0)

    def test_health_reports_bus_failure(self) -> None:
        self.bus.fail_health = True
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        connection.request(
            "GET",
            "/healthz",
            headers={"Authorization": f"Bearer {TOKEN}"},
        )
        response = connection.getresponse()
        payload = json.loads(response.read().decode("utf-8"))
        connection.close()
        self.assertEqual(response.status, 503)
        self.assertEqual(payload["status"], "bus_unavailable")


class _FakeBus:
    def __init__(self) -> None:
        self.events = []
        self.fail_publish = False
        self.fail_health = False

    def publish(self, events):
        if self.fail_publish:
            raise EventBusError("bus failed")
        self.events.extend(events)
        return PublishResult(published=len(events))

    def health(self):
        if self.fail_health:
            raise EventBusError("bus failed")
        return {"status": "ok", "backend": "fake"}

    def close(self):
        return None


if __name__ == "__main__":
    unittest.main()
