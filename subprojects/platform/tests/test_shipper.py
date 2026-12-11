from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from pathlib import Path

from highwall_platform.collector import CollectorConfig, CollectorServer
from highwall_platform.shipper import (
    AuditFileTailer,
    AuditShipper,
    AuditShipperError,
    CollectorClient,
    CollectorDeliveryError,
)
from highwall_platform.state import SQLiteStateStore
from highwall_platform.store import EventStore

TOKEN = "collector-token-1234567890"


def _audit_record(index: int = 1) -> dict[str, object]:
    return {
        "event": "request_blocked",
        "request_id": f"request{index:04d}",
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


def _line(index: int = 1) -> bytes:
    return json.dumps(_audit_record(index), separators=(",", ":")).encode() + b"\n"


class AuditFileTailerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.state = SQLiteStateStore(self.directory / "state.sqlite3")
        self.addCleanup(self.state.close)

    def test_reads_complete_lines_and_resumes_after_partial_record(self) -> None:
        audit = self.directory / "audit.jsonl"
        first = _line(1)
        second = _line(2)
        audit.write_bytes(first + second[:20])
        tailer = AuditFileTailer(
            audit,
            state_store=self.state,
            start_at="beginning",
            max_bytes_per_poll=4096,
            max_line_bytes=1024,
        )
        batch = tailer.read_batch(10)
        self.assertEqual(len(batch.records), 1)
        tailer.commit(batch.updates)
        self.assertEqual(tailer.read_batch(10).records, ())

        with audit.open("ab") as handle:
            handle.write(second[20:])
        batch = tailer.read_batch(10)
        self.assertEqual(len(batch.records), 1)
        tailer.commit(batch.updates)
        self.assertEqual(tailer.read_batch(10).records, ())

    def test_start_at_end_skips_existing_records(self) -> None:
        audit = self.directory / "audit.jsonl"
        audit.write_bytes(_line(1))
        tailer = AuditFileTailer(audit, state_store=self.state, start_at="end")
        batch = tailer.read_batch(10)
        self.assertEqual(batch.records, ())
        tailer.commit(batch.updates)
        with audit.open("ab") as handle:
            handle.write(_line(2))
        batch = tailer.read_batch(10)
        self.assertEqual(len(batch.records), 1)
        self.assertEqual(batch.records[0].record["request_id"], "request0002")

    def test_rotation_replays_and_new_current_is_read(self) -> None:
        audit = self.directory / "audit.jsonl"
        audit.write_bytes(_line(1))
        tailer = AuditFileTailer(
            audit,
            state_store=self.state,
            start_at="beginning",
            backup_count=1,
        )
        batch = tailer.read_batch(10)
        tailer.commit(batch.updates)

        os.replace(audit, audit.with_name("audit.jsonl.1"))
        audit.write_bytes(_line(2))
        batch = tailer.read_batch(10)
        request_ids = {reference.record["request_id"] for reference in batch.records}
        self.assertEqual(request_ids, {"request0001", "request0002"})

    def test_invalid_record_fails_closed(self) -> None:
        audit = self.directory / "audit.jsonl"
        audit.write_bytes(b"{bad-json}\n")
        tailer = AuditFileTailer(audit, state_store=self.state, start_at="beginning")
        with self.assertRaisesRegex(AuditShipperError, "invalid JSON"):
            tailer.read_batch(10)

    def test_oversized_incomplete_record_fails_closed(self) -> None:
        audit = self.directory / "audit.jsonl"
        audit.write_bytes(b"x" * 2048)
        tailer = AuditFileTailer(
            audit,
            state_store=self.state,
            start_at="beginning",
            max_bytes_per_poll=4096,
            max_line_bytes=1024,
        )
        with self.assertRaisesRegex(AuditShipperError, "max_line_bytes"):
            tailer.read_batch(10)

    def test_configuration_bounds_are_enforced(self) -> None:
        audit = self.directory / "audit.jsonl"
        cases = [
            ({"backup_count": -1}, "backup_count"),
            ({"start_at": "middle"}, "start_at"),
            ({"max_bytes_per_poll": 100}, "max_bytes_per_poll"),
            ({"max_line_bytes": 100}, "max_line_bytes"),
            ({"max_bytes_per_poll": 1024, "max_line_bytes": 2048}, "max_line_bytes"),
        ]
        for kwargs, message in cases:
            with self.subTest(kwargs=kwargs):
                with self.assertRaisesRegex(ValueError, message):
                    AuditFileTailer(audit, state_store=self.state, **kwargs)
        tailer = AuditFileTailer(audit, state_store=self.state)
        with self.assertRaisesRegex(ValueError, "max_records"):
            tailer.read_batch(0)


class CollectorClientTests(unittest.TestCase):
    def test_endpoint_validation(self) -> None:
        CollectorClient("http://127.0.0.1:18092", token=TOKEN)
        CollectorClient("https://collector.example.test", token=TOKEN)
        with self.assertRaisesRegex(ValueError, "HTTPS"):
            CollectorClient("http://collector.example.test", token=TOKEN)
        with self.assertRaisesRegex(ValueError, "credentials"):
            CollectorClient("https://user:pass@collector.example.test", token=TOKEN)
        with self.assertRaisesRegex(ValueError, "without path"):
            CollectorClient("https://collector.example.test/api", token=TOKEN)
        with self.assertRaisesRegex(ValueError, "invalid port"):
            CollectorClient("https://collector.example.test:bad", token=TOKEN)
        with self.assertRaisesRegex(ValueError, "16-512"):
            CollectorClient("https://collector.example.test", token="short")
        with self.assertRaisesRegex(ValueError, "timeout"):
            CollectorClient("https://collector.example.test", token=TOKEN, timeout_seconds=0)
        with self.assertRaisesRegex(ValueError, "max_body_bytes"):
            CollectorClient("https://collector.example.test", token=TOKEN, max_body_bytes=100)


class AuditShipperTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.audit = self.directory / "audit.jsonl"
        self.state = SQLiteStateStore(self.directory / "state.sqlite3")
        self.addCleanup(self.state.close)

    def test_end_to_end_delivery_advances_cursor(self) -> None:
        self.audit.write_bytes(_line(1))
        store = EventStore(self.directory / "events.sqlite3")
        server = CollectorServer(
            ("127.0.0.1", 0),
            CollectorConfig(source_id="edge-main", tenant_id="tenant_demo", token=TOKEN),
            store,
        )
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(self._stop_collector, server, thread, store)

        tailer = AuditFileTailer(self.audit, state_store=self.state, start_at="beginning")
        client = CollectorClient(
            f"http://127.0.0.1:{server.server_address[1]}",
            token=TOKEN,
        )
        shipper = AuditShipper(
            tailer,
            client,
            tenant_id="tenant_demo",
            source_id="edge-main",
            asset_id="asset_public_web",
        )
        result = shipper.run_once(10)
        self.assertEqual(result.records, 1)
        self.assertEqual(result.accepted, 1)
        self.assertEqual(store.count(), 1)
        self.assertEqual(shipper.run_once(10).records, 0)

    def test_delivery_failure_does_not_advance_cursor(self) -> None:
        self.audit.write_bytes(_line(1))
        tailer = AuditFileTailer(self.audit, state_store=self.state, start_at="beginning")
        shipper = AuditShipper(
            tailer,
            _FailingClient(),
            tenant_id="tenant_demo",
            source_id="edge-main",
            asset_id="asset_public_web",
        )
        with self.assertRaises(CollectorDeliveryError):
            shipper.run_once(10)
        self.assertIsNone(self.state.get(tailer._cursor_key("current")))

    @staticmethod
    def _stop_collector(server: CollectorServer, thread: threading.Thread, store: EventStore) -> None:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
        store.close()


class _FailingClient:
    def send(self, events):
        raise CollectorDeliveryError("delivery failed")


if __name__ == "__main__":
    unittest.main()
