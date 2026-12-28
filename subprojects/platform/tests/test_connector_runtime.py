"""Connector manifest validation and multi-source runtime tests."""

from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from highwall_platform.connector_health import HEALTH_KEY_PREFIX, connector_health_report, utc_now
from highwall_platform.connector_runtime import (
    MANIFEST_SCHEMA_VERSION,
    ConnectorManifestError,
    ConnectorRuntimeLease,
    ConnectorSupervisor,
    load_connector_manifest,
)
from highwall_platform.state import SQLiteStateStore
from highwall_platform.store import EventStore


def _idp_line(index: int) -> str:
    observed_at = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return json.dumps(
        {
            "source_event_id": f"idp-{index}",
            "observed_at": observed_at,
            "event_type": "authentication",
            "result": "failed",
            "subject_id": "user-runtime",
            "source_ip": "203.0.113.10",
        }
    ) + "\n"


def _network_line(index: int) -> str:
    observed_at = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return json.dumps(
        {
            "source_event_id": f"network-{index}",
            "observed_at": observed_at,
            "event_type": "network_connection",
            "src_ip": "203.0.113.10",
            "dst_ip": "198.51.100.20",
            "dst_port": 443,
        }
    ) + "\n"


class ConnectorManifestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def _write_manifest(self, connectors):
        path = self.root / "connectors.json"
        path.write_text(
            json.dumps(
                {
                    "schema_version": MANIFEST_SCHEMA_VERSION,
                    "connectors": connectors,
                }
            ),
            encoding="utf-8",
        )
        return path

    def _valid_connector(self, connector_id: str = "idp-main"):
        return {
            "connector_id": connector_id,
            "source_type": "idp",
            "tenant_id": "tenant-demo",
            "source_id": connector_id,
            "input": f"sources/{connector_id}.jsonl",
            "start_at": "beginning",
        }

    def test_valid_manifest_resolves_paths_and_defaults(self) -> None:
        path = self._write_manifest([self._valid_connector()])
        manifest = load_connector_manifest(path)
        self.assertEqual(len(manifest.connectors), 1)
        spec = manifest.connectors[0]
        self.assertEqual(spec.source_path, (self.root / "sources/idp-main.jsonl").resolve())
        self.assertEqual(spec.dead_letter_path, spec.source_path.with_name(spec.source_path.name + ".dlq"))
        self.assertTrue(spec.enabled)
        self.assertEqual(spec.batch_size, 1000)
        self.assertEqual(spec.poll_interval_seconds, 5.0)

    def test_agent_gateway_is_a_supported_connector_source_type(self) -> None:
        connector = self._valid_connector("agent-main")
        connector["source_type"] = "agent"
        manifest = load_connector_manifest(self._write_manifest([connector]))
        self.assertEqual(manifest.connectors[0].source_type, "agent")

    def test_startup_jitter_is_loaded(self) -> None:
        path = self._write_manifest([self._valid_connector()])
        value = json.loads(path.read_text(encoding="utf-8"))
        value["startup_jitter_seconds"] = 2.0
        path.write_text(json.dumps(value), encoding="utf-8")
        manifest = load_connector_manifest(path)
        self.assertEqual(manifest.startup_jitter_seconds, 2.0)

    def test_repository_example_manifest_is_valid(self) -> None:
        path = Path(__file__).resolve().parents[1] / "config" / "connectors.example.json"
        manifest = load_connector_manifest(path)
        self.assertEqual(
            [spec.connector_id for spec in manifest.connectors],
            ["idp-main", "edr-main", "cloud-audit"],
        )

    def test_unknown_fields_and_duplicate_ids_are_rejected(self) -> None:
        connector = self._valid_connector()
        connector["shell"] = "not allowed"
        with self.assertRaisesRegex(ConnectorManifestError, "unknown fields"):
            load_connector_manifest(self._write_manifest([connector]))

        with self.assertRaisesRegex(ConnectorManifestError, "duplicate connector_id"):
            load_connector_manifest(
                self._write_manifest(
                    [
                        self._valid_connector("same-id"),
                        self._valid_connector("same-id"),
                    ]
                )
            )

    def test_duplicate_target_and_invalid_bounds_are_rejected(self) -> None:
        first = self._valid_connector("idp-a")
        second = self._valid_connector("idp-b")
        second["source_id"] = first["source_id"]
        second["input"] = first["input"]
        with self.assertRaisesRegex(ConnectorManifestError, "duplicate connector target"):
            load_connector_manifest(self._write_manifest([first, second]))

        invalid = self._valid_connector()
        invalid["enabled"] = 1
        with self.assertRaisesRegex(ConnectorManifestError, "enabled must be a boolean"):
            load_connector_manifest(self._write_manifest([invalid]))

        invalid = self._valid_connector()
        invalid["max_bytes_per_poll"] = 1024
        invalid["max_line_bytes"] = 2048
        with self.assertRaisesRegex(ConnectorManifestError, "max_line_bytes"):
            load_connector_manifest(self._write_manifest([invalid]))

        invalid = self._valid_connector()
        invalid["input"] = "sources/" + "a" * 600 + ".jsonl"
        with self.assertRaisesRegex(ConnectorManifestError, "state key limits"):
            load_connector_manifest(self._write_manifest([invalid]))

    def test_manifest_rejects_empty_or_invalid_json(self) -> None:
        empty = self._write_manifest([])
        with self.assertRaisesRegex(ConnectorManifestError, "1-256"):
            load_connector_manifest(empty)
        empty.write_text('{"schema_version":"' + MANIFEST_SCHEMA_VERSION + '","connectors":[]}', encoding="utf-8")
        with self.assertRaisesRegex(ConnectorManifestError, "1-256"):
            load_connector_manifest(empty)
        empty.write_text("{bad-json}", encoding="utf-8")
        with self.assertRaisesRegex(ConnectorManifestError, "not valid JSON"):
            load_connector_manifest(empty)


class ConnectorSupervisorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.sources = self.root / "sources"
        self.sources.mkdir()
        self.state = self.root / "state.sqlite3"
        self.events = self.root / "events.sqlite3"

    def _write_connector_manifest(self, connectors):
        path = self.root / "connectors.json"
        path.write_text(
            json.dumps(
                {
                    "schema_version": MANIFEST_SCHEMA_VERSION,
                    "connectors": connectors,
                }
            ),
            encoding="utf-8",
        )
        return path

    def _connector(
        self,
        connector_id: str,
        source_type: str,
        input_path: str,
        *,
        enabled: bool = True,
        poll_interval: float = 5.0,
    ):
        return {
            "connector_id": connector_id,
            "source_type": source_type,
            "tenant_id": "tenant-demo",
            "source_id": connector_id,
            "input": input_path,
            "start_at": "beginning",
            "enabled": enabled,
            "poll_interval_seconds": poll_interval,
        }

    def test_all_enabled_connectors_ingest_in_manifest_order(self) -> None:
        (self.sources / "idp.jsonl").write_text(_idp_line(1), encoding="utf-8")
        (self.sources / "network.jsonl").write_text(_network_line(1), encoding="utf-8")
        manifest = load_connector_manifest(
            self._write_connector_manifest(
                [
                    self._connector("idp-main", "idp", "sources/idp.jsonl"),
                    self._connector("network-main", "network", "sources/network.jsonl"),
                ]
            )
        )
        with SQLiteStateStore(self.state) as state, EventStore(self.events) as event_store:
            report = ConnectorSupervisor(manifest, state_store=state, event_store=event_store).run_all_once()
            count = event_store.count()
        self.assertEqual(report.status, "healthy")
        self.assertEqual([entry.spec.connector_id for entry in report.entries], ["idp-main", "network-main"])
        self.assertEqual(sum(entry.result.accepted for entry in report.entries if entry.result), 2)
        self.assertEqual(count, 2)

    def test_missing_source_does_not_block_other_connectors(self) -> None:
        (self.sources / "network.jsonl").write_text(_network_line(1), encoding="utf-8")
        manifest = load_connector_manifest(
            self._write_connector_manifest(
                [
                    self._connector("idp-missing", "idp", "sources/missing.jsonl"),
                    self._connector("network-main", "network", "sources/network.jsonl"),
                ]
            )
        )
        with SQLiteStateStore(self.state) as state, EventStore(self.events) as event_store:
            report = ConnectorSupervisor(manifest, state_store=state, event_store=event_store).run_all_once()
            count = event_store.count()
        self.assertEqual(report.status, "broken")
        self.assertEqual(report.entries[0].health_state, "broken")
        self.assertEqual(report.entries[1].health_state, "healthy")
        self.assertEqual(count, 1)

    def test_disabled_connector_is_not_executed(self) -> None:
        (self.sources / "idp.jsonl").write_text(_idp_line(1), encoding="utf-8")
        manifest = load_connector_manifest(
            self._write_connector_manifest(
                [self._connector("idp-disabled", "idp", "sources/idp.jsonl", enabled=False)]
            )
        )
        with SQLiteStateStore(self.state) as state, EventStore(self.events) as event_store:
            supervisor = ConnectorSupervisor(manifest, state_store=state, event_store=event_store)
            report = supervisor.run_all_once()
            health_report = connector_health_report(
                state.list_prefix(HEALTH_KEY_PREFIX),
                stale_after_seconds=300,
                now=utc_now(),
            )
            with self.assertRaisesRegex(ConnectorManifestError, "no enabled"):
                supervisor.run_forever()
            count = event_store.count()
        self.assertEqual(report.status, "disabled")
        self.assertEqual(report.entries[0].execution_status, "disabled")
        self.assertEqual(health_report["status"], "disabled")
        self.assertEqual(count, 0)

    def test_failure_is_isolated_and_backoff_is_independent(self) -> None:
        (self.sources / "network.jsonl").write_text(_network_line(1), encoding="utf-8")
        bad_source = self.sources / "bad-source"
        bad_source.mkdir()
        manifest = load_connector_manifest(
            self._write_connector_manifest(
                [
                    self._connector("network-main", "network", "sources/network.jsonl", poll_interval=10),
                    self._connector("idp-bad", "idp", "sources/bad-source", poll_interval=2.5),
                ]
            )
        )
        current = [0.0]
        with SQLiteStateStore(self.state) as state, EventStore(self.events) as event_store:
            supervisor = ConnectorSupervisor(
                manifest,
                state_store=state,
                event_store=event_store,
                monotonic=lambda: current[0],
            )
            first = supervisor.run_due()
            wait = supervisor.seconds_until_due()
            with (self.sources / "network.jsonl").open("a", encoding="utf-8") as handle:
                handle.write(_network_line(2))
            current[0] = 5.0
            middle = supervisor.run_due()
            current[0] = 10.0
            second = supervisor.run_due()
            count = event_store.count()
        self.assertEqual(first.status, "failed")
        self.assertEqual(first.entries[0].health_state, "healthy")
        self.assertEqual(first.entries[1].execution_status, "failed")
        self.assertEqual(wait, 5.0)
        self.assertEqual([entry.spec.connector_id for entry in middle.entries], ["idp-bad"])
        self.assertEqual([entry.spec.connector_id for entry in second.entries], ["network-main"])
        self.assertEqual(count, 2)

    def test_failure_backoff_survives_runtime_restart(self) -> None:
        bad_source = self.sources / "bad-source"
        bad_source.mkdir()
        manifest = load_connector_manifest(
            self._write_connector_manifest(
                [self._connector("idp-bad", "idp", "sources/bad-source", poll_interval=2.5)]
            )
        )
        with SQLiteStateStore(self.state) as state, EventStore(self.events) as event_store:
            first = ConnectorSupervisor(
                manifest,
                state_store=state,
                event_store=event_store,
                monotonic=lambda: 0.0,
            )
            self.assertEqual(first.run_due().status, "failed")
        with SQLiteStateStore(self.state) as state, EventStore(self.events) as event_store:
            restarted = ConnectorSupervisor(
                manifest,
                state_store=state,
                event_store=event_store,
                monotonic=lambda: 10.0,
            )
            self.assertEqual(restarted.seconds_until_due(), 5.0)

    def test_runtime_lease_rejects_a_second_owner(self) -> None:
        manifest = load_connector_manifest(
            self._write_connector_manifest(
                [self._connector("idp-lease", "idp", "sources/idp-lease.jsonl")]
            )
        )
        with SQLiteStateStore(self.state) as state:
            first = ConnectorRuntimeLease(state, manifest, owner="owner-a", ttl_seconds=30)
            second = ConnectorRuntimeLease(state, manifest, owner="owner-b", ttl_seconds=30)
            self.assertTrue(first.acquire())
            self.assertFalse(second.acquire())
            first.release()
            self.assertTrue(second.acquire())
            second.release()


if __name__ == "__main__":
    unittest.main()
