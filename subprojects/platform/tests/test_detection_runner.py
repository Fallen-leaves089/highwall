"""Durable detection runner tests."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from highwall_platform.detection_runner import DetectionRunner, DetectionRunnerError
from highwall_platform.detection_store import DetectionStore
from highwall_platform.event import build_event
from highwall_platform.query import SQLiteEventQueryService
from highwall_platform.store import EventStore


def _scan_events(count: int = 5):
    return [
        build_event(
            event_id=f"evt_runner{index:04d}",
            tenant_id="tenant_demo",
            source_id="edge-main",
            source_type="highwall.edge",
            event_class="policy_decision",
            observed_at=f"2026-12-10T15:00:{index:02d}.000Z",
            entities={"asset": "asset_web"},
            extensions={"highwall": {"status": 404, "path": f"/missing/{index}", "client_ip": "203.0.113.10"}},
        )
        for index in range(count)
    ]


class DetectionRunnerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.event_path = Path(self.temp.name) / "events.sqlite3"
        self.detection_path = Path(self.temp.name) / "detections.sqlite3"
        with EventStore(self.event_path) as store:
            store.put_many(_scan_events())

    def test_runner_advances_checkpoint_and_does_not_duplicate(self) -> None:
        with SQLiteEventQueryService(self.event_path) as source, DetectionStore(self.detection_path) as store:
            runner = DetectionRunner(source, store, tenant_id="tenant_demo")
            first = runner.run_once()
            self.assertEqual(first.new_events, 5)
            self.assertEqual(len(first.run.findings), 1)
            self.assertIsNotNone(first.checkpoint)
            self.assertEqual(len(store.list_findings(tenant_id="tenant_demo")), 1)

            second = runner.run_once()
            self.assertEqual(second.new_events, 0)
            self.assertEqual(second.evaluated_events, 5)
            self.assertIsNotNone(second.run)
            self.assertEqual(len(store.list_findings(tenant_id="tenant_demo")), 1)

    def test_late_event_inside_lookback_updates_finding_evidence(self) -> None:
        with SQLiteEventQueryService(self.event_path) as source, DetectionStore(self.detection_path) as store:
            runner = DetectionRunner(source, store, tenant_id="tenant_demo")
            runner.run_once()
            late = build_event(
                event_id="evt_runnerlate",
                tenant_id="tenant_demo",
                source_id="edge-main",
                source_type="highwall.edge",
                event_class="policy_decision",
                observed_at="2026-12-10T15:00:01.000Z",
                entities={"asset": "asset_web"},
                extensions={"highwall": {"status": 403, "path": "/late", "client_ip": "203.0.113.10"}},
            )
        with EventStore(self.event_path) as event_store:
            event_store.put(late)
        with SQLiteEventQueryService(self.event_path) as source, DetectionStore(self.detection_path) as store:
            runner = DetectionRunner(source, store, tenant_id="tenant_demo")
            result = runner.run_once()
            self.assertEqual(result.new_events, 0)
            self.assertIsNotNone(result.run)
            findings = store.list_findings(tenant_id="tenant_demo")
            self.assertEqual(len(findings), 1)
            self.assertGreaterEqual(len(findings[0].evidence), 6)

    def test_checkpoint_survives_reopen(self) -> None:
        with SQLiteEventQueryService(self.event_path) as source, DetectionStore(self.detection_path) as store:
            runner = DetectionRunner(source, store, tenant_id="tenant_demo")
            result = runner.run_once()
            checkpoint = result.checkpoint
        with DetectionStore(self.detection_path) as store:
            self.assertEqual(store.get_checkpoint(tenant_id="tenant_demo"), checkpoint)

    def test_empty_batch_returns_without_creating_a_run(self) -> None:
        with SQLiteEventQueryService(self.event_path) as source, DetectionStore(self.detection_path) as store:
            source.query_events = mock.Mock(return_value=[])
            runner = DetectionRunner(source, store, tenant_id="tenant_demo")
            result = runner.run_once()
            self.assertEqual(result.evaluated_events, 0)
            self.assertEqual(result.new_events, 0)
            self.assertIsNone(result.run)
            self.assertFalse(result.has_more)

    def test_run_forever_stops_after_a_result_and_calls_sleep(self) -> None:
        results = []
        with SQLiteEventQueryService(self.event_path) as source, DetectionStore(self.detection_path) as store:
            runner = DetectionRunner(
                source,
                store,
                tenant_id="tenant_demo",
                poll_interval_seconds=0.5,
            )
            with mock.patch("highwall_platform.detection_runner.time.sleep") as sleep:
                runner.run_forever(
                    stop_requested=lambda: bool(results),
                    on_result=results.append,
                )
            self.assertEqual(len(results), 1)
            sleep.assert_called_once_with(0.5)

    def test_configuration_rejects_out_of_range_values(self) -> None:
        cases = [
            ({"tenant_id": ""}, "tenant_id"),
            ({"tenant_id": "tenant_demo", "batch_size": 0}, "batch_size"),
            ({"tenant_id": "tenant_demo", "batch_size": 10001}, "batch_size"),
            ({"tenant_id": "tenant_demo", "lookback_seconds": 59}, "lookback_seconds"),
            ({"tenant_id": "tenant_demo", "lookback_seconds": 604801}, "lookback_seconds"),
            ({"tenant_id": "tenant_demo", "poll_interval_seconds": 0.4}, "poll_interval_seconds"),
            ({"tenant_id": "tenant_demo", "poll_interval_seconds": 3600.1}, "poll_interval_seconds"),
            ({"tenant_id": "tenant_demo", "lookback_seconds": 60}, "largest rule window"),
        ]
        for kwargs, message in cases:
            with self.subTest(kwargs=kwargs):
                with self.assertRaisesRegex(DetectionRunnerError, message):
                    DetectionRunner(object(), object(), **kwargs)


if __name__ == "__main__":
    unittest.main()
