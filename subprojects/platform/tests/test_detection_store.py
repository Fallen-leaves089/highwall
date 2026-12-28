"""Persistence tests for detection findings and case drafts."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from highwall_platform.detection import DetectionEngine
from highwall_platform.detection_store import DetectionStore
from highwall_platform.event import build_event


def _scan_events(tenant_id: str = "tenant_demo"):
    return [
        build_event(
            event_id=f"evt_store{index:04d}",
            tenant_id=tenant_id,
            source_id="edge-main",
            source_type="highwall.edge",
            event_class="policy_decision",
            observed_at=f"2026-12-10T11:00:{index:02d}.000Z",
            entities={"asset": "asset_web"},
            extensions={"highwall": {"status": 404, "path": f"/missing/{index}", "client_ip": "203.0.113.10"}},
        )
        for index in range(5)
    ]


def _shell_event():
    return build_event(
        event_id="evt_store_shell",
        tenant_id="tenant_demo",
        source_id="edr-main",
        source_type="edr",
        event_class="process_activity",
        observed_at="2026-12-10T11:00:05.000Z",
        entities={"asset": "asset_web"},
        extensions={"edr": {"parent_name": "w3wp.exe", "process_name": "powershell.exe"}},
    )


class DetectionStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "detections.sqlite3"

    def test_findings_and_drafts_survive_reopen(self) -> None:
        run = DetectionEngine().evaluate(_scan_events(), tenant_id="tenant_demo")
        with DetectionStore(self.path) as store:
            store.put_run(run)
            self.assertEqual(store.health()["findings"], 1)
            self.assertEqual(store.health()["case_drafts"], 0)
        with DetectionStore(self.path) as store:
            findings = store.list_findings(tenant_id="tenant_demo")
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].finding_id, run.findings[0].finding_id)
            self.assertEqual(findings[0].rule_id, "HW-APT-T1595-001")

    def test_tenant_filter_prevents_cross_tenant_reads(self) -> None:
        with DetectionStore(self.path) as store:
            run_a = DetectionEngine().evaluate(_scan_events("tenant_a"), tenant_id="tenant_a")
            run_b = DetectionEngine().evaluate(_scan_events("tenant_b"), tenant_id="tenant_b")
            store.put_run(run_a)
            store.put_run(run_b)
            self.assertEqual(len(store.list_findings(tenant_id="tenant_a")), 1)
            self.assertEqual(len(store.list_findings(tenant_id="tenant_b")), 1)
            self.assertEqual(store.list_findings(tenant_id="tenant_c"), [])

    def test_upsert_is_idempotent(self) -> None:
        run = DetectionEngine().evaluate(_scan_events(), tenant_id="tenant_demo")
        with DetectionStore(self.path) as store:
            store.put_run(run)
            store.put_run(run)
            self.assertEqual(store.health()["findings"], 1)

    def test_case_draft_persists_and_reloads(self) -> None:
        run = DetectionEngine().evaluate(_scan_events() + [_shell_event()], tenant_id="tenant_demo")
        self.assertEqual(len(run.case_drafts), 1)
        with DetectionStore(self.path) as store:
            store.put_run(run)
            self.assertEqual(store.health()["case_drafts"], 1)
        with DetectionStore(self.path) as store:
            drafts = store.list_case_drafts(tenant_id="tenant_demo")
            self.assertEqual(len(drafts), 1)
            self.assertEqual(drafts[0].case_draft_id, run.case_drafts[0].case_draft_id)
            self.assertEqual(drafts[0].severity, "critical")


if __name__ == "__main__":
    unittest.main()
