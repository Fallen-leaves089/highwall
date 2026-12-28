"""Mapping tests for the PostgreSQL workbench control-plane adapter."""

from __future__ import annotations

import unittest
from datetime import datetime, timezone

from highwall_console_api.repositories.control_postgres import (
    _approval_from_row,
    _case_from_row,
    _query_from_row,
)


class ControlPostgresMappingTests(unittest.TestCase):
    def test_case_row_maps_json_and_timestamps(self) -> None:
        created = datetime(2026, 12, 9, 0, 0, tzinfo=timezone.utc)
        record = _case_from_row(
            {
                "tenant_id": "tenant-demo",
                "case_id": "case-live-1",
                "title": "Live case",
                "summary": "Summary",
                "advisory": "Advisory",
                "severity": "high",
                "status": "open",
                "owner": "analyst",
                "affected_entity_ids": ["asset-1"],
                "evidence_count": 2,
                "created_at": created,
                "updated_at": created,
                "version": 3,
            }
        )
        self.assertEqual(record.case_id, "case-live-1")
        self.assertEqual(record.affected_entity_ids, ["asset-1"])
        self.assertEqual(record.created_at, "2026-12-09T00:00:00.000Z")

    def test_approval_and_query_rows_keep_structured_fields(self) -> None:
        created = datetime(2026, 12, 9, 0, 0, tzinfo=timezone.utc)
        approval = _approval_from_row(
            {
                "tenant_id": "tenant-demo",
                "approval_id": "apr-live-1",
                "action_type": "isolate",
                "risk_level": "R2",
                "target_ids": ["device-1"],
                "target_values": ["Device 1"],
                "reason": "test",
                "requested_by": "detector",
                "plan_sha256": "sha256:" + "a" * 64,
                "status": "pending",
                "created_at": created,
                "expires_at": created,
                "decided_at": None,
                "decided_by": None,
                "decision_comment": None,
                "execution_status": "not_started",
                "impact_scope": ["one host"],
                "irreversible_risks": [],
            }
        )
        query = _query_from_row(
            {
                "tenant_id": "tenant-demo",
                "query_id": "qry-live-1",
                "name": "live",
                "created_by": "analyst",
                "created_at": created,
                "updated_at": created,
                "parameters": {"limit": 25},
            }
        )
        self.assertEqual(approval.target_ids, ["device-1"])
        self.assertEqual(approval.risk_level.value, "R2")
        self.assertEqual(query.parameters, {"limit": 25})


if __name__ == "__main__":
    unittest.main()
