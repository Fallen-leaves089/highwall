"""Fail-closed and row-mapping tests for persistent audit storage."""

from __future__ import annotations

import unittest
from datetime import datetime, timezone

from fastapi.testclient import TestClient

from highwall_console_api.audit_postgres import AuditStoreError, _entry_from_row
from highwall_console_api.services import ReplayExecution, TimelineEvent
from tests.helpers import build_client, role_headers


class UnavailableAudit:
    """Audit double that refuses every operation."""

    def __init__(self) -> None:
        self.ensure_calls = 0
        self.record_calls = 0

    def ensure_available(self) -> None:
        self.ensure_calls += 1
        raise AuditStoreError("audit storage is unavailable")

    def record(self, **_: object) -> None:
        self.record_calls += 1
        raise AssertionError("an unavailable audit store must not be asked to record")

    def list(self, **_: object) -> list[object]:
        raise AssertionError("an unavailable audit store cannot be queried")


class CountingExecutor:
    def __init__(self) -> None:
        self.calls = 0

    def execute(self, events: list[TimelineEvent], *, plan_sha256: str) -> ReplayExecution:
        self.calls += 1
        return ReplayExecution(matched=len(events), replayed=len(events), duplicates=0)


class AuditFailClosedTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client: TestClient = build_client()
        self.audit = UnavailableAudit()
        self.client.app.state.audit = self.audit

    def _assert_unavailable(self, response: object) -> None:
        self.assertEqual(response.status_code, 503)  # type: ignore[attr-defined]
        self.assertEqual(response.json()["error"]["code"], "audit_store_unavailable")  # type: ignore[attr-defined]
        self.assertEqual(self.audit.record_calls, 0)

    def test_case_mutation_is_refused_before_the_state_changes(self) -> None:
        repository = self.client.app.state.repository
        before = repository.get_case("case-2026-0001", tenant_ids=("tenant-demo",))
        response = self.client.patch(
            "/api/v1/cases/case-2026-0001",
            json={"owner": "must-not-apply"},
            headers=role_headers("analyst"),
        )
        self._assert_unavailable(response)
        after = repository.get_case("case-2026-0001", tenant_ids=("tenant-demo",))
        self.assertEqual(after.owner, before.owner)
        self.assertEqual(after.version, before.version)
        self.assertEqual(self.audit.ensure_calls, 1)

    def test_approval_decision_is_refused_before_the_state_changes(self) -> None:
        detail = self.client.get("/api/v1/approvals/apr-2026-0042").json()["data"]
        response = self.client.post(
            "/api/v1/approvals/apr-2026-0042/decision",
            json={
                "decision": "reject",
                "comment": "must not apply",
                "plan_sha256": detail["plan_sha256"],
            },
            headers=role_headers("responder"),
        )
        self._assert_unavailable(response)
        reloaded = self.client.get("/api/v1/approvals/apr-2026-0042").json()["data"]
        self.assertEqual(reloaded["status"], "pending")
        self.assertEqual(self.audit.ensure_calls, 1)

    def test_saved_query_is_refused_before_the_state_changes(self) -> None:
        response = self.client.post(
            "/api/v1/queries",
            json={"name": "must-not-save", "parameters": {"tenant_id": "tenant-demo"}},
            headers=role_headers("analyst"),
        )
        self._assert_unavailable(response)
        listed = self.client.get("/api/v1/queries", headers=role_headers("analyst")).json()["data"]
        self.assertNotIn("must-not-save", {item["name"] for item in listed})
        self.assertEqual(self.audit.ensure_calls, 1)

    def test_export_requires_available_audit_storage(self) -> None:
        response = self.client.post(
            "/api/v1/query/export",
            json={"tenant_id": "tenant-demo", "max_rows": 5},
            headers=role_headers("analyst"),
        )
        self._assert_unavailable(response)
        self.assertEqual(self.audit.ensure_calls, 1)

    def test_replay_preview_requires_available_audit_storage(self) -> None:
        response = self.client.post(
            "/api/v1/replays/preview",
            json={"tenant_id": "tenant-demo", "limit": 10},
            headers=role_headers("analyst"),
        )
        self._assert_unavailable(response)
        self.assertEqual(self.audit.ensure_calls, 1)

    def test_real_replay_is_refused_before_the_executor_runs(self) -> None:
        executor = CountingExecutor()
        self.client.app.state.replay_executor = executor
        response = self.client.post(
            "/api/v1/replays",
            json={
                "tenant_id": "tenant-demo",
                "dry_run": False,
                "limit": 10,
                "confirmation": "sha256:not-reached",
            },
            headers=role_headers("responder"),
        )
        self._assert_unavailable(response)
        self.assertEqual(executor.calls, 0)
        self.assertEqual(self.audit.ensure_calls, 1)


class PostgresAuditMappingTests(unittest.TestCase):
    def test_database_row_maps_to_the_public_audit_contract(self) -> None:
        created_at = datetime(2026, 12, 9, 12, 34, 56, 789000, tzinfo=timezone.utc)
        entry = _entry_from_row(
            {
                "audit_id": "aud_test",
                "request_id": "req_test",
                "actor": "operator",
                "role": "admin",
                "action": "case.updated",
                "scope": "case",
                "object_id": "case-1",
                "old_summary": "owner=unassigned",
                "new_summary": "owner=analyst",
                "result": "success",
                "created_at": created_at,
            }
        )
        self.assertEqual(
            entry.to_dict(),
            {
                "audit_id": "aud_test",
                "request_id": "req_test",
                "actor": "operator",
                "role": "admin",
                "action": "case.updated",
                "scope": "case",
                "object_id": "case-1",
                "old_summary": "owner=unassigned",
                "new_summary": "owner=analyst",
                "result": "success",
                "created_at": "2026-12-09T12:34:56.789Z",
            },
        )


if __name__ == "__main__":
    unittest.main()
