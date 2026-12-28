"""Approval queue, decision and audit tests."""

from __future__ import annotations

import unittest
from dataclasses import replace

from fastapi.testclient import TestClient

from highwall_console_api.app import create_app
from highwall_console_api.fixtures import load_bundle
from highwall_console_api.repositories.fixture import FixtureWorkbenchRepository
from tests.helpers import FIXTURE_DIR, build_client, build_settings, role_headers


class ApprovalQueueTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client: TestClient = build_client()

    def test_pending_queue_lists_typed_plans(self) -> None:
        payload = self.client.get("/api/v1/approvals", params={"status": "pending"}).json()
        self.assertGreaterEqual(payload["meta"]["total"], 2)
        risks = {item["risk_level"] for item in payload["data"]}
        self.assertIn("R1", risks)
        self.assertIn("R2", risks)
        for item in payload["data"]:
            for field in (
                "action_type",
                "risk_level",
                "target_ids",
                "requested_by",
                "reason",
                "plan_sha256",
                "created_at",
                "expires_at",
            ):
                self.assertIn(field, item)

    def test_targets_use_stable_identifiers(self) -> None:
        payload = self.client.get("/api/v1/approvals", params={"status": "pending"}).json()
        for item in payload["data"]:
            self.assertTrue(item["target_ids"])
            for target in item["target_ids"]:
                self.assertRegex(target, r"^[A-Za-z0-9][A-Za-z0-9_.:-]*$")
            self.assertTrue(item["target_values"])

    def test_approval_detail_exposes_impact_and_risk(self) -> None:
        payload = self.client.get("/api/v1/approvals/apr-2026-0041").json()["data"]
        self.assertTrue(payload["impact_scope"])
        self.assertTrue(payload["irreversible_risks"])
        self.assertTrue(payload["plan_sha256"].startswith("sha256:"))

    def test_approval_not_found(self) -> None:
        response = self.client.get("/api/v1/approvals/apr-does-not-exist")
        self.assertEqual(response.status_code, 404)

    def test_unknown_status_filter_is_rejected(self) -> None:
        response = self.client.get("/api/v1/approvals", params={"status": "unknown"})
        self.assertEqual(response.status_code, 422)


class ApprovalDecisionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client: TestClient = build_client()

    def _plan_hash(self, approval_id: str) -> str:
        payload = self.client.get(f"/api/v1/approvals/{approval_id}").json()["data"]
        return str(payload["plan_sha256"])

    def test_viewer_cannot_decide(self) -> None:
        response = self.client.post(
            "/api/v1/approvals/apr-2026-0042/decision",
            json={"decision": "reject", "comment": "not allowed", "plan_sha256": self._plan_hash("apr-2026-0042")},
            headers=role_headers("viewer"),
        )
        self.assertEqual(response.status_code, 403)

    def test_analyst_cannot_decide(self) -> None:
        response = self.client.post(
            "/api/v1/approvals/apr-2026-0042/decision",
            json={"decision": "reject", "comment": "not allowed", "plan_sha256": self._plan_hash("apr-2026-0042")},
            headers=role_headers("analyst"),
        )
        self.assertEqual(response.status_code, 403)

    def test_responder_can_reject_with_a_comment(self) -> None:
        response = self.client.post(
            "/api/v1/approvals/apr-2026-0042/decision",
            json={
                "decision": "reject",
                "comment": "Rotation would break the nightly pipeline without a maintenance window.",
                "plan_sha256": self._plan_hash("apr-2026-0042"),
            },
            headers=role_headers("responder"),
        )
        self.assertEqual(response.status_code, 200)
        payload = response.json()["data"]
        self.assertEqual(payload["status"], "rejected")
        self.assertEqual(payload["decided_by"], "demo-responder")
        self.assertTrue(payload["decided_at"])
        self.assertTrue(payload["decision_comment"])

    def test_decision_survives_a_reload(self) -> None:
        self.client.post(
            "/api/v1/approvals/apr-2026-0042/decision",
            json={"decision": "approve", "comment": "Approved for the maintenance window.", "plan_sha256": self._plan_hash("apr-2026-0042")},
            headers=role_headers("responder"),
        )
        reloaded = self.client.get("/api/v1/approvals/apr-2026-0042").json()["data"]
        self.assertEqual(reloaded["status"], "approved")
        self.assertEqual(reloaded["decision_comment"], "Approved for the maintenance window.")

    def test_decision_is_audited(self) -> None:
        self.client.post(
            "/api/v1/approvals/apr-2026-0041/decision",
            json={"decision": "reject", "comment": "Forensic review first.", "plan_sha256": self._plan_hash("apr-2026-0041")},
            headers=role_headers("responder"),
        )
        audit = self.client.get(
            "/api/v1/audit",
            params={"scope": "approval", "object_id": "apr-2026-0041"},
            headers=role_headers("admin"),
        ).json()
        self.assertGreaterEqual(audit["meta"]["total"], 1)
        self.assertEqual(audit["data"][0]["action"], "approval.rejected")

    def test_plan_hash_mismatch_is_rejected(self) -> None:
        response = self.client.post(
            "/api/v1/approvals/apr-2026-0041/decision",
            json={"decision": "approve", "comment": "Looks fine.", "plan_sha256": "sha256:" + "0" * 64},
            headers=role_headers("responder"),
        )
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()["error"]["code"], "plan_hash_mismatch")

    def test_second_decision_is_rejected(self) -> None:
        plan_hash = self._plan_hash("apr-2026-0041")
        first = self.client.post(
            "/api/v1/approvals/apr-2026-0041/decision",
            json={"decision": "approve", "comment": "Approved.", "plan_sha256": plan_hash},
            headers=role_headers("responder"),
        )
        self.assertEqual(first.status_code, 200)
        second = self.client.post(
            "/api/v1/approvals/apr-2026-0041/decision",
            json={"decision": "reject", "comment": "Changed my mind.", "plan_sha256": plan_hash},
            headers=role_headers("responder"),
        )
        self.assertEqual(second.status_code, 409)
        self.assertEqual(second.json()["error"]["code"], "already_decided")

    def test_comment_is_required(self) -> None:
        response = self.client.post(
            "/api/v1/approvals/apr-2026-0041/decision",
            json={"decision": "approve", "comment": "   ", "plan_sha256": self._plan_hash("apr-2026-0041")},
            headers=role_headers("responder"),
        )
        self.assertEqual(response.status_code, 422)

    def test_approval_and_execution_status_are_separate(self) -> None:
        payload = self.client.get("/api/v1/approvals/apr-2026-0039").json()["data"]
        self.assertEqual(payload["status"], "approved")
        self.assertEqual(payload["execution_status"], "not_started")
        self.assertFalse(payload["executor_enabled"])

    def test_unknown_decision_value_is_rejected(self) -> None:
        response = self.client.post(
            "/api/v1/approvals/apr-2026-0041/decision",
            json={"decision": "execute", "comment": "run it", "plan_sha256": self._plan_hash("apr-2026-0041")},
            headers=role_headers("responder"),
        )
        self.assertEqual(response.status_code, 422)


class RefusedDecisionAuditTests(unittest.TestCase):
    """Every refused decision has to leave an audit trace."""

    def setUp(self) -> None:
        self.client: TestClient = build_client()

    def _plan_hash(self, approval_id: str) -> str:
        payload = self.client.get(f"/api/v1/approvals/{approval_id}").json()["data"]
        return str(payload["plan_sha256"])

    def _audit(self) -> list[dict[str, object]]:
        audit = self.client.get(
            "/api/v1/audit",
            params={"scope": "approval"},
            headers=role_headers("admin"),
        ).json()
        return list(audit["data"])

    def test_a_hash_mismatch_is_audited(self) -> None:
        response = self.client.post(
            "/api/v1/approvals/apr-2026-0041/decision",
            json={"decision": "approve", "comment": "Looks fine.", "plan_sha256": "sha256:" + "0" * 64},
            headers=role_headers("responder"),
        )
        self.assertEqual(response.status_code, 409)
        entries = self._audit()
        self.assertTrue(entries)
        self.assertEqual(entries[0]["action"], "approval.refused")
        self.assertIn("plan_hash_mismatch", str(entries[0]["new_summary"]))
        self.assertEqual(entries[0]["result"], "denied")

    def test_a_second_decision_is_audited(self) -> None:
        plan_hash = self._plan_hash("apr-2026-0041")
        first = self.client.post(
            "/api/v1/approvals/apr-2026-0041/decision",
            json={"decision": "approve", "comment": "Approved.", "plan_sha256": plan_hash},
            headers=role_headers("responder"),
        )
        self.assertEqual(first.status_code, 200)
        second = self.client.post(
            "/api/v1/approvals/apr-2026-0041/decision",
            json={"decision": "reject", "comment": "Changed my mind.", "plan_sha256": plan_hash},
            headers=role_headers("responder"),
        )
        self.assertEqual(second.status_code, 409)
        entries = self._audit()
        self.assertEqual(entries[0]["action"], "approval.refused")
        self.assertIn("already_decided", str(entries[0]["new_summary"]))

    def test_an_expired_plan_is_audited(self) -> None:
        bundle = load_bundle(FIXTURE_DIR)
        approvals = [
            item.model_copy(update={"expires_at": "2026-01-01T00:00:00.000Z"})
            if item.approval_id == "apr-2026-0041"
            else item
            for item in bundle.approvals
        ]
        expired_bundle = replace(bundle, approvals=approvals)
        client: TestClient = TestClient(
            create_app(build_settings(), repository=FixtureWorkbenchRepository(expired_bundle)),
            raise_server_exceptions=False,
        )
        plan_hash = client.get("/api/v1/approvals/apr-2026-0041").json()["data"]["plan_sha256"]
        response = client.post(
            "/api/v1/approvals/apr-2026-0041/decision",
            json={"decision": "approve", "comment": "Too late.", "plan_sha256": plan_hash},
            headers=role_headers("responder"),
        )
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()["error"]["code"], "approval_expired")

        audit = client.get("/api/v1/audit", params={"scope": "approval"}, headers=role_headers("admin")).json()
        entries = list(audit["data"])
        self.assertTrue(entries)
        self.assertEqual(entries[0]["action"], "approval.refused")
        self.assertIn("approval_expired", str(entries[0]["new_summary"]))

        reloaded = client.get("/api/v1/approvals/apr-2026-0041").json()["data"]
        self.assertEqual(reloaded["status"], "expired")

    def test_the_decision_comment_is_part_of_the_audit_entry(self) -> None:
        self.client.post(
            "/api/v1/approvals/apr-2026-0042/decision",
            json={
                "decision": "reject",
                "comment": "Rotation would break the nightly pipeline.",
                "plan_sha256": self._plan_hash("apr-2026-0042"),
            },
            headers=role_headers("responder"),
        )
        entries = self._audit()
        self.assertTrue(entries)
        self.assertEqual(entries[0]["action"], "approval.rejected")
        self.assertIn("Rotation would break the nightly pipeline.", str(entries[0]["new_summary"]))

    def test_a_refused_permission_is_audited(self) -> None:
        response = self.client.post(
            "/api/v1/approvals/apr-2026-0041/decision",
            json={"decision": "approve", "comment": "not allowed", "plan_sha256": self._plan_hash("apr-2026-0041")},
            headers=role_headers("viewer"),
        )
        self.assertEqual(response.status_code, 403)
        entries = self._audit()
        self.assertTrue(entries)
        self.assertEqual(entries[0]["action"], "approval.refused")


if __name__ == "__main__":
    unittest.main()
