"""Typed response action catalog and policy validation tests."""

from __future__ import annotations

import unittest

from fastapi.testclient import TestClient

from highwall_console_api.action_catalog import validate_approval_policy
from highwall_console_api.plans import compute_plan_hash
from tests.helpers import build_client, role_headers


class ActionCatalogTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client: TestClient = build_client()
        self.repository = self.client.app.state.repository

    def test_catalog_and_valid_plan_policy_are_readable(self) -> None:
        catalog = self.client.get("/api/v1/action-catalog", headers=role_headers("viewer"))
        self.assertEqual(catalog.status_code, 200)
        actions = catalog.json()["data"]["actions"]
        self.assertEqual(
            [item["action_type"] for item in actions],
            [
                "quarantine_endpoint",
                "rotate_service_credential",
                "revoke_active_session",
            ],
        )
        policy = self.client.get(
            "/api/v1/approvals/apr-2026-0041/policy",
            headers=role_headers("viewer"),
        )
        self.assertEqual(policy.status_code, 200)
        self.assertTrue(policy.json()["data"]["valid"])
        self.assertEqual(policy.json()["data"]["definition"]["risk_level"], "R2")

    def test_policy_validation_detects_target_and_ttl_violations(self) -> None:
        approval = self.repository.get_approval("apr-2026-0041")
        invalid = approval.model_copy(
            update={
                "target_ids": ["user-wrong-target"],
                "expires_at": "2027-12-01T00:00:00.000Z",
            }
        )
        report = validate_approval_policy(invalid)
        codes = {item["code"] for item in report["violations"]}
        self.assertFalse(report["valid"])
        self.assertIn("target_type_mismatch", codes)
        self.assertIn("ttl_exceeds_limit", codes)

    def test_approving_an_invalid_plan_is_refused_and_audited(self) -> None:
        original = self.repository.get_approval("apr-2026-0041")
        invalid = original.model_copy(
            update={
                "approval_id": "apr-invalid-policy",
                "target_ids": ["user-wrong-target"],
                "target_values": ["user-wrong-target"],
            }
        )
        self.repository._approvals[invalid.approval_id] = invalid
        response = self.client.post(
            "/api/v1/approvals/apr-invalid-policy/decision",
            json={
                "decision": "approve",
                "comment": "Approve invalid action",
                "plan_sha256": compute_plan_hash(invalid),
            },
            headers=role_headers("responder"),
        )
        self.assertEqual(response.status_code, 422)
        self.assertEqual(response.json()["error"]["code"], "response_policy_violation")
        self.assertEqual(
            self.repository.get_approval("apr-invalid-policy").status.value,
            "pending",
        )
        audit = self.client.get(
            "/api/v1/audit",
            params={"scope": "approval", "object_id": "apr-invalid-policy"},
            headers=role_headers("admin"),
        ).json()["data"]
        self.assertEqual(audit[0]["action"], "approval.refused")
        self.assertIn("response_policy_violation", audit[0]["new_summary"])

    def test_plan_preview_and_idempotent_creation(self) -> None:
        body = {
            "tenant_id": "tenant-demo",
            "action_type": "quarantine_endpoint",
            "target_ids": ["device-lt-4412"],
            "target_values": ["device-lt-4412"],
            "reason": "Contain suspicious device",
            "ttl_seconds": 3600,
            "impact_scope": ["Device is isolated"],
            "irreversible_risks": [],
        }
        preview = self.client.post(
            "/api/v1/approvals/plans/preview",
            json=body,
            headers=role_headers("analyst"),
        )
        self.assertEqual(preview.status_code, 200, preview.text)
        self.assertTrue(preview.json()["data"]["valid"])
        self.assertTrue(preview.json()["data"]["final_plan_requires_submission"])

        headers = {**role_headers("analyst"), "x-request-id": "req_plan_create_001"}
        first = self.client.post("/api/v1/approvals", json=body, headers=headers)
        self.assertEqual(first.status_code, 200, first.text)
        first_data = first.json()["data"]
        self.assertTrue(first_data["created"])
        self.assertEqual(first_data["approval"]["status"], "pending")
        self.assertTrue(first_data["approval"]["plan_sha256"].startswith("sha256:"))

        second = self.client.post("/api/v1/approvals", json=body, headers=headers)
        self.assertEqual(second.status_code, 200, second.text)
        self.assertFalse(second.json()["data"]["created"])
        self.assertEqual(
            second.json()["data"]["approval"]["approval_id"],
            first_data["approval"]["approval_id"],
        )

        changed = self.client.post(
            "/api/v1/approvals",
            json={**body, "ttl_seconds": 7200},
            headers=headers,
        )
        self.assertEqual(changed.status_code, 409)
        self.assertEqual(changed.json()["error"]["code"], "idempotency_key_reused")

        audit = self.client.get(
            "/api/v1/audit",
            params={"scope": "approval", "object_id": first_data["approval"]["approval_id"]},
            headers=role_headers("admin"),
        ).json()["data"]
        self.assertEqual([item["action"] for item in audit], ["approval.created"])

    def test_invalid_plan_cannot_be_submitted(self) -> None:
        response = self.client.post(
            "/api/v1/approvals",
            json={
                "action_type": "rotate_service_credential",
                "target_ids": ["user-service-acct"],
                "reason": "Rotate credential",
                "ttl_seconds": 3600,
                "irreversible_risks": [],
            },
            headers={**role_headers("analyst"), "x-request-id": "req_invalid_plan_001"},
        )
        self.assertEqual(response.status_code, 422)
        self.assertEqual(response.json()["error"]["code"], "response_policy_violation")


if __name__ == "__main__":
    unittest.main()
