"""Typed response action gateway tests."""

from __future__ import annotations

import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from highwall_console_api.app import create_app
from highwall_console_api.fixtures import load_bundle
from highwall_console_api.models import ApprovalRecord, ExecutionStatus, RiskLevel
from highwall_console_api.plans import compute_plan_hash
from highwall_console_api.repositories.fixture import FixtureWorkbenchRepository
from highwall_console_api.services import RESPONSE_ACTION_TYPES, ResponseActionResult
from tests.helpers import FIXTURE_DIR, build_settings, role_headers

APPROVED_PLAN = "apr-2026-0039"


class CountingExecutor:
    def __init__(self) -> None:
        self.calls = 0

    @property
    def supported_actions(self) -> frozenset[str]:
        return RESPONSE_ACTION_TYPES

    def execute(self, approval: ApprovalRecord, execution: object) -> ResponseActionResult:
        self.calls += 1
        return ResponseActionResult(
            status=ExecutionStatus.succeeded,
            summary=f"executed {approval.approval_id} with {getattr(execution, 'execution_id')}",
        )


class FailingExecutor(CountingExecutor):
    def execute(self, approval: ApprovalRecord, execution: object) -> ResponseActionResult:
        self.calls += 1
        return ResponseActionResult(
            status=ExecutionStatus.failed,
            summary="adapter rejected the action",
            error_code="adapter_rejected",
        )


class RaisingExecutor(CountingExecutor):
    def execute(self, approval: ApprovalRecord, execution: object) -> ResponseActionResult:
        self.calls += 1
        raise RuntimeError("adapter transport failed after request submission")


def build_execution_client(
    *,
    simulated: bool = True,
    risk_level: RiskLevel | None = None,
) -> TestClient:
    bundle = load_bundle(FIXTURE_DIR)
    approvals: list[ApprovalRecord] = []
    for item in bundle.approvals:
        if item.approval_id != APPROVED_PLAN:
            approvals.append(item)
            continue
        policy_expiry = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat(
            timespec="milliseconds"
        ).replace("+00:00", "Z")
        updates: dict[str, object] = {"expires_at": policy_expiry}
        if risk_level is not None:
            updates["risk_level"] = risk_level
        extended = item.model_copy(update=updates)
        approvals.append(extended.model_copy(update={"plan_sha256": compute_plan_hash(extended)}))
    repository = FixtureWorkbenchRepository(replace(bundle, approvals=approvals))
    return TestClient(
        create_app(
            build_settings(response_executor="simulated" if simulated else "disabled"),
            repository=repository,
        ),
        raise_server_exceptions=False,
    )


class ResponseExecutionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client = build_execution_client()

    def _plan_hash(self) -> str:
        return str(self.client.get(f"/api/v1/approvals/{APPROVED_PLAN}").json()["data"]["plan_sha256"])

    def _body(self) -> dict[str, object]:
        plan_hash = self._plan_hash()
        return {
            "plan_sha256": plan_hash,
            "confirmation": f"execute:{APPROVED_PLAN}:{plan_hash}",
        }

    def test_responder_executes_an_approved_plan_with_the_simulator(self) -> None:
        self.assertTrue(
            self.client.get("/api/v1/session", headers=role_headers("responder")).json()["data"][
                "response_executor_available"
            ]
        )
        response = self.client.post(
            f"/api/v1/approvals/{APPROVED_PLAN}/execute",
            json=self._body(),
            headers=role_headers("responder"),
        )
        self.assertEqual(response.status_code, 200, response.text)
        payload = response.json()["data"]
        self.assertEqual(payload["execution_status"], "succeeded")
        self.assertTrue(payload["executor_enabled"])
        self.assertEqual(payload["execution"]["status"], "succeeded")
        self.assertEqual(payload["execution"]["attempt"], 1)
        self.assertTrue(payload["execution"]["execution_id"].startswith("act_"))

        reloaded = self.client.get(f"/api/v1/approvals/{APPROVED_PLAN}").json()["data"]
        self.assertEqual(reloaded["execution_status"], "succeeded")
        self.assertEqual(reloaded["execution"]["execution_id"], payload["execution"]["execution_id"])

        audit = self.client.get(
            "/api/v1/audit",
            params={"scope": "response"},
            headers=role_headers("admin"),
        ).json()["data"]
        self.assertEqual([item["action"] for item in audit], ["response.succeeded", "response.queued"])

    def test_duplicate_execution_does_not_call_the_adapter_again(self) -> None:
        executor = CountingExecutor()
        self.client.app.state.response_executor = executor
        first = self.client.post(
            f"/api/v1/approvals/{APPROVED_PLAN}/execute",
            json=self._body(),
            headers=role_headers("responder"),
        )
        second = self.client.post(
            f"/api/v1/approvals/{APPROVED_PLAN}/execute",
            json=self._body(),
            headers=role_headers("responder"),
        )
        self.assertEqual(first.status_code, 200, first.text)
        self.assertEqual(second.status_code, 200, second.text)
        self.assertEqual(executor.calls, 1)
        self.assertEqual(
            first.json()["data"]["execution"]["execution_id"],
            second.json()["data"]["execution"]["execution_id"],
        )
        audit = self.client.get(
            "/api/v1/audit",
            params={"scope": "response"},
            headers=role_headers("admin"),
        ).json()["data"]
        self.assertEqual(len(audit), 2)

    def test_executor_failure_is_persisted_and_audited(self) -> None:
        executor = FailingExecutor()
        self.client.app.state.response_executor = executor
        response = self.client.post(
            f"/api/v1/approvals/{APPROVED_PLAN}/execute",
            json=self._body(),
            headers=role_headers("responder"),
        )
        self.assertEqual(response.status_code, 200, response.text)
        payload = response.json()["data"]
        self.assertEqual(payload["execution_status"], "failed")
        self.assertEqual(payload["execution"]["error_code"], "adapter_rejected")
        audit = self.client.get(
            "/api/v1/audit",
            params={"scope": "response"},
            headers=role_headers("admin"),
        ).json()["data"]
        self.assertEqual([item["action"] for item in audit], ["response.failed", "response.queued"])

    def test_executor_exception_is_reported_as_unknown(self) -> None:
        executor = RaisingExecutor()
        self.client.app.state.response_executor = executor
        response = self.client.post(
            f"/api/v1/approvals/{APPROVED_PLAN}/execute",
            json=self._body(),
            headers=role_headers("responder"),
        )
        self.assertEqual(response.status_code, 200, response.text)
        payload = response.json()["data"]
        self.assertEqual(payload["execution_status"], "unknown")
        self.assertEqual(payload["execution"]["error_code"], "executor_exception")
        audit = self.client.get(
            "/api/v1/audit",
            params={"scope": "response"},
            headers=role_headers("admin"),
        ).json()["data"]
        self.assertEqual([item["action"] for item in audit], ["response.unknown", "response.queued"])

    def test_only_a_responder_can_execute(self) -> None:
        response = self.client.post(
            f"/api/v1/approvals/{APPROVED_PLAN}/execute",
            json=self._body(),
            headers=role_headers("analyst"),
        )
        self.assertEqual(response.status_code, 403)

    def test_pending_plans_cannot_be_executed(self) -> None:
        plan_hash = self.client.get("/api/v1/approvals/apr-2026-0041").json()["data"]["plan_sha256"]
        response = self.client.post(
            "/api/v1/approvals/apr-2026-0041/execute",
            json={
                "plan_sha256": plan_hash,
                "confirmation": f"execute:apr-2026-0041:{plan_hash}",
            },
            headers=role_headers("responder"),
        )
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()["error"]["code"], "approval_not_approved")

    def test_plan_hash_and_confirmation_must_match(self) -> None:
        body = self._body()
        wrong_hash = self.client.post(
            f"/api/v1/approvals/{APPROVED_PLAN}/execute",
            json={**body, "plan_sha256": "sha256:" + "0" * 64},
            headers=role_headers("responder"),
        )
        self.assertEqual(wrong_hash.status_code, 409)
        self.assertEqual(wrong_hash.json()["error"]["code"], "plan_hash_mismatch")

        wrong_confirmation = self.client.post(
            f"/api/v1/approvals/{APPROVED_PLAN}/execute",
            json={**body, "confirmation": "execute-now"},
            headers=role_headers("responder"),
        )
        self.assertEqual(wrong_confirmation.status_code, 422)
        self.assertEqual(wrong_confirmation.json()["error"]["code"], "response_confirmation_invalid")

    def test_executor_must_be_explicitly_enabled(self) -> None:
        client = build_execution_client(simulated=False)
        detail = client.get(f"/api/v1/approvals/{APPROVED_PLAN}").json()["data"]
        plan_hash = detail["plan_sha256"]
        response = client.post(
            f"/api/v1/approvals/{APPROVED_PLAN}/execute",
            json={
                "plan_sha256": plan_hash,
                "confirmation": f"execute:{APPROVED_PLAN}:{plan_hash}",
            },
            headers=role_headers("responder"),
        )
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()["error"]["code"], "response_executor_unavailable")
        self.assertFalse(detail["executor_enabled"])

    def test_r3_execution_requires_admin_and_irreversible_acknowledgement(self) -> None:
        client = build_execution_client(risk_level=RiskLevel.R3)
        detail = client.get(f"/api/v1/approvals/{APPROVED_PLAN}").json()["data"]
        plan_hash = detail["plan_sha256"]
        body = {
            "plan_sha256": plan_hash,
            "confirmation": f"execute:{APPROVED_PLAN}:{plan_hash}",
        }
        responder = client.post(
            f"/api/v1/approvals/{APPROVED_PLAN}/execute",
            json=body,
            headers=role_headers("responder"),
        )
        self.assertEqual(responder.status_code, 403)

        unacknowledged = client.post(
            f"/api/v1/approvals/{APPROVED_PLAN}/execute",
            json=body,
            headers=role_headers("admin"),
        )
        self.assertEqual(unacknowledged.status_code, 422)
        self.assertEqual(unacknowledged.json()["error"]["code"], "validation_failed")

        acknowledged = client.post(
            f"/api/v1/approvals/{APPROVED_PLAN}/execute",
            json={**body, "acknowledge_irreversible": True},
            headers=role_headers("admin"),
        )
        self.assertEqual(acknowledged.status_code, 200, acknowledged.text)
        self.assertEqual(acknowledged.json()["data"]["execution_status"], "succeeded")


if __name__ == "__main__":
    unittest.main()
