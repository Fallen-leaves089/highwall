"""Real PostgreSQL regression tests for atomic control-plane audit writes."""

from __future__ import annotations

import os
import unittest
from datetime import datetime, timedelta

from fastapi.testclient import TestClient

try:
    from psycopg.types.json import Jsonb
except ImportError:  # Optional PostgreSQL extra is not installed in the default job.
    Jsonb = None  # type: ignore[assignment,misc]

from highwall_console_api.app import create_app
from highwall_console_api.config import Settings
from highwall_console_api.fixtures import load_bundle
from highwall_console_api.models import utc_now
from highwall_console_api.plans import compute_plan_hash
from highwall_console_api.repositories.control_postgres import PostgresWorkbenchControlStore
from highwall_console_api.repositories.live import LiveWorkbenchRepository
from highwall_console_api.services import SimulatedResponseExecutor
from tests.helpers import FIXTURE_DIR

TEST_DSN = os.environ.get("WORKBENCH_TEST_POSTGRES_DSN", "").strip()


@unittest.skipUnless(
    TEST_DSN and Jsonb is not None,
    "set WORKBENCH_TEST_POSTGRES_DSN and install the PostgreSQL extra",
)
class AtomicAuditPostgresTests(unittest.TestCase):
    tenant = "tenant-demo"

    def setUp(self) -> None:
        self.store = PostgresWorkbenchControlStore(TEST_DSN)
        self.bundle = load_bundle(FIXTURE_DIR)
        self.case = next(item for item in self.bundle.cases if item.case_id == "case-2026-0001")
        self.approval = next(item for item in self.bundle.approvals if item.approval_id == "apr-2026-0042")
        self.plan_sha256 = compute_plan_hash(self.approval)
        approved = next(item for item in self.bundle.approvals if item.approval_id == "apr-2026-0039")
        created_at = utc_now()
        expires_at = (
            datetime.fromisoformat(created_at.replace("Z", "+00:00"))
            + timedelta(days=1)
        ).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        extended = approved.model_copy(
            update={"created_at": created_at, "expires_at": expires_at}
        )
        self.approved = extended.model_copy(update={"plan_sha256": compute_plan_hash(extended)})
        self._drop_failure_hook()
        self._seed()

    def tearDown(self) -> None:
        self._drop_failure_hook()
        self.store.close()

    def _headers(self, subject: str, role: str) -> dict[str, str]:
        return {
            "x-live-user": subject,
            "x-forwarded-role": role,
            "x-forwarded-tenant": self.tenant,
        }

    def _client(self, *, simulated_executor: bool = False) -> TestClient:
        settings = Settings(
            mode="live",
            host="127.0.0.1",
            port=14093,
            trusted_identity_header="x-live-user",
            trusted_tenant_header="x-forwarded-tenant",
            postgres_dsn=TEST_DSN,
            audit_dsn=TEST_DSN,
        )
        repository = LiveWorkbenchRepository(control_store=self.store)
        app = create_app(settings, repository=repository)
        if simulated_executor:
            app.state.response_executor = SimulatedResponseExecutor()
        return TestClient(app, raise_server_exceptions=False)

    def _seed(self) -> None:
        with self.store._connection.transaction():
            with self.store._connection.cursor() as cursor:
                cursor.execute(
                    "TRUNCATE workbench_audit_log, workbench_saved_queries, "
                    "workbench_response_executions, workbench_approvals, workbench_cases"
                )
                cursor.execute(
                    """
                    INSERT INTO workbench_cases(
                        tenant_id, case_id, title, summary, advisory, severity, status, owner,
                        affected_entity_ids, evidence_count, created_at, updated_at, version
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        self.case.tenant_id,
                        self.case.case_id,
                        self.case.title,
                        self.case.summary,
                        self.case.advisory,
                        self.case.severity.value,
                        self.case.status.value,
                        self.case.owner,
                        Jsonb(self.case.affected_entity_ids),
                        self.case.evidence_count,
                        self.case.created_at,
                        self.case.updated_at,
                        self.case.version,
                    ),
                )
                cursor.execute(
                    """
                    INSERT INTO workbench_approvals(
                        tenant_id, approval_id, action_type, risk_level, target_ids, target_values,
                        reason, requested_by, plan_sha256, status, created_at, expires_at,
                        decided_at, decided_by, decision_comment, execution_status, impact_scope,
                        irreversible_risks
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                              %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        self.approval.tenant_id,
                        self.approval.approval_id,
                        self.approval.action_type,
                        self.approval.risk_level.value,
                        Jsonb(self.approval.target_ids),
                        Jsonb(self.approval.target_values),
                        self.approval.reason,
                        self.approval.requested_by,
                        self.approval.plan_sha256,
                        self.approval.status.value,
                        self.approval.created_at,
                        self.approval.expires_at,
                        self.approval.decided_at,
                        self.approval.decided_by,
                        self.approval.decision_comment,
                        self.approval.execution_status.value,
                        Jsonb(self.approval.impact_scope),
                        Jsonb(self.approval.irreversible_risks),
                    ),
                )
                cursor.execute(
                    """
                    INSERT INTO workbench_approvals(
                        tenant_id, approval_id, action_type, risk_level, target_ids, target_values,
                        reason, requested_by, plan_sha256, status, created_at, expires_at,
                        decided_at, decided_by, decision_comment, execution_status, impact_scope,
                        irreversible_risks
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                              %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        self.approved.tenant_id,
                        self.approved.approval_id,
                        self.approved.action_type,
                        self.approved.risk_level.value,
                        Jsonb(self.approved.target_ids),
                        Jsonb(self.approved.target_values),
                        self.approved.reason,
                        self.approved.requested_by,
                        self.approved.plan_sha256,
                        self.approved.status.value,
                        self.approved.created_at,
                        self.approved.expires_at,
                        self.approved.decided_at,
                        self.approved.decided_by,
                        self.approved.decision_comment,
                        self.approved.execution_status.value,
                        Jsonb(self.approved.impact_scope),
                        Jsonb(self.approved.irreversible_risks),
                    ),
                )

    def _install_failure_hook(self) -> None:
        with self.store._connection.transaction():
            with self.store._connection.cursor() as cursor:
                cursor.execute(
                    """
                    CREATE OR REPLACE FUNCTION reject_atomic_audit() RETURNS trigger AS $$
                    BEGIN
                        IF NEW.actor = 'rollback-analyst' THEN
                            RAISE EXCEPTION 'forced atomic audit failure';
                        END IF;
                        RETURN NEW;
                    END;
                    $$ LANGUAGE plpgsql
                    """
                )
                cursor.execute(
                    "CREATE TRIGGER reject_atomic_audit_trigger BEFORE INSERT ON workbench_audit_log "
                    "FOR EACH ROW EXECUTE FUNCTION reject_atomic_audit()"
                )

    def _drop_failure_hook(self) -> None:
        with self.store._connection.transaction():
            with self.store._connection.cursor() as cursor:
                cursor.execute("DROP TRIGGER IF EXISTS reject_atomic_audit_trigger ON workbench_audit_log")
                cursor.execute("DROP FUNCTION IF EXISTS reject_atomic_audit()")
                cursor.execute("DROP TRIGGER IF EXISTS reject_finish_audit_trigger ON workbench_audit_log")
                cursor.execute("DROP FUNCTION IF EXISTS reject_finish_audit()")

    def _case_state(self) -> dict[str, object]:
        with self.store._connection.transaction():
            with self.store._lock_cursor() as cursor:
                cursor.execute(
                    "SELECT owner, version FROM workbench_cases WHERE tenant_id = %s AND case_id = %s",
                    (self.tenant, self.case.case_id),
                )
                return dict(cursor.fetchone())

    def _execution_state(self, approval_id: str) -> dict[str, object]:
        with self.store._connection.transaction():
            with self.store._lock_cursor() as cursor:
                cursor.execute(
                    """
                    SELECT e.status, e.attempt, a.execution_status AS approval_status
                    FROM workbench_response_executions e
                    JOIN workbench_approvals a
                      ON a.tenant_id = e.tenant_id AND a.approval_id = e.approval_id
                    WHERE e.tenant_id = %s AND e.approval_id = %s
                    """,
                    (self.tenant, approval_id),
                )
                row = cursor.fetchone()
                return {} if row is None else dict(row)

    def _install_finish_failure_hook(self) -> None:
        with self.store._connection.transaction():
            with self.store._connection.cursor() as cursor:
                cursor.execute(
                    """
                    CREATE OR REPLACE FUNCTION reject_finish_audit() RETURNS trigger AS $$
                    BEGIN
                        IF NEW.actor = 'finish-failure' AND NEW.action = 'response.succeeded' THEN
                            RAISE EXCEPTION 'forced finish audit failure';
                        END IF;
                        RETURN NEW;
                    END;
                    $$ LANGUAGE plpgsql
                    """
                )
                cursor.execute("DROP TRIGGER IF EXISTS reject_finish_audit_trigger ON workbench_audit_log")
                cursor.execute(
                    "CREATE TRIGGER reject_finish_audit_trigger BEFORE INSERT ON workbench_audit_log "
                    "FOR EACH ROW EXECUTE FUNCTION reject_finish_audit()"
                )

    def test_successful_mutations_commit_with_their_audit_rows(self) -> None:
        with self._client() as client:
            case_response = client.patch(
                "/api/v1/cases/case-2026-0001",
                json={"owner": "atomic-ok"},
                headers=self._headers("atomic-analyst", "analyst"),
            )
            self.assertEqual(case_response.status_code, 200, case_response.text)

            approval_response = client.post(
                "/api/v1/approvals/apr-2026-0042/decision",
                json={
                    "decision": "reject",
                    "comment": "atomic approval test",
                    "plan_sha256": self.plan_sha256,
                },
                headers=self._headers("atomic-responder", "responder"),
            )
            self.assertEqual(approval_response.status_code, 200, approval_response.text)

            saved_response = client.post(
                "/api/v1/queries",
                json={
                    "name": "atomic saved query",
                    "parameters": {"tenant_id": self.tenant, "limit": 10},
                },
                headers=self._headers("atomic-analyst", "analyst"),
            )
            self.assertEqual(saved_response.status_code, 200, saved_response.text)

            audit_response = client.get(
                "/api/v1/audit",
                params={"limit": 20},
                headers=self._headers("atomic-admin", "admin"),
            )
            self.assertEqual(audit_response.status_code, 200, audit_response.text)
            actions = [row["action"] for row in audit_response.json()["data"]]
            self.assertEqual(actions, ["query.saved", "approval.rejected", "case.updated"])

        self.assertEqual(self._case_state(), {"owner": "atomic-ok", "version": 2})

    def test_an_audit_insert_failure_rolls_back_the_business_mutation(self) -> None:
        self._install_failure_hook()
        with self._client() as client:
            response = client.patch(
                "/api/v1/cases/case-2026-0001",
                json={"owner": "must-rollback"},
                headers=self._headers("rollback-analyst", "analyst"),
            )
        self.assertEqual(response.status_code, 503, response.text)
        self.assertEqual(response.json()["error"]["code"], "audit_store_unavailable")
        self.assertEqual(self._case_state(), {"owner": "unassigned", "version": 1})

    def test_a_refused_approval_is_audited_in_the_same_transaction(self) -> None:
        with self._client() as client:
            response = client.post(
                "/api/v1/approvals/apr-2026-0042/decision",
                json={
                    "decision": "approve",
                    "comment": "wrong plan hash test",
                    "plan_sha256": "sha256:" + "0" * 64,
                },
                headers=self._headers("atomic-responder", "responder"),
            )
            self.assertEqual(response.status_code, 409, response.text)

            audit_response = client.get(
                "/api/v1/audit",
                params={"scope": "approval"},
                headers=self._headers("atomic-admin", "admin"),
            )
            self.assertEqual(audit_response.status_code, 200, audit_response.text)
            entries = audit_response.json()["data"]
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0]["action"], "approval.refused")
            self.assertEqual(entries[0]["result"], "denied")
            self.assertIn("plan_hash_mismatch", entries[0]["new_summary"])

    def test_approved_response_execution_is_durable(self) -> None:
        plan_hash = compute_plan_hash(self.approved)
        with self._client(simulated_executor=True) as client:
            response = client.post(
                "/api/v1/approvals/apr-2026-0039/execute",
                json={
                    "plan_sha256": plan_hash,
                    "confirmation": f"execute:apr-2026-0039:{plan_hash}",
                },
                headers=self._headers("atomic-responder", "responder"),
            )
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(response.json()["data"]["execution"]["status"], "succeeded")

            audit_response = client.get(
                "/api/v1/audit",
                params={"scope": "response"},
                headers=self._headers("atomic-admin", "admin"),
            )
            actions = [item["action"] for item in audit_response.json()["data"]]
            self.assertEqual(actions, ["response.succeeded", "response.queued"])

        self.assertEqual(
            self._execution_state("apr-2026-0039"),
            {"status": "succeeded", "attempt": 1, "approval_status": "succeeded"},
        )

    def test_finish_audit_failure_leaves_a_durable_queued_obligation(self) -> None:
        self._install_finish_failure_hook()
        plan_hash = compute_plan_hash(self.approved)
        with self._client(simulated_executor=True) as client:
            response = client.post(
                "/api/v1/approvals/apr-2026-0039/execute",
                json={
                    "plan_sha256": plan_hash,
                    "confirmation": f"execute:apr-2026-0039:{plan_hash}",
                },
                headers=self._headers("finish-failure", "responder"),
            )
        self.assertEqual(response.status_code, 503, response.text)
        self.assertEqual(response.json()["error"]["code"], "audit_store_unavailable")
        self.assertEqual(
            self._execution_state("apr-2026-0039"),
            {"status": "queued", "attempt": 1, "approval_status": "queued"},
        )

    def test_begin_audit_failure_does_not_leave_an_execution_obligation(self) -> None:
        self._install_failure_hook()
        plan_hash = compute_plan_hash(self.approved)
        with self._client(simulated_executor=True) as client:
            response = client.post(
                "/api/v1/approvals/apr-2026-0039/execute",
                json={
                    "plan_sha256": plan_hash,
                    "confirmation": f"execute:apr-2026-0039:{plan_hash}",
                },
                headers=self._headers("rollback-analyst", "responder"),
            )
        self.assertEqual(response.status_code, 503, response.text)
        self.assertEqual(response.json()["error"]["code"], "audit_store_unavailable")
        self.assertEqual(self._execution_state("apr-2026-0039"), {})


if __name__ == "__main__":
    unittest.main()
