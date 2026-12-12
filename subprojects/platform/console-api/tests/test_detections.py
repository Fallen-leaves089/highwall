"""Detection finding and case-draft API tests."""

from __future__ import annotations

import unittest

from fastapi.testclient import TestClient

from highwall_console_api.detection_repository import CampaignStateError
from tests.helpers import build_client, role_headers


class FakeDetectionRepository:
    available = True

    def __init__(self) -> None:
        self.findings = [
            {
                "finding_id": "finding_test",
                "tenant_id": "tenant-demo",
                "rule_id": "HW-APT-T1595-001",
                "priority": "P0",
                "window_start": "2026-12-10T10:00:00.000Z",
                "event_ids": ["event_test"],
                "evidence": [
                    {
                        "event_id": "event_test",
                        "observed_at": "2026-12-10T10:00:00.000Z",
                        "source_id": "edr-main",
                        "event_class": "process_activity",
                    }
                ],
                "techniques": ["T1595"],
                "tactics": ["reconnaissance"],
            }
        ]
        self.drafts = [
            {
                "case_draft_id": "case_draft_test",
                "tenant_id": "tenant-demo",
                "title": "Multi-stage activity involving asset-web",
                "summary": "Correlated findings: HW-APT-T1595-001, HW-APT-T1059-001",
                "severity": "critical",
                "finding_ids": ["finding_a", "finding_b"],
                "entity_ids": ["asset-web"],
                "window_start": "2026-12-10T10:00:00.000Z",
                "window_end": "2026-12-10T10:05:00.000Z",
                "status": "draft",
                "created_at": "2026-12-10T10:05:01.000Z",
            }
        ]
        self.campaigns = [
            {
                "campaign_id": "campaign_test",
                "tenant_id": "tenant-demo",
                "name": "Long-running campaign involving asset-web-public",
                "summary": "3 findings across 3 rules and 3 ATT&CK techniques.",
                "severity": "critical",
                "finding_ids": ["finding_test", "finding_b", "finding_c"],
                "entity_ids": ["asset-web-public", "ip-203.0.113.10"],
                "techniques": ["T1059", "T1071.001", "T1595"],
                "first_seen": "2026-12-01T10:00:00.000Z",
                "last_seen": "2026-12-10T10:05:00.000Z",
                "status": "open",
                "owner": "",
                "version": 1,
                "created_at": "2026-12-01T10:00:00.000Z",
                "updated_at": "2026-12-10T10:05:00.000Z",
            },
            {
                "campaign_id": "campaign_related",
                "tenant_id": "tenant-demo",
                "name": "Follow-on campaign",
                "summary": "Related campaign",
                "severity": "high",
                "finding_ids": ["finding_d", "finding_e"],
                "entity_ids": ["asset-web-public"],
                "techniques": ["T1071.001"],
                "first_seen": "2026-12-05T10:00:00.000Z",
                "last_seen": "2026-12-11T10:05:00.000Z",
                "status": "open",
                "owner": "",
                "version": 1,
                "created_at": "2026-12-05T10:00:00.000Z",
                "updated_at": "2026-12-11T10:05:00.000Z",
            },
        ]
        self.transitions = []

    def list_findings(self, *, tenant_ids, status="", rule_id="", limit=100):
        del status, rule_id, limit
        return self.findings if "tenant-demo" in tenant_ids else []

    def list_case_drafts(self, *, tenant_ids, status="", limit=100):
        del status, limit
        return self.drafts if "tenant-demo" in tenant_ids else []

    def get_case_draft(self, draft_id, *, tenant_ids):
        if "tenant-demo" not in tenant_ids:
            return None
        return next((item for item in self.drafts if item["case_draft_id"] == draft_id), None)

    def get_findings(self, finding_ids, *, tenant_ids):
        if "tenant-demo" not in tenant_ids:
            return []
        return [item for item in self.findings if item["finding_id"] in finding_ids]

    def list_campaigns(self, *, tenant_ids, status="", limit=100):
        del status, limit
        return self.campaigns if "tenant-demo" in tenant_ids else []

    def get_campaign(self, campaign_id, *, tenant_ids):
        if "tenant-demo" not in tenant_ids:
            return None
        return next((item for item in self.campaigns if item["campaign_id"] == campaign_id), None)

    def transition_campaign(
        self,
        campaign_id,
        *,
        tenant_ids,
        to_status,
        expected_version,
        actor,
        role,
        reason,
        updated_at,
    ):
        campaign = self.get_campaign(campaign_id, tenant_ids=tenant_ids)
        if campaign is None:
            raise CampaignStateError("campaign does not exist", code="campaign_not_found")
        if campaign["version"] != expected_version:
            raise CampaignStateError("version conflict", code="campaign_version_conflict")
        allowed = {
            "open": {"investigating", "closed", "false_positive"},
            "investigating": {"open", "contained", "closed", "false_positive"},
            "contained": {"investigating", "closed"},
            "closed": {"open"},
            "false_positive": {"open"},
        }
        if to_status not in allowed.get(campaign["status"], set()):
            raise CampaignStateError("transition invalid", code="transition_invalid")
        transition = {
            "transition_id": f"transition_{campaign['version'] + 1}",
            "campaign_id": campaign_id,
            "tenant_id": "tenant-demo",
            "from_status": campaign["status"],
            "to_status": to_status,
            "actor": actor,
            "role": role,
            "reason": reason,
            "version": campaign["version"] + 1,
            "created_at": updated_at,
        }
        campaign["status"] = to_status
        campaign["owner"] = actor
        campaign["version"] += 1
        campaign["updated_at"] = updated_at
        self.transitions.append(transition)
        return dict(campaign), transition

    def list_campaign_transitions(self, campaign_id, *, tenant_ids, limit=100):
        if "tenant-demo" not in tenant_ids:
            return []
        return [item for item in reversed(self.transitions) if item["campaign_id"] == campaign_id][:limit]

    def close(self):
        return None


class FakeIntelRepository:
    available = True

    def match(self, *, tenant_ids, values, at):
        del at
        if "tenant-demo" not in tenant_ids or "203.0.113.10" not in values.get("ip", set()):
            return []
        return [
            {
                "indicator_id": "intel_test",
                "tenant_id": "tenant-demo",
                "indicator_type": "ip",
                "value": "203.0.113.10",
                "severity": "critical",
                "confidence": 0.99,
                "source": "test-intel",
                "first_seen": "2026-12-01T00:00:00.000Z",
                "last_seen": "2026-12-12T00:00:00.000Z",
                "expires_at": "",
                "tags": ["apt-test"],
            }
        ]

    def close(self):
        return None


class FakeVulnerabilityRepository:
    available = True

    def list_for_assets(self, *, tenant_ids, asset_ids, include_closed=False, limit=500):
        del include_closed, limit
        if "tenant-demo" not in tenant_ids or "asset-web-public" not in asset_ids:
            return []
        return [
            {
                "record_id": "vuln_test",
                "tenant_id": "tenant-demo",
                "asset_id": "asset-web-public",
                "vulnerability_id": "CVE-2026-30001",
                "title": "Synthetic critical vulnerability",
                "severity": "critical",
                "cvss_score": 9.8,
                "status": "open",
                "source": "test-feed",
                "first_seen": "2026-12-01T00:00:00.000Z",
                "last_seen": "2026-12-12T00:00:00.000Z",
                "description": "Synthetic vulnerability",
                "exploit_available": True,
                "patch_available": False,
            }
        ]

    def close(self):
        return None


class DetectionApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client: TestClient = build_client()
        self.detection = FakeDetectionRepository()
        self.client.app.state.detection_repository = self.detection
        self.client.app.state.intel_repository = FakeIntelRepository()
        self.client.app.state.vulnerability_repository = FakeVulnerabilityRepository()

    def test_findings_are_tenant_scoped(self) -> None:
        response = self.client.get("/api/v1/findings", headers=role_headers("viewer"))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["data"][0]["finding_id"], "finding_test")

    def test_case_drafts_are_tenant_scoped(self) -> None:
        response = self.client.get("/api/v1/case-drafts", headers=role_headers("viewer"))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["data"][0]["case_draft_id"], "case_draft_test")

    def test_campaigns_are_tenant_scoped(self) -> None:
        response = self.client.get("/api/v1/campaigns", headers=role_headers("viewer"))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["data"][0]["campaign_id"], "campaign_test")
        detail = self.client.get("/api/v1/campaigns/campaign_test", headers=role_headers("viewer"))
        self.assertEqual(detail.status_code, 200)
        self.assertEqual(detail.json()["data"]["techniques"][0], "T1059")
        missing = self.client.get("/api/v1/campaigns/missing", headers=role_headers("viewer"))
        self.assertEqual(missing.status_code, 404)

    def test_campaign_investigation_builds_entity_graph(self) -> None:
        response = self.client.get(
            "/api/v1/campaigns/campaign_test/investigation",
            params={"neighbors_per_entity": 10},
            headers=role_headers("viewer"),
        )
        self.assertEqual(response.status_code, 200, response.text)
        data = response.json()["data"]
        self.assertEqual(data["campaign"]["campaign_id"], "campaign_test")
        self.assertEqual(data["summary"]["finding_count"], 1)
        self.assertEqual(data["summary"]["entity_count"], 2)
        self.assertEqual(data["summary"]["related_campaign_count"], 1)
        self.assertIn(
            "asset-web-public",
            [node["entity_id"] for node in data["graph"]["nodes"]],
        )

    def test_campaign_timeline_deduplicates_evidence(self) -> None:
        response = self.client.get(
            "/api/v1/campaigns/campaign_test/timeline",
            headers=role_headers("viewer"),
        )
        self.assertEqual(response.status_code, 200, response.text)
        data = response.json()["data"]
        self.assertEqual(data["summary"]["finding_count"], 1)
        self.assertEqual(data["summary"]["event_count"], 1)
        self.assertEqual(data["timeline"][0]["event_id"], "event_test")
        self.assertEqual(data["timeline"][0]["techniques"], ["T1595"])

    def test_campaign_entity_path_is_bounded_and_tenant_scoped(self) -> None:
        response = self.client.get(
            "/api/v1/campaigns/campaign_test/graph/paths",
            params={
                "source_entity_id": "asset-web-public",
                "target_entity_id": "device-web-01",
                "max_depth": 2,
            },
            headers=role_headers("viewer"),
        )
        self.assertEqual(response.status_code, 200, response.text)
        path = response.json()["data"]["path"]
        self.assertEqual(path["length"], 1)
        self.assertEqual(path["nodes"][0]["entity_id"], "asset-web-public")
        self.assertEqual(path["nodes"][-1]["entity_id"], "device-web-01")

        invalid = self.client.get(
            "/api/v1/campaigns/campaign_test/graph/paths",
            params={
                "source_entity_id": "device-lt-4412",
                "target_entity_id": "asset-web-public",
            },
            headers=role_headers("viewer"),
        )
        self.assertEqual(invalid.status_code, 422)

    def test_campaign_intel_matches_entity_aliases(self) -> None:
        response = self.client.get(
            "/api/v1/campaigns/campaign_test/intel",
            headers=role_headers("viewer"),
        )
        self.assertEqual(response.status_code, 200, response.text)
        data = response.json()["data"]
        self.assertTrue(data["intel_available"])
        self.assertEqual(data["summary"]["indicator_count"], 1)
        self.assertEqual(data["matches"][0]["severity"], "critical")
        self.assertEqual(data["matches"][0]["matched_entity_ids"], ["ip-203.0.113.10"])

    def test_campaign_vulnerability_context_maps_assets(self) -> None:
        response = self.client.get(
            "/api/v1/campaigns/campaign_test/vulnerabilities",
            headers=role_headers("viewer"),
        )
        self.assertEqual(response.status_code, 200, response.text)
        data = response.json()["data"]
        self.assertTrue(data["vulnerability_available"])
        self.assertEqual(data["summary"]["vulnerability_count"], 1)
        self.assertEqual(data["summary"]["exploitable_count"], 1)
        self.assertEqual(data["by_asset"][0]["asset_id"], "asset-web-public")

    def test_campaign_comparison_reports_shared_context(self) -> None:
        response = self.client.get(
            "/api/v1/campaigns/campaign_test/compare/campaign_related",
            headers=role_headers("viewer"),
        )
        self.assertEqual(response.status_code, 200, response.text)
        data = response.json()["data"]
        self.assertEqual(data["shared_entity_ids"], ["asset-web-public"])
        self.assertEqual(data["shared_techniques"], ["T1071.001"])
        self.assertEqual(data["recommendation"], "related")
        self.assertGreater(data["scores"]["merge_score"], 0)

        same = self.client.get(
            "/api/v1/campaigns/campaign_test/compare/campaign_test",
            headers=role_headers("viewer"),
        )
        self.assertEqual(same.status_code, 422)

    def test_analyst_updates_campaign_status_with_version(self) -> None:
        response = self.client.patch(
            "/api/v1/campaigns/campaign_test/status",
            json={
                "status": "investigating",
                "expected_version": 1,
                "reason": "Start investigation",
            },
            headers=role_headers("analyst"),
        )
        self.assertEqual(response.status_code, 200, response.text)
        data = response.json()["data"]
        self.assertEqual(data["campaign"]["status"], "investigating")
        self.assertEqual(data["campaign"]["version"], 2)
        self.assertEqual(data["audit_backend"], "campaign_ledger")

        ledger = self.client.get(
            "/api/v1/campaigns/campaign_test/transitions",
            headers=role_headers("viewer"),
        )
        self.assertEqual(ledger.status_code, 200)
        self.assertEqual(ledger.json()["data"][0]["from_status"], "open")
        self.assertEqual(ledger.json()["data"][0]["to_status"], "investigating")

        stale = self.client.patch(
            "/api/v1/campaigns/campaign_test/status",
            json={
                "status": "closed",
                "expected_version": 1,
                "reason": "Stale client",
            },
            headers=role_headers("analyst"),
        )
        self.assertEqual(stale.status_code, 409)

    def test_viewer_and_invalid_transition_cannot_change_campaign(self) -> None:
        viewer = self.client.patch(
            "/api/v1/campaigns/campaign_test/status",
            json={
                "status": "investigating",
                "expected_version": 1,
                "reason": "Not authorized",
            },
            headers=role_headers("viewer"),
        )
        self.assertEqual(viewer.status_code, 403)
        invalid = self.client.patch(
            "/api/v1/campaigns/campaign_test/status",
            json={
                "status": "contained",
                "expected_version": 1,
                "reason": "Invalid shortcut",
            },
            headers=role_headers("analyst"),
        )
        self.assertEqual(invalid.status_code, 422)

    def test_analyst_promotes_campaign_idempotently(self) -> None:
        first = self.client.post(
            "/api/v1/campaigns/campaign_test/promote",
            headers=role_headers("analyst"),
        )
        self.assertEqual(first.status_code, 200, first.text)
        payload = first.json()["data"]
        self.assertTrue(payload["created"])
        self.assertEqual(payload["campaign_id"], "campaign_test")
        self.assertEqual(payload["case"]["severity"], "critical")
        self.assertEqual(
            payload["case"]["affected_entity_ids"],
            ["asset-web-public", "ip-203.0.113.10"],
        )

        second = self.client.post(
            "/api/v1/campaigns/campaign_test/promote",
            headers=role_headers("analyst"),
        )
        self.assertEqual(second.status_code, 200, second.text)
        self.assertFalse(second.json()["data"]["created"])
        self.assertEqual(second.json()["data"]["case"]["case_id"], payload["case"]["case_id"])

        audit = self.client.get(
            "/api/v1/audit",
            params={"scope": "case", "object_id": payload["case"]["case_id"]},
            headers=role_headers("admin"),
        ).json()["data"]
        self.assertEqual([item["action"] for item in audit], ["case.created"])

    def test_viewer_cannot_promote_campaign(self) -> None:
        response = self.client.post(
            "/api/v1/campaigns/campaign_test/promote",
            headers=role_headers("viewer"),
        )
        self.assertEqual(response.status_code, 403)

    def test_non_open_campaign_cannot_be_promoted(self) -> None:
        self.detection.campaigns[0]["status"] = "closed"
        response = self.client.post(
            "/api/v1/campaigns/campaign_test/promote",
            headers=role_headers("analyst"),
        )
        self.assertEqual(response.status_code, 422)

    def test_analyst_promotes_a_draft_idempotently(self) -> None:
        first = self.client.post(
            "/api/v1/case-drafts/case_draft_test/promote",
            headers=role_headers("analyst"),
        )
        self.assertEqual(first.status_code, 200, first.text)
        payload = first.json()["data"]
        self.assertTrue(payload["created"])
        self.assertEqual(payload["case"]["status"], "triage")
        self.assertEqual(payload["case"]["severity"], "critical")

        second = self.client.post(
            "/api/v1/case-drafts/case_draft_test/promote",
            headers=role_headers("analyst"),
        )
        self.assertEqual(second.status_code, 200, second.text)
        self.assertFalse(second.json()["data"]["created"])
        self.assertEqual(second.json()["data"]["case"]["case_id"], payload["case"]["case_id"])

        audit = self.client.get(
            "/api/v1/audit",
            params={"scope": "case", "object_id": payload["case"]["case_id"]},
            headers=role_headers("admin"),
        ).json()["data"]
        self.assertEqual([item["action"] for item in audit], ["case.created"])

    def test_viewer_cannot_promote(self) -> None:
        response = self.client.post(
            "/api/v1/case-drafts/case_draft_test/promote",
            headers=role_headers("viewer"),
        )
        self.assertEqual(response.status_code, 403)

    def test_unknown_draft_is_not_found(self) -> None:
        response = self.client.post(
            "/api/v1/case-drafts/missing/promote",
            headers=role_headers("analyst"),
        )
        self.assertEqual(response.status_code, 404)

    def test_empty_detection_repository_is_safe(self) -> None:
        client = build_client()
        self.assertEqual(client.get("/api/v1/findings").status_code, 200)
        self.assertEqual(client.get("/api/v1/case-drafts").status_code, 200)
        self.assertEqual(client.get("/api/v1/campaigns").status_code, 200)


if __name__ == "__main__":
    unittest.main()
