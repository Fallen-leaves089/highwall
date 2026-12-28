"""Canonical source adapters and first attack-chain test."""

from __future__ import annotations

import unittest

from highwall_platform.detection import DetectionEngine
from highwall_platform.event import build_event
from highwall_platform.source_adapters import (
    SourceAdapterError,
    normalize_agent_event,
    normalize_cloud_event,
    normalize_edr_event,
    normalize_idp_event,
    normalize_network_event,
)


def _idp(result: str, index: int, source_ip: str, subject: str = "user-analyst-l1"):
    return normalize_idp_event(
        {
            "source_event_id": f"idp-{index}",
            "observed_at": f"2026-12-10T16:00:{index:02d}.000Z",
            "event_type": "authentication",
            "result": result,
            "subject_id": subject,
            "source_ip": source_ip,
            "device_id": "device-wks-01",
            "mfa_result": "passed" if result == "success" else "not_reached",
        },
        tenant_id="tenant_demo",
        source_id="idp-main",
    )


def _scan_events():
    return [
        build_event(
            event_id=f"evt_chainscan{index:04d}",
            tenant_id="tenant_demo",
            source_id="edge-main",
            source_type="highwall.edge",
            event_class="policy_decision",
            observed_at=f"2026-12-10T16:00:{index:02d}.000Z",
            entities={"asset": "asset-web-public"},
            extensions={"highwall": {"status": 404, "path": f"/probe/{index}", "client_ip": "203.0.113.10"}},
        )
        for index in range(5)
    ]


class SourceAdapterTests(unittest.TestCase):
    def test_agent_decision_audit_is_normalized_without_raw_resource(self) -> None:
        event = normalize_agent_event(
            {
                "schema_version": "highwall.agent-decision-audit.v1",
                "sequence": 2,
                "recorded_at_unix_ms": 1798348800000,
                "action_id": "act_0123456789abcdef0123456789abcdef",
                "tenant_id": "tenant_demo",
                "policy_id": "policy-1",
                "policy_sha256": "a" * 64,
                "agent_id": "research-agent",
                "agent_version": "1.0.0",
                "session_id": "session-1",
                "principal_id": "alice@example.com",
                "tool_id": "http/send",
                "operation": "post",
                "resource_sha256": "b" * 64,
                "destination": "https://example.test/" + "a" * 600,
                "data_classification": "confidential",
                "risk": "high",
                "decision": "require_approval",
                "reason_code": "approval_required",
                "matched_rule_id": "rules/http.send@prod",
                "approval_id": "apr_0123456789abcdef0123456789abcdef",
                "previous_hash": "c" * 64,
                "record_hash": "d" * 64,
            },
            tenant_id="tenant_demo",
            source_id="agent-gateway-main",
        )
        self.assertEqual(event.source_type, "agent")
        self.assertEqual(event.event_class, "agent_activity")
        self.assertEqual(event.entities["agent"], "agent:research-agent")
        self.assertTrue(event.entities["user"].startswith("subject:sha256:"))
        self.assertEqual(event.extensions["agent"]["decision"], "require_approval")
        self.assertEqual(event.extensions["agent"]["resource_sha256"], "b" * 64)
        self.assertEqual(event.extensions["agent"]["principal_id"], "alice@example.com")
        self.assertEqual(len(event.extensions["agent"]["destination"]), 621)
        self.assertNotIn("resource", event.extensions["agent"])

    def test_agent_audit_rejects_tenant_mismatch_and_freeform_fields(self) -> None:
        record = {
            "schema_version": "highwall.agent-decision-audit.v1",
            "sequence": 1,
            "recorded_at_unix_ms": 1798348800000,
            "action_id": "act_0123456789abcdef0123456789abcdef",
            "tenant_id": "other_tenant",
            "policy_id": "policy-1",
            "policy_sha256": "a" * 64,
            "agent_id": "research-agent",
            "agent_version": "1.0.0",
            "session_id": "session-1",
            "principal_id": "user:alice",
            "tool_id": "http",
            "operation": "post",
            "resource_sha256": "b" * 64,
            "destination": "external",
            "data_classification": "confidential",
            "risk": "high",
            "decision": "deny",
            "reason_code": "rule_denied",
            "matched_rule_id": "deny-http",
            "approval_id": "",
            "previous_hash": "c" * 64,
            "record_hash": "d" * 64,
        }
        with self.assertRaises(SourceAdapterError):
            normalize_agent_event(
                record, tenant_id="tenant_demo", source_id="agent-main"
            )
        record["tenant_id"] = "tenant_demo"
        record["raw_prompt"] = "must not be accepted"
        with self.assertRaises(SourceAdapterError):
            normalize_agent_event(
                record, tenant_id="tenant_demo", source_id="agent-main"
            )

    def test_idp_edr_network_and_cloud_records_are_bounded(self) -> None:
        idp = _idp("failed", 1, "203.0.113.1")
        self.assertEqual(idp.source_type, "idp")
        self.assertEqual(idp.entities["user"], "user-analyst-l1")
        self.assertEqual(idp.extensions["idp"]["result"], "failed")

        edr = normalize_edr_event(
            {
                "source_event_id": "edr-1",
                "observed_at": "2026-12-10T16:01:00.000Z",
                "event_type": "process_activity",
                "asset_id": "asset-web-public",
                "parent_name": "w3wp.exe",
                "process_name": "powershell.exe",
            },
            tenant_id="tenant_demo",
            source_id="edr-main",
        )
        self.assertEqual(edr.event_class, "process_activity")
        self.assertEqual(edr.extensions["edr"]["parent_name"], "w3wp.exe")

        network = normalize_network_event(
            {
                "source_event_id": "net-1",
                "observed_at": "2026-12-10T16:02:00.000Z",
                "src_asset_id": "asset-web-public",
                "remote_domain": "beacon.example.test",
                "dst_port": 443,
                "bytes_out": 128,
            },
            tenant_id="tenant_demo",
            source_id="network-main",
        )
        self.assertEqual(network.entities["network"]["remote_domain"], "beacon.example.test")
        self.assertEqual(network.extensions["network"]["dst_port"], 443)

        cloud = normalize_cloud_event(
            {
                "source_event_id": "cloud-1",
                "observed_at": "2026-12-10T16:03:00.000Z",
                "event_type": "storage_access",
                "provider": "aws",
                "actor_id": "user-analyst-l1",
                "resource_id": "asset-backup-vault",
                "api_name": "GetObject",
                "read_only": True,
            },
            tenant_id="tenant_demo",
            source_id="cloud-main",
        )
        self.assertEqual(cloud.event_class, "storage_access")
        self.assertEqual(cloud.extensions["cloud"]["api_name"], "GetObject")

    def test_unknown_source_fields_are_rejected(self) -> None:
        with self.assertRaises(SourceAdapterError):
            normalize_idp_event(
                {
                    "observed_at": "2026-12-10T16:00:00.000Z",
                    "subject_id": "user-1",
                    "result": "failed",
                    "raw_command": "rm -rf /",
                },
                tenant_id="tenant_demo",
                source_id="idp-main",
            )

    def test_invalid_source_id_is_rejected(self) -> None:
        with self.assertRaises(SourceAdapterError):
            normalize_network_event(
                {
                    "observed_at": "2026-12-10T16:00:00.000Z",
                    "src_ip": "203.0.113.1",
                    "remote_domain": "bad host",
                },
                tenant_id="tenant_demo",
                source_id="network-main",
            )

    def test_first_cross_source_attack_chain_creates_a_case_draft(self) -> None:
        events = _scan_events()
        events.extend(_idp("failed", index, f"203.0.113.{index % 2 + 1}") for index in range(5))
        events.append(_idp("success", 6, "198.51.100.24"))
        events.append(
            normalize_edr_event(
                {
                    "source_event_id": "edr-chain",
                    "observed_at": "2026-12-10T16:00:06.000Z",
                    "event_type": "process_activity",
                    "asset_id": "asset-web-public",
                    "parent_name": "w3wp.exe",
                    "process_name": "cmd.exe",
                },
                tenant_id="tenant_demo",
                source_id="edr-main",
            )
        )
        events.extend(
            normalize_network_event(
                {
                    "source_event_id": f"net-chain-{index}",
                    "observed_at": f"2026-12-10T16:0{index + 1}:00.000Z",
                    "src_asset_id": "asset-web-public",
                    "remote_domain": "beacon.example.test",
                },
                tenant_id="tenant_demo",
                source_id="network-main",
            )
            for index in range(4)
        )
        result = DetectionEngine().evaluate(events, tenant_id="tenant_demo")
        rules = {finding.rule_id for finding in result.findings}
        self.assertIn("HW-APT-T1595-001", rules)
        self.assertIn("HW-APT-T1110-001", rules)
        self.assertIn("HW-APT-T1059-001", rules)
        self.assertIn("HW-APT-T1071.001-001", rules)
        self.assertTrue(result.case_drafts)
        self.assertTrue(
            any("asset-web-public" in draft.entity_ids for draft in result.case_drafts)
        )


if __name__ == "__main__":
    unittest.main()
