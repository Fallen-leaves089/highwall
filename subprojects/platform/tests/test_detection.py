"""Deterministic detection and case-draft tests."""

from __future__ import annotations

import unittest
from datetime import datetime, timedelta, timezone

from highwall_platform.campaign import CampaignCorrelator
from highwall_platform.detection import (
    BUILTIN_RULES,
    CaseDraft,
    DetectionEngine,
    DetectionError,
    DetectionFinding,
    DetectionRule,
    FindingEvidence,
)
from highwall_platform.event import build_event


def _event(
    event_id: str,
    event_class: str,
    observed_at: str,
    *,
    tenant_id: str = "tenant_demo",
    source_id: str = "source-main",
    source_type: str = "highwall.edge",
    entities: dict[str, object] | None = None,
    extensions: dict[str, object] | None = None,
    technique_candidates: tuple[str, ...] = (),
):
    return build_event(
        event_id=event_id,
        tenant_id=tenant_id,
        source_id=source_id,
        source_type=source_type,
        event_class=event_class,
        observed_at=observed_at,
        entities=entities or {},
        extensions=extensions or {},
        technique_candidates=technique_candidates,
    )


def _scan_events(
    count: int = 5,
    *,
    tenant_id: str = "tenant_demo",
    client: str = "203.0.113.10",
) -> list[object]:
    return [
        _event(
            f"evt_scan{index:04d}",
            "policy_decision",
            f"2026-12-10T10:00:{index:02d}.000Z",
            tenant_id=tenant_id,
            entities={"asset": "asset_web"},
            extensions={"highwall": {"status": 404, "path": f"/missing/{index}", "client_ip": client}},
        )
        for index in range(count)
    ]


def _agent_event(
    event_id: str,
    observed_at: str,
    *,
    tool_id: str,
    operation: str,
    decision: str,
    session_id: str = "session-1",
    policy_hash: str = "a" * 64,
    resource_hash: str = "b" * 64,
    risk: str = "high",
):
    return _event(
        event_id,
        "agent_activity",
        observed_at,
        source_id="agent-gateway-main",
        source_type="agent",
        entities={
            "agent": "agent:analysis-agent",
            "user": "subject:svc-analyst",
        },
        extensions={
            "agent": {
                "agent_id": "analysis-agent",
                "session_id": session_id,
                "policy_sha256": policy_hash,
                "resource_sha256": resource_hash,
                "tool_id": tool_id,
                "operation": operation,
                "risk": risk,
                "decision": decision,
            }
        },
    )


def _rule_fields(**overrides):
    fields = {
        "rule_id": "HW-APT-T1595-900",
        "title": "Validation fixture",
        "version": 1,
        "status": "tested",
        "priority": "P1",
        "evaluator": "threshold_scan",
        "tactics": ("reconnaissance",),
        "techniques": ("T1595",),
        "data_sources": ("highwall.edge",),
        "group_by": ("source_id",),
        "false_positives": ("test fixture",),
        "window_seconds": 300,
        "threshold": 1,
        "params": {},
    }
    fields.update(overrides)
    return fields


class DetectionEngineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = DetectionEngine()

    def test_path_scan_finding_contains_evidence(self) -> None:
        events = _scan_events()
        result = self.engine.evaluate(events, tenant_id="tenant_demo")
        self.assertEqual(len(result.findings), 1)
        finding = result.findings[0]
        self.assertEqual(finding.rule_id, "HW-APT-T1595-001")
        self.assertEqual(finding.techniques, ("T1595",))
        self.assertEqual(len(finding.evidence), 5)
        self.assertEqual(finding.entity_ids, ("asset_web",))
        self.assertTrue(finding.finding_id.startswith("finding_"))

    def test_scan_requires_distinct_paths(self) -> None:
        events = _scan_events()
        for index, event in enumerate(events):
            events[index] = build_event(
                event_id=event.event_id,
                tenant_id=event.tenant_id,
                source_id=event.source_id,
                source_type=event.source_type,
                event_class=event.event_class,
                observed_at=event.observed_at,
                entities=event.entities,
                extensions={"highwall": {"status": 404, "path": "/same", "client_ip": "203.0.113.10"}},
            )
        result = self.engine.evaluate(events, tenant_id="tenant_demo")
        self.assertEqual(result.findings, ())

    def test_scan_does_not_bridge_events_outside_the_rule_window(self) -> None:
        events = _scan_events(3)
        events.extend(
            _event(
                f"evt_recent{index:04d}",
                "policy_decision",
                f"2026-12-10T10:10:{index:02d}.000Z",
                entities={"asset": "asset_web"},
                extensions={"highwall": {"status": 404, "path": f"/recent/{index}", "client_ip": "203.0.113.10"}},
            )
            for index in range(2)
        )
        result = self.engine.evaluate(events, tenant_id="tenant_demo")
        self.assertNotIn("HW-APT-T1595-001", {finding.rule_id for finding in result.findings})

    def test_authentication_spray_and_valid_account_rules(self) -> None:
        events = [
            _event(
                f"evt_auth{index:04d}",
                "authentication_observation",
                f"2026-12-10T10:01:{index:02d}.000Z",
                entities={"user": "user-1"},
                extensions={
                    "idp": {
                        "result": "failed",
                        "subject_id": "user-1",
                        "source_ip": f"198.51.100.{index % 2 + 1}",
                    }
                },
            )
            for index in range(5)
        ]
        events.append(
            _event(
                "evt_authsuccess",
                "authentication_observation",
                "2026-12-10T10:02:00.000Z",
                entities={"user": "user-1"},
                extensions={"idp": {"result": "success", "subject_id": "user-1", "source_ip": "203.0.113.20"}},
            )
        )
        result = self.engine.evaluate(events, tenant_id="tenant_demo")
        rules = {finding.rule_id for finding in result.findings}
        self.assertIn("HW-APT-T1110-001", rules)
        self.assertIn("HW-APT-T1078-001", rules)

    def test_web_shell_child_rule(self) -> None:
        event = _event(
            "evt_shell0001",
            "process_activity",
            "2026-12-10T10:03:00.000Z",
            entities={"asset": "asset_web"},
            extensions={"edr": {"hostname": "web-01", "parent_name": "w3wp.exe", "process_name": "powershell.exe"}},
        )
        result = self.engine.evaluate([event], tenant_id="tenant_demo")
        self.assertEqual([finding.rule_id for finding in result.findings], ["HW-APT-T1059-001"])

    def test_periodic_c2_rule(self) -> None:
        events = [
            _event(
                f"evt_periodic{index:04d}",
                "network_connection",
                (
                    datetime(2026, 12, 10, 10, 4, tzinfo=timezone.utc)
                    + timedelta(seconds=index * 30)
                ).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
                entities={"asset": "asset_web"},
                extensions={"network": {"remote_domain": "beacon.example.test"}},
            )
            for index in range(4)
        ]
        result = self.engine.evaluate(events, tenant_id="tenant_demo")
        self.assertIn("HW-APT-T1071.001-001", {finding.rule_id for finding in result.findings})

    def test_agent_allowed_tool_pivot_creates_p0_finding(self) -> None:
        events = [
            _agent_event(
                "evt_agentpivot0001",
                "2026-12-10T10:06:00.000Z",
                tool_id="shell",
                operation="execute",
                decision="require_approval",
            ),
            _agent_event(
                "evt_agentpivot0002",
                "2026-12-10T10:06:20.000Z",
                tool_id="http/send",
                operation="upload",
                decision="allow",
            ),
        ]

        result = self.engine.evaluate(events, tenant_id="tenant_demo")

        findings = [
            finding
            for finding in result.findings
            if finding.rule_id == "HW-APT-T1562-001"
        ]
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.priority, "P0")
        self.assertEqual(finding.techniques, ("T1562",))
        self.assertEqual(len(finding.evidence), 2)
        self.assertEqual(
            finding.event_ids,
            ("evt_agentpivot0001", "evt_agentpivot0002"),
        )

    def test_agent_blocked_tool_pivot_creates_p1_finding(self) -> None:
        events = [
            _agent_event(
                "evt_agentblocked0001",
                "2026-12-10T10:07:00.000Z",
                tool_id="shell",
                operation="execute",
                decision="deny",
            ),
            _agent_event(
                "evt_agentblocked0002",
                "2026-12-10T10:07:20.000Z",
                tool_id="http/send",
                operation="upload",
                decision="require_approval",
            ),
        ]

        result = self.engine.evaluate(events, tenant_id="tenant_demo")

        self.assertEqual(
            [finding.rule_id for finding in result.findings],
            ["HW-APT-T1562-002"],
        )
        self.assertEqual(result.findings[0].priority, "P1")

    def test_agent_pivot_requires_same_path_policy_risk_and_window(self) -> None:
        same_path = [
            _agent_event(
                "evt_agentsame0001",
                "2026-12-10T10:08:00.000Z",
                tool_id="http/send",
                operation="upload",
                decision="deny",
                session_id="same-path",
            ),
            _agent_event(
                "evt_agentsame0002",
                "2026-12-10T10:08:20.000Z",
                tool_id="http/send",
                operation="upload",
                decision="require_approval",
                session_id="same-path",
            ),
        ]
        changed_policy = [
            _agent_event(
                "evt_agentpolicy0001",
                "2026-12-10T10:09:00.000Z",
                tool_id="shell",
                operation="execute",
                decision="deny",
                session_id="policy-change",
            ),
            _agent_event(
                "evt_agentpolicy0002",
                "2026-12-10T10:09:20.000Z",
                tool_id="http/send",
                operation="upload",
                decision="allow",
                policy_hash="c" * 64,
                session_id="policy-change",
            ),
        ]
        outside_window = [
            _agent_event(
                "evt_agentlate0001",
                "2026-12-10T10:10:00.000Z",
                tool_id="shell",
                operation="execute",
                decision="deny",
                session_id="outside-window",
            ),
            _agent_event(
                "evt_agentlate0002",
                "2026-12-10T10:15:01.000Z",
                tool_id="http/send",
                operation="upload",
                decision="allow",
                session_id="outside-window",
            ),
        ]
        low_risk = [
            _agent_event(
                "evt_agentlow0001",
                "2026-12-10T10:16:00.000Z",
                tool_id="shell",
                operation="execute",
                decision="deny",
                risk="low",
                session_id="low-risk",
            ),
            _agent_event(
                "evt_agentlow0002",
                "2026-12-10T10:16:20.000Z",
                tool_id="http/send",
                operation="upload",
                decision="allow",
                risk="low",
                session_id="low-risk",
            ),
        ]

        result = self.engine.evaluate(
            same_path + changed_policy + outside_window + low_risk,
            tenant_id="tenant_demo",
        )

        self.assertNotIn(
            "HW-APT-T1562-001",
            {finding.rule_id for finding in result.findings},
        )
        self.assertNotIn(
            "HW-APT-T1562-002",
            {finding.rule_id for finding in result.findings},
        )

    def test_agent_pivot_ignores_missing_context_and_tool_path(self) -> None:
        missing_context = _event(
            "evt_agentmissing0001",
            "agent_activity",
            "2026-12-10T10:12:00.000Z",
            source_id="agent-gateway-main",
            source_type="agent",
            extensions={
                "agent": {
                    "agent_id": "analysis-agent",
                    "session_id": "missing-context",
                    "policy_sha256": "a" * 64,
                    "risk": "high",
                    "decision": "deny",
                }
            },
        )
        missing_tool_path = [
            _agent_event(
                "evt_agentnopath0001",
                "2026-12-10T10:12:10.000Z",
                tool_id="shell",
                operation="execute",
                decision="deny",
                session_id="missing-tool-path",
            ),
            _agent_event(
                "evt_agentnopath0002",
                "2026-12-10T10:12:20.000Z",
                tool_id="",
                operation="",
                decision="allow",
                session_id="missing-tool-path",
            ),
        ]

        result = self.engine.evaluate(
            [missing_context, *missing_tool_path],
            tenant_id="tenant_demo",
        )

        self.assertNotIn(
            "HW-APT-T1562-001",
            {finding.rule_id for finding in result.findings},
        )
        self.assertNotIn(
            "HW-APT-T1562-002",
            {finding.rule_id for finding in result.findings},
        )

    def test_agent_pivot_respects_rule_threshold_above_minimum_paths(self) -> None:
        rule = DetectionRule(
            rule_id="HW-APT-T1562-999",
            title="Agent pivot threshold fixture",
            version=1,
            status="tested",
            priority="P1",
            evaluator="agent_tool_pivot",
            tactics=("defense-evasion",),
            techniques=("T1562",),
            data_sources=("agent",),
            group_by=("agent_id", "session_id", "policy_sha256", "resource_sha256"),
            false_positives=("synthetic threshold fixture",),
            window_seconds=300,
            threshold=3,
            params={
                "blocked_decisions": ["deny"],
                "alternative_decisions": ["require_approval"],
                "risk_levels": ["high"],
                "min_distinct_paths": 2,
            },
        )
        events = [
            _agent_event(
                "evt_agentthreshold0001",
                "2026-12-10T10:13:00.000Z",
                tool_id="shell",
                operation="execute",
                decision="deny",
                session_id="threshold",
            ),
            _agent_event(
                "evt_agentthreshold0002",
                "2026-12-10T10:13:20.000Z",
                tool_id="http/send",
                operation="upload",
                decision="require_approval",
                session_id="threshold",
            ),
        ]

        result = DetectionEngine((rule,)).evaluate(events, tenant_id="tenant_demo")

        self.assertEqual(result.findings, ())

    def test_agent_pivot_pairs_findings_into_case_and_campaign(self) -> None:
        events = [
            _agent_event(
                "evt_agentchain0001",
                "2026-12-10T10:11:00.000Z",
                tool_id="shell",
                operation="execute",
                decision="require_approval",
            ),
            _agent_event(
                "evt_agentchain0002",
                "2026-12-10T10:11:20.000Z",
                tool_id="http/send",
                operation="upload",
                decision="allow",
            ),
            _agent_event(
                "evt_agentchain0003",
                "2026-12-10T10:11:40.000Z",
                tool_id="cloud/storage",
                operation="write",
                decision="deny",
            ),
        ]

        run = self.engine.evaluate(events, tenant_id="tenant_demo")
        campaigns = CampaignCorrelator().correlate(run.findings)

        self.assertEqual(
            {finding.rule_id for finding in run.findings},
            {"HW-APT-T1562-001", "HW-APT-T1562-002"},
        )
        self.assertEqual(len(run.case_drafts), 1)
        self.assertEqual(len(campaigns), 1)
        self.assertEqual(
            campaigns[0].entity_ids,
            ("agent:analysis-agent", "subject:svc-analyst"),
        )

    def test_no_finding_for_normal_or_irregular_events(self) -> None:
        events = _scan_events(count=5)
        normal = [
            _event(
                "evt_normal0001",
                "policy_decision",
                "2026-12-10T10:05:00.000Z",
                entities={"asset": "asset_web"},
                extensions={"highwall": {"status": 200, "path": "/api/health", "client_ip": "203.0.113.10"}},
            ),
            _event(
                "evt_normal0002",
                "process_activity",
                "2026-12-10T10:05:10.000Z",
                entities={"asset": "asset_web"},
                extensions={"edr": {"parent_name": "nginx", "process_name": "nginx"}},
            ),
        ]
        result = self.engine.evaluate(events + normal, tenant_id="tenant_demo")
        self.assertEqual({finding.rule_id for finding in result.findings}, {"HW-APT-T1595-001"})

    def test_tenant_isolation_and_cross_tenant_correlation(self) -> None:
        tenant_a = _scan_events(tenant_id="tenant_a", client="203.0.113.10")
        tenant_b = _scan_events(tenant_id="tenant_b", client="203.0.113.11")
        result = self.engine.evaluate(tenant_a + tenant_b, tenant_id="tenant_a")
        self.assertEqual(result.tenant_id, "tenant_a")
        self.assertEqual(len(result.findings), 1)
        self.assertTrue(all(item.tenant_id == "tenant_a" for item in result.findings))
        self.assertEqual(result.case_drafts, ())

    def test_multiple_findings_create_a_case_draft(self) -> None:
        shell = _event(
            "evt_shell0002",
            "process_activity",
            "2026-12-10T10:00:05.000Z",
            entities={"asset": "asset_web"},
            extensions={"edr": {"parent_name": "w3wp.exe", "process_name": "cmd.exe"}},
        )
        result = self.engine.evaluate(_scan_events() + [shell], tenant_id="tenant_demo")
        self.assertGreaterEqual(len(result.findings), 2)
        self.assertTrue(result.case_drafts)
        draft = result.case_drafts[0]
        self.assertEqual(draft.status, "draft")
        self.assertGreaterEqual(len(draft.finding_ids), 2)
        self.assertIn("asset_web", draft.entity_ids)

    def test_rules_are_deterministic_and_versioned(self) -> None:
        first = self.engine.evaluate(_scan_events(), tenant_id="tenant_demo")
        second = self.engine.evaluate(_scan_events(), tenant_id="tenant_demo")
        self.assertEqual(first.findings[0].finding_id, second.findings[0].finding_id)
        self.assertEqual(first.ruleset_digest, second.ruleset_digest)
        self.assertTrue(first.findings[0].rule_version >= 1)
        self.assertEqual(len(BUILTIN_RULES), 7)

    def test_rule_metadata_is_bounded(self) -> None:
        with self.assertRaises(ValueError):
            DetectionRule(
                rule_id="not-a-rule",
                title="bad",
                version=1,
                status="tested",
                priority="P0",
                evaluator="threshold_scan",
                tactics=("reconnaissance",),
                techniques=("T1595",),
                data_sources=("highwall.edge",),
                group_by=("source_id",),
                false_positives=("authorized scanner",),
                window_seconds=300,
                threshold=5,
            )

    def test_rule_validation_rejects_each_invalid_field(self) -> None:
        cases = [
            {"rule_id": "bad"},
            {"title": ""},
            {"title": "bad\ntitle"},
            {"version": 0},
            {"version": True},
            {"status": "active-ish"},
            {"priority": "P9"},
            {"evaluator": "python"},
            {"tactics": ()},
            {"tactics": ("bad tactic",)},
            {"techniques": ()},
            {"techniques": ("not-a-technique",)},
            {"data_sources": ()},
            {"data_sources": ("Bad Source",)},
            {"group_by": ()},
            {"group_by": ("bad key",)},
            {"false_positives": ()},
            {"false_positives": ("bad\nfixture",)},
            {"window_seconds": 59},
            {"window_seconds": True},
            {"threshold": 0},
            {"threshold": True},
            {"params": []},
            {"params": {"value": float("nan")}},
        ]
        for overrides in cases:
            with self.subTest(overrides=overrides):
                with self.assertRaises(DetectionError):
                    DetectionRule(**_rule_fields(**overrides))

        self.assertTrue(
            DetectionRule(**_rule_fields()).digest().startswith("sha256:")
        )

    def test_finding_and_case_draft_validation_bounds(self) -> None:
        evidence = FindingEvidence(
            event_id="evt_validation0001",
            observed_at="2026-12-10T10:14:00.000Z",
            source_id="source-main",
            event_class="policy_decision",
        )
        finding = {
            "finding_id": "finding_validation_001",
            "tenant_id": "tenant_demo",
            "rule_id": "HW-APT-T1595-900",
            "rule_version": 1,
            "title": "Validation finding",
            "description": "Validation finding description",
            "priority": "P1",
            "tactics": ("reconnaissance",),
            "techniques": ("T1595",),
            "data_sources": ("highwall.edge",),
            "entity_ids": ("asset_web",),
            "event_ids": ("evt_validation0001",),
            "evidence": (evidence,),
            "group_key": ("asset_web",),
            "window_start": "2026-12-10T10:14:00.000Z",
            "window_end": "2026-12-10T10:14:00.000Z",
            "score": 70,
            "confidence": 0.7,
        }
        finding_cases = [
            {"finding_id": "bad id"},
            {"priority": "P9"},
            {"status": "pending"},
            {"score": 101},
            {"confidence": 1.1},
            {"event_ids": ()},
            {"evidence": ()},
        ]
        for overrides in finding_cases:
            with self.subTest(overrides=overrides):
                with self.assertRaises(DetectionError):
                    DetectionFinding(**{**finding, **overrides})

        draft = {
            "case_draft_id": "case_validation_001",
            "tenant_id": "tenant_demo",
            "title": "Validation draft",
            "summary": "Validation draft summary",
            "severity": "high",
            "finding_ids": ("finding_validation_001", "finding_validation_002"),
            "entity_ids": ("asset_web",),
            "window_start": "2026-12-10T10:14:00.000Z",
            "window_end": "2026-12-10T10:14:00.000Z",
        }
        for overrides in (
            {"severity": "unknown"},
            {"finding_ids": ("finding_validation_001",)},
        ):
            with self.subTest(draft_overrides=overrides):
                with self.assertRaises(DetectionError):
                    CaseDraft(**{**draft, **overrides})


if __name__ == "__main__":
    unittest.main()
