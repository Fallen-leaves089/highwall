"""Long-window campaign correlation and persistence tests."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from highwall_platform.campaign import CampaignCorrelator, CampaignTransitionError
from highwall_platform.cli import main
from highwall_platform.detection import DetectionFinding, FindingEvidence
from highwall_platform.detection_store import DetectionStore


def _finding(
    index: int,
    *,
    rule_id: str,
    entity: str,
    start: str,
    end: str,
    technique: str,
    priority: str = "P0",
):
    finding_id = f"finding_campaign_{index:03d}"
    return DetectionFinding(
        finding_id=finding_id,
        tenant_id="tenant-demo",
        rule_id=rule_id,
        rule_version=1,
        title=f"Finding {index}",
        description=f"Campaign fixture finding {index}",
        priority=priority,
        tactics=("execution",),
        techniques=(technique,),
        data_sources=("edr",),
        entity_ids=(entity,),
        event_ids=(f"event_campaign_{index:03d}",),
        evidence=(
            FindingEvidence(
                event_id=f"event_campaign_{index:03d}",
                observed_at=start,
                source_id="edr-main",
                event_class="process_activity",
            ),
        ),
        group_key=(entity,),
        window_start=start,
        window_end=end,
        score=90,
        confidence=0.8,
        created_at=end,
    )


class CampaignCorrelationTests(unittest.TestCase):
    def test_cross_day_multi_technique_findings_create_campaign(self) -> None:
        findings = [
            _finding(
                1,
                rule_id="HW-APT-T1595-001",
                entity="asset-web",
                start="2026-12-01T10:00:00.000Z",
                end="2026-12-01T10:05:00.000Z",
                technique="T1595",
            ),
            _finding(
                2,
                rule_id="HW-APT-T1059-001",
                entity="asset-web",
                start="2026-12-03T08:00:00.000Z",
                end="2026-12-03T08:01:00.000Z",
                technique="T1059",
            ),
        ]
        campaigns = CampaignCorrelator(window_days=7, max_gap_hours=72).correlate(findings)
        self.assertEqual(len(campaigns), 1)
        campaign = campaigns[0]
        self.assertEqual(campaign.tenant_id, "tenant-demo")
        self.assertEqual(campaign.finding_ids, ("finding_campaign_001", "finding_campaign_002"))
        self.assertEqual(campaign.techniques, ("T1059", "T1595"))
        self.assertEqual(campaign.entity_ids, ("asset-web",))
        self.assertEqual(campaign.severity, "critical")

    def test_window_and_gap_prevent_unrelated_bridging(self) -> None:
        old = _finding(
            1,
            rule_id="HW-APT-T1595-001",
            entity="asset-web",
            start="2026-12-01T00:00:00.000Z",
            end="2026-12-01T00:05:00.000Z",
            technique="T1595",
        )
        too_late = _finding(
            2,
            rule_id="HW-APT-T1059-001",
            entity="asset-web",
            start="2026-12-09T00:00:00.000Z",
            end="2026-12-09T00:01:00.000Z",
            technique="T1059",
        )
        self.assertEqual(
            CampaignCorrelator(window_days=7, max_gap_hours=72).correlate([old, too_late]),
            (),
        )

        too_far_gap = _finding(
            3,
            rule_id="HW-APT-T1059-001",
            entity="asset-web",
            start="2026-12-05T00:00:00.000Z",
            end="2026-12-05T00:01:00.000Z",
            technique="T1059",
        )
        self.assertEqual(
            CampaignCorrelator(window_days=7, max_gap_hours=48).correlate([old, too_far_gap]),
            (),
        )

    def test_campaign_requires_two_rules_and_shared_entity(self) -> None:
        same_rule = [
            _finding(
                index,
                rule_id="HW-APT-T1595-001",
                entity="asset-web",
                start=f"2026-12-0{index}T00:00:00.000Z",
                end=f"2026-12-0{index}T00:01:00.000Z",
                technique="T1595",
            )
            for index in (1, 2)
        ]
        self.assertEqual(CampaignCorrelator().correlate(same_rule), ())

        different_entities = [
            _finding(
                1,
                rule_id="HW-APT-T1595-001",
                entity="asset-a",
                start="2026-12-01T00:00:00.000Z",
                end="2026-12-01T00:01:00.000Z",
                technique="T1595",
            ),
            _finding(
                2,
                rule_id="HW-APT-T1059-001",
                entity="asset-b",
                start="2026-12-02T00:00:00.000Z",
                end="2026-12-02T00:01:00.000Z",
                technique="T1059",
            ),
        ]
        self.assertEqual(CampaignCorrelator().correlate(different_entities), ())

    def test_campaign_id_is_deterministic(self) -> None:
        findings = [
            _finding(
                1,
                rule_id="HW-APT-T1595-001",
                entity="asset-web",
                start="2026-12-01T00:00:00.000Z",
                end="2026-12-01T00:01:00.000Z",
                technique="T1595",
            ),
            _finding(
                2,
                rule_id="HW-APT-T1059-001",
                entity="asset-web",
                start="2026-12-02T00:00:00.000Z",
                end="2026-12-02T00:01:00.000Z",
                technique="T1059",
            ),
        ]
        first = CampaignCorrelator().correlate(findings)
        second = CampaignCorrelator().correlate(list(reversed(findings)))
        self.assertEqual(first[0].campaign_id, second[0].campaign_id)
        self.assertEqual(first, second)


class CampaignStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.database = Path(self.temp.name) / "detections.sqlite3"
        self.findings = [
            _finding(
                1,
                rule_id="HW-APT-T1595-001",
                entity="asset-web",
                start="2026-12-01T00:00:00.000Z",
                end="2026-12-01T00:01:00.000Z",
                technique="T1595",
            ),
            _finding(
                2,
                rule_id="HW-APT-T1059-001",
                entity="asset-web",
                start="2026-12-02T00:00:00.000Z",
                end="2026-12-02T00:01:00.000Z",
                technique="T1059",
            ),
        ]

    def test_campaigns_persist_and_cli_lists_them(self) -> None:
        with DetectionStore(self.database) as store:
            store.put_many(self.findings)
            campaigns = CampaignCorrelator().correlate(store.list_findings(tenant_id="tenant-demo"))
            store.put_campaigns(campaigns)
            store.put_campaigns(campaigns)
            self.assertEqual(store.health()["campaigns"], 1)
            self.assertEqual(store.get_campaign(campaigns[0].campaign_id, tenant_id="tenant-demo"), campaigns[0])
            self.assertEqual(store.list_campaigns(tenant_id="other-tenant"), [])

        stdout = io.StringIO()
        with redirect_stdout(stdout):
            status = main(
                [
                    "campaigns",
                    "--detection-database",
                    str(self.database),
                    "--tenant-id",
                    "tenant-demo",
                    "--json",
                ]
            )
        self.assertEqual(status, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(len(payload["campaigns"]), 1)

    def test_campaign_cli_recomputes_and_persists(self) -> None:
        with DetectionStore(self.database) as store:
            store.put_many(self.findings)
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            status = main(
                [
                    "campaign",
                    "--detection-database",
                    str(self.database),
                    "--tenant-id",
                    "tenant-demo",
                    "--window-days",
                    "7",
                    "--max-gap-hours",
                    "72",
                    "--json",
                ]
            )
        self.assertEqual(status, 0)
        self.assertEqual(len(json.loads(stdout.getvalue())["campaigns"]), 1)
        with DetectionStore(self.database) as store:
            self.assertEqual(len(store.list_campaigns(tenant_id="tenant-demo")), 1)

    def test_campaign_lifecycle_transition_is_audited_and_versioned(self) -> None:
        with DetectionStore(self.database) as store:
            store.put_many(self.findings)
            campaign = CampaignCorrelator().correlate(
                store.list_findings(tenant_id="tenant-demo")
            )[0]
            store.put_campaigns([campaign])
            updated, transition = store.transition_campaign(
                campaign.campaign_id,
                tenant_id="tenant-demo",
                to_status="investigating",
                expected_version=1,
                actor="analyst",
                role="analyst",
                reason="Start investigation",
                updated_at="2026-12-12T10:00:00.000Z",
            )
            transitions = store.list_campaign_transitions(
                tenant_id="tenant-demo",
                campaign_id=campaign.campaign_id,
            )
            store.put_campaigns([campaign])
            reloaded = store.get_campaign(campaign.campaign_id, tenant_id="tenant-demo")
        self.assertEqual(updated.status, "investigating")
        self.assertEqual(updated.version, 2)
        self.assertEqual(transition.from_status, "open")
        self.assertEqual(transitions, [transition])
        self.assertEqual(reloaded.status, "investigating")
        self.assertEqual(reloaded.version, 2)

    def test_campaign_transition_version_conflict_and_invalid_state_are_rejected(self) -> None:
        with DetectionStore(self.database) as store:
            store.put_many(self.findings)
            campaign = CampaignCorrelator().correlate(
                store.list_findings(tenant_id="tenant-demo")
            )[0]
            store.put_campaigns([campaign])
            with self.assertRaises(CampaignTransitionError) as conflict:
                store.transition_campaign(
                    campaign.campaign_id,
                    tenant_id="tenant-demo",
                    to_status="investigating",
                    expected_version=99,
                    actor="analyst",
                    role="analyst",
                    reason="Stale client",
                    updated_at="2026-12-12T10:00:00.000Z",
                )
            investigating, _ = store.transition_campaign(
                campaign.campaign_id,
                tenant_id="tenant-demo",
                to_status="investigating",
                expected_version=1,
                actor="responder",
                role="responder",
                reason="Investigate host",
                updated_at="2026-12-12T10:01:00.000Z",
            )
            updated, _ = store.transition_campaign(
                investigating.campaign_id,
                tenant_id="tenant-demo",
                to_status="contained",
                expected_version=2,
                actor="responder",
                role="responder",
                reason="Contain host",
                updated_at="2026-12-12T10:02:00.000Z",
            )
            with self.assertRaises(CampaignTransitionError) as invalid:
                store.transition_campaign(
                    updated.campaign_id,
                    tenant_id="tenant-demo",
                    to_status="false_positive",
                    expected_version=3,
                    actor="analyst",
                    role="analyst",
                    reason="Invalid shortcut",
                    updated_at="2026-12-12T10:03:00.000Z",
                )
        self.assertEqual(conflict.exception.code, "campaign_version_conflict")
        self.assertEqual(invalid.exception.code, "transition_invalid")


if __name__ == "__main__":
    unittest.main()
