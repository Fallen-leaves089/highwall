"""Fixture integrity and demo data coverage tests."""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

from highwall_console_api.fixtures import load_bundle
from highwall_console_api.models import ApprovalStatus, CaseStatus, Severity
from highwall_console_api.plans import compute_plan_hash
from tests.helpers import FIXTURE_DIR

REQUIRED_FILES = (
    "cases.json",
    "events.jsonl",
    "entities.json",
    "approvals.json",
    "health.json",
    "queries.json",
)

SECRET_VALUE_PATTERNS = (
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{8,}"),
    re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key)\s*[:=]\s*[^\s,;]+"),
    re.compile(r"(?i)\b[a-z][a-z0-9+.\-]*://[^\s/:@]+:[^\s/@]+@[^\s]+"),
    re.compile(r"-----BEGIN"),
)

SECRET_KEYS = ("password", "cookie", "authorization", "token", "secret", "dsn", "private_key")


def _walk(value: object) -> list[tuple[str, object]]:
    if isinstance(value, dict):
        items: list[tuple[str, object]] = []
        for key, item in value.items():
            items.append((key, item))
            items.extend(_walk(item))
        return items
    if isinstance(value, list):
        items = []
        for item in value:
            items.extend(_walk(item))
        return items
    return []


class FixtureFileTests(unittest.TestCase):
    def test_all_fixture_files_exist(self) -> None:
        for name in REQUIRED_FILES:
            with self.subTest(name=name):
                self.assertTrue((FIXTURE_DIR / name).is_file())

    def test_fixture_files_are_utf8_without_bom(self) -> None:
        for name in REQUIRED_FILES:
            with self.subTest(name=name):
                raw = (FIXTURE_DIR / name).read_bytes()
                self.assertFalse(raw.startswith(b"\xef\xbb\xbf"))
                raw.decode("utf-8")

    def test_fixtures_contain_no_secret_material(self) -> None:
        for name in REQUIRED_FILES:
            raw = (FIXTURE_DIR / name).read_text(encoding="utf-8")
            payloads: list[object] = []
            if name.endswith(".jsonl"):
                payloads = [json.loads(line) for line in raw.splitlines() if line.strip()]
            else:
                payloads.append(json.loads(raw))
            for payload in payloads:
                for key, item in _walk(payload):
                    if isinstance(item, str):
                        for pattern in SECRET_VALUE_PATTERNS:
                            with self.subTest(name=name, key=key, pattern=pattern.pattern):
                                self.assertIsNone(pattern.search(item))
                    if isinstance(key, str) and key.lower() in SECRET_KEYS and isinstance(item, str):
                        with self.subTest(name=name, key=key):
                            self.assertIn(item, {"", "<redacted>"})

    def test_fixtures_use_documentation_addresses(self) -> None:
        bundle = load_bundle(FIXTURE_DIR)
        allowed = {"192.0.2", "198.51.100", "203.0.113"}
        for entity in bundle.entities:
            if entity.entity_type != "ip":
                continue
            octets = entity.display_name.split(".")
            self.assertEqual(len(octets), 4)
            self.assertIn(f"{octets[0]}.{octets[1]}.{octets[2]}", allowed)

    def test_plan_hashes_match_their_payload(self) -> None:
        bundle = load_bundle(FIXTURE_DIR)
        self.assertTrue(bundle.approvals)
        for approval in bundle.approvals:
            self.assertEqual(approval.plan_sha256, compute_plan_hash(approval))

    def test_events_reference_known_cases_and_entities(self) -> None:
        bundle = load_bundle(FIXTURE_DIR)
        case_ids = {case.case_id for case in bundle.cases}
        entity_ids = {entity.entity_id for entity in bundle.entities}
        for event in bundle.events:
            self.assertIn(event.case_id, case_ids)
            for entity_id in event.entity_ids:
                self.assertIn(entity_id, entity_ids)

    def test_edges_reference_known_entities(self) -> None:
        bundle = load_bundle(FIXTURE_DIR)
        entity_ids = {entity.entity_id for entity in bundle.entities}
        for edge in bundle.edges:
            self.assertIn(edge.src_entity_id, entity_ids)
            self.assertIn(edge.dst_entity_id, entity_ids)

    def test_case_evidence_counts_match_the_timeline(self) -> None:
        bundle = load_bundle(FIXTURE_DIR)
        counts: dict[str, int] = {}
        for event in bundle.events:
            counts[event.case_id] = counts.get(event.case_id, 0) + 1
        for case in bundle.cases:
            self.assertEqual(case.evidence_count, counts.get(case.case_id, 0))


class DemoCoverageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.bundle = load_bundle(FIXTURE_DIR)

    def test_at_least_six_cases(self) -> None:
        self.assertGreaterEqual(len(self.bundle.cases), 6)

    def test_all_statuses_are_covered(self) -> None:
        statuses = {case.status for case in self.bundle.cases}
        self.assertEqual(statuses, set(CaseStatus))

    def test_all_severities_are_covered(self) -> None:
        severities = {case.severity for case in self.bundle.cases}
        self.assertEqual(severities, set(Severity))

    def test_at_least_three_entity_types(self) -> None:
        types = {entity.entity_type for entity in self.bundle.entities}
        self.assertGreaterEqual(len(types), 3)
        self.assertTrue({"asset", "user", "ip", "device"} <= types)

    def test_two_pending_approvals_with_r1_and_r2(self) -> None:
        pending = [item for item in self.bundle.approvals if item.status == ApprovalStatus.pending]
        self.assertGreaterEqual(len(pending), 2)
        risks = {item.risk_level.value for item in pending}
        self.assertIn("R1", risks)
        self.assertIn("R2", risks)

    def test_one_degraded_and_one_stale_source(self) -> None:
        statuses = [component.status.value for component in self.bundle.health]
        self.assertGreaterEqual(statuses.count("degraded"), 1)
        self.assertGreaterEqual(statuses.count("stale"), 1)

    def test_timeline_covers_the_required_event_types(self) -> None:
        types = {event.event_type.value for event in self.bundle.events}
        for required in ("detection", "identity", "network", "endpoint", "response"):
            self.assertIn(required, types)

    def test_more_than_thirty_timeline_events(self) -> None:
        self.assertGreaterEqual(len(self.bundle.events), 30)

    def test_query_results_contain_blocked_and_normal_events(self) -> None:
        decisions = {event.decision.value for event in self.bundle.events}
        self.assertIn("blocked", decisions)
        self.assertIn("allowed", decisions)

    def test_events_file_is_jsonl(self) -> None:
        lines = (FIXTURE_DIR / "events.jsonl").read_text(encoding="utf-8").splitlines()
        self.assertGreaterEqual(len(lines), 30)
        for line in lines:
            if line.strip():
                json.loads(line)


class FixtureGeneratorTests(unittest.TestCase):
    def test_generator_output_matches_the_committed_fixtures(self) -> None:
        import sys

        scripts_root = Path(__file__).resolve().parent.parent.parent / "scripts"
        if str(scripts_root) not in sys.path:
            sys.path.insert(0, str(scripts_root))
        import build_workbench_fixtures as generator

        files = generator.build_files()
        for name, content in files.items():
            with self.subTest(name=name):
                current = (FIXTURE_DIR / name).read_text(encoding="utf-8")
                self.assertEqual(current, content)


if __name__ == "__main__":
    unittest.main()
