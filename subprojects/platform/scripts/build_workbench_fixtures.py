#!/usr/bin/env python3
"""Deterministic generator for the APT Workbench demo fixtures.

The fixtures are synthetic: no real names, addresses, domains, tokens or
internal paths. Documentation IP ranges (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24) and the reserved ``.example.test`` domain are used.

Running this script rewrites ``fixtures/workbench`` with byte identical
output. Evidence digests and response plan hashes are computed from the
payloads so the API can verify them.

Usage::

    python subprojects/platform/scripts/build_workbench_fixtures.py
    python subprojects/platform/scripts/build_workbench_fixtures.py --check
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

PLATFORM_ROOT = Path(__file__).resolve().parent.parent
CONSOLE_API_ROOT = PLATFORM_ROOT / "console-api"
FIXTURE_DIR = PLATFORM_ROOT / "fixtures" / "workbench"

if str(CONSOLE_API_ROOT) not in sys.path:
    sys.path.insert(0, str(CONSOLE_API_ROOT))

from highwall_console_api.models import ApprovalRecord  # noqa: E402
from highwall_console_api.plans import compute_plan_hash  # noqa: E402

TENANT = "tenant-demo"

REDACTION_NOTE = (
    "Redacted at ingestion: cookies, authorization headers, request bodies, "
    "response bodies and tokens are never stored."
)

# ---------------------------------------------------------------------------
# Entities
# ---------------------------------------------------------------------------

ENTITIES: list[dict[str, Any]] = [
    {
        "tenant_id": TENANT,
        "entity_id": "asset-web-public",
        "entity_type": "asset",
        "display_name": "Public Web Frontend",
        "aliases": [
            {"alias_type": "hostname", "alias_value": "web-public-01", "confidence": 1.0},
            {"alias_type": "cmdb_tag", "alias_value": "HW-ASSET-0001", "confidence": 0.95},
        ],
        "attributes": {"environment": "production", "exposure": "internet-facing", "owner_team": "platform"},
        "first_seen": "2026-11-02T08:00:00.000Z",
        "last_seen": "2026-12-09T04:50:00.000Z",
        "source_id": "collector-gateway",
    },
    {
        "tenant_id": TENANT,
        "entity_id": "asset-db-prod",
        "entity_type": "asset",
        "display_name": "Production Database Cluster",
        "aliases": [
            {"alias_type": "hostname", "alias_value": "db-cluster-01", "confidence": 1.0},
            {"alias_type": "cmdb_tag", "alias_value": "HW-ASSET-0042", "confidence": 0.95},
        ],
        "attributes": {"environment": "production", "exposure": "internal", "data_class": "restricted"},
        "first_seen": "2026-11-02T08:05:00.000Z",
        "last_seen": "2026-12-09T03:05:00.000Z",
        "source_id": "collector-gateway",
    },
    {
        "tenant_id": TENANT,
        "entity_id": "asset-build-runner",
        "entity_type": "asset",
        "display_name": "Build Runner Pool",
        "aliases": [{"alias_type": "hostname", "alias_value": "build-pool-01", "confidence": 1.0}],
        "attributes": {"environment": "production", "exposure": "internal", "owner_team": "engineering"},
        "first_seen": "2026-11-05T09:00:00.000Z",
        "last_seen": "2026-12-08T13:20:00.000Z",
        "source_id": "collector-gateway",
    },
    {
        "tenant_id": TENANT,
        "entity_id": "asset-backup-vault",
        "entity_type": "asset",
        "display_name": "Backup Archive Node",
        "aliases": [{"alias_type": "hostname", "alias_value": "backup-01", "confidence": 1.0}],
        "attributes": {"environment": "production", "exposure": "internal", "data_class": "restricted"},
        "first_seen": "2026-11-05T09:10:00.000Z",
        "last_seen": "2026-12-08T18:55:00.000Z",
        "source_id": "collector-gateway",
    },
    {
        "tenant_id": TENANT,
        "entity_id": "user-service-acct",
        "entity_type": "user",
        "display_name": "Service Account: CI Deployer",
        "aliases": [
            {"alias_type": "account", "alias_value": "svc-ci-deploy", "confidence": 1.0},
            {"alias_type": "directory_id", "alias_value": "SVC-1180", "confidence": 0.9},
        ],
        "attributes": {"privileged": True, "department": "engineering", "account_type": "service"},
        "first_seen": "2026-11-02T08:20:00.000Z",
        "last_seen": "2026-12-09T03:50:00.000Z",
        "source_id": "idp-sim",
    },
    {
        "tenant_id": TENANT,
        "entity_id": "user-analyst-l1",
        "entity_type": "user",
        "display_name": "L1 Analyst",
        "aliases": [{"alias_type": "account", "alias_value": "analyst.l1", "confidence": 1.0}],
        "attributes": {"privileged": False, "department": "security", "account_type": "human"},
        "first_seen": "2026-11-02T08:25:00.000Z",
        "last_seen": "2026-12-08T21:40:00.000Z",
        "source_id": "idp-sim",
    },
    {
        "tenant_id": TENANT,
        "entity_id": "user-analyst-l2",
        "entity_type": "user",
        "display_name": "L2 Analyst",
        "aliases": [{"alias_type": "account", "alias_value": "analyst.l2", "confidence": 1.0}],
        "attributes": {"privileged": False, "department": "security", "account_type": "human"},
        "first_seen": "2026-11-02T08:26:00.000Z",
        "last_seen": "2026-12-08T09:45:00.000Z",
        "source_id": "idp-sim",
    },
    {
        "tenant_id": TENANT,
        "entity_id": "user-admin-ops",
        "entity_type": "user",
        "display_name": "Platform Operator",
        "aliases": [{"alias_type": "account", "alias_value": "platform.ops", "confidence": 1.0}],
        "attributes": {"privileged": True, "department": "platform", "account_type": "human"},
        "first_seen": "2026-11-02T08:30:00.000Z",
        "last_seen": "2026-12-08T18:50:00.000Z",
        "source_id": "idp-sim",
    },
    {
        "tenant_id": TENANT,
        "entity_id": "user-contractor-ext",
        "entity_type": "user",
        "display_name": "External Contractor Account",
        "aliases": [{"alias_type": "account", "alias_value": "contractor.ext", "confidence": 1.0}],
        "attributes": {"privileged": False, "department": "external", "account_type": "human"},
        "first_seen": "2026-11-20T10:00:00.000Z",
        "last_seen": "2026-12-08T08:30:00.000Z",
        "source_id": "idp-sim",
    },
    {
        "tenant_id": TENANT,
        "entity_id": "ip-203.0.113.10",
        "entity_type": "ip",
        "display_name": "203.0.113.10",
        "aliases": [{"alias_type": "address", "alias_value": "203.0.113.10", "confidence": 1.0}],
        "attributes": {"asn": 64500, "geolocation": "documentation-range", "reputation": "untrusted"},
        "first_seen": "2026-12-09T03:55:00.000Z",
        "last_seen": "2026-12-09T04:45:00.000Z",
        "source_id": "edge-main",
    },
    {
        "tenant_id": TENANT,
        "entity_id": "ip-198.51.100.24",
        "entity_type": "ip",
        "display_name": "198.51.100.24",
        "aliases": [{"alias_type": "address", "alias_value": "198.51.100.24", "confidence": 1.0}],
        "attributes": {"asn": 64501, "geolocation": "documentation-range", "reputation": "unknown"},
        "first_seen": "2026-12-08T21:05:00.000Z",
        "last_seen": "2026-12-08T22:20:00.000Z",
        "source_id": "net-flow-sim",
    },
    {
        "tenant_id": TENANT,
        "entity_id": "ip-192.0.2.77",
        "entity_type": "ip",
        "display_name": "192.0.2.77",
        "aliases": [{"alias_type": "address", "alias_value": "192.0.2.77", "confidence": 1.0}],
        "attributes": {"asn": 64502, "geolocation": "documentation-range", "reputation": "scanner"},
        "first_seen": "2026-12-03T06:40:00.000Z",
        "last_seen": "2026-12-08T07:50:00.000Z",
        "source_id": "net-flow-sim",
    },
    {
        "tenant_id": TENANT,
        "entity_id": "ip-203.0.113.55",
        "entity_type": "ip",
        "display_name": "203.0.113.55",
        "aliases": [{"alias_type": "address", "alias_value": "203.0.113.55", "confidence": 1.0}],
        "attributes": {"asn": 64503, "geolocation": "documentation-range", "reputation": "untrusted"},
        "first_seen": "2026-12-07T15:40:00.000Z",
        "last_seen": "2026-12-07T16:10:00.000Z",
        "source_id": "net-flow-sim",
    },
    {
        "tenant_id": TENANT,
        "entity_id": "device-lt-4412",
        "entity_type": "device",
        "display_name": "Laptop LT-4412",
        "aliases": [{"alias_type": "hostname", "alias_value": "LT-4412", "confidence": 1.0}],
        "attributes": {"platform": "linux", "managed": True, "department": "security"},
        "first_seen": "2026-11-10T12:00:00.000Z",
        "last_seen": "2026-12-07T16:12:00.000Z",
        "source_id": "edr-sim",
    },
    {
        "tenant_id": TENANT,
        "entity_id": "device-srv-db-02",
        "entity_type": "device",
        "display_name": "Database Node DB-02",
        "aliases": [{"alias_type": "hostname", "alias_value": "DB-02", "confidence": 1.0}],
        "attributes": {"platform": "linux", "managed": True, "role": "database"},
        "first_seen": "2026-11-02T08:35:00.000Z",
        "last_seen": "2026-12-09T03:02:00.000Z",
        "source_id": "edr-sim",
    },
    {
        "tenant_id": TENANT,
        "entity_id": "device-web-01",
        "entity_type": "device",
        "display_name": "Web Node WEB-01",
        "aliases": [{"alias_type": "hostname", "alias_value": "WEB-01", "confidence": 1.0}],
        "attributes": {"platform": "linux", "managed": True, "role": "web"},
        "first_seen": "2026-11-02T08:12:00.000Z",
        "last_seen": "2026-12-09T04:50:00.000Z",
        "source_id": "edr-sim",
    },
    {
        "tenant_id": TENANT,
        "entity_id": "device-wks-build-07",
        "entity_type": "device",
        "display_name": "Build Workstation BUILD-07",
        "aliases": [{"alias_type": "hostname", "alias_value": "BUILD-07", "confidence": 1.0}],
        "attributes": {"platform": "windows", "managed": True, "role": "build"},
        "first_seen": "2026-11-05T09:20:00.000Z",
        "last_seen": "2026-12-09T03:48:00.000Z",
        "source_id": "edr-sim",
    },
    {
        "tenant_id": TENANT,
        "entity_id": "device-hst-jump-03",
        "entity_type": "device",
        "display_name": "Jump Host JUMP-03",
        "aliases": [{"alias_type": "hostname", "alias_value": "JUMP-03", "confidence": 1.0}],
        "attributes": {"platform": "linux", "managed": True, "role": "bastion"},
        "first_seen": "2026-11-03T07:00:00.000Z",
        "last_seen": "2026-12-07T16:05:00.000Z",
        "source_id": "edr-sim",
    },
]

EDGES: list[dict[str, Any]] = [
    {
        "tenant_id": TENANT,
        "src_entity_id": "ip-203.0.113.10",
        "dst_entity_id": "asset-web-public",
        "relation": "targeted",
        "confidence": 0.94,
        "first_seen": "2026-12-09T03:55:00.000Z",
        "last_seen": "2026-12-09T04:45:00.000Z",
        "evidence_event_id": "evt-00010001",
    },
    {
        "tenant_id": TENANT,
        "src_entity_id": "device-web-01",
        "dst_entity_id": "asset-web-public",
        "relation": "hosted_on",
        "confidence": 1.0,
        "first_seen": "2026-11-02T08:12:00.000Z",
        "last_seen": "2026-12-09T04:50:00.000Z",
        "evidence_event_id": "evt-00010003",
    },
    {
        "tenant_id": TENANT,
        "src_entity_id": "user-service-acct",
        "dst_entity_id": "device-wks-build-07",
        "relation": "authenticated_from",
        "confidence": 0.88,
        "first_seen": "2026-12-08T13:10:00.000Z",
        "last_seen": "2026-12-09T03:48:00.000Z",
        "evidence_event_id": "evt-00030001",
    },
    {
        "tenant_id": TENANT,
        "src_entity_id": "device-wks-build-07",
        "dst_entity_id": "asset-build-runner",
        "relation": "member_of",
        "confidence": 1.0,
        "first_seen": "2026-11-05T09:25:00.000Z",
        "last_seen": "2026-12-08T13:20:00.000Z",
        "evidence_event_id": "evt-00090001",
    },
    {
        "tenant_id": TENANT,
        "src_entity_id": "device-lt-4412",
        "dst_entity_id": "asset-db-prod",
        "relation": "connected_to",
        "confidence": 0.76,
        "first_seen": "2026-12-07T15:30:00.000Z",
        "last_seen": "2026-12-07T16:02:00.000Z",
        "evidence_event_id": "evt-00060001",
    },
    {
        "tenant_id": TENANT,
        "src_entity_id": "device-lt-4412",
        "dst_entity_id": "ip-203.0.113.55",
        "relation": "communicated_with",
        "confidence": 0.82,
        "first_seen": "2026-12-07T15:40:00.000Z",
        "last_seen": "2026-12-07T16:10:00.000Z",
        "evidence_event_id": "evt-00060003",
    },
    {
        "tenant_id": TENANT,
        "src_entity_id": "user-analyst-l1",
        "dst_entity_id": "ip-198.51.100.24",
        "relation": "authenticated_from",
        "confidence": 0.71,
        "first_seen": "2026-12-08T21:05:00.000Z",
        "last_seen": "2026-12-08T22:20:00.000Z",
        "evidence_event_id": "evt-00020001",
    },
    {
        "tenant_id": TENANT,
        "src_entity_id": "ip-198.51.100.24",
        "dst_entity_id": "asset-web-public",
        "relation": "scanned",
        "confidence": 0.9,
        "first_seen": "2026-12-08T21:30:00.000Z",
        "last_seen": "2026-12-08T22:10:00.000Z",
        "evidence_event_id": "evt-00120001",
    },
    {
        "tenant_id": TENANT,
        "src_entity_id": "user-contractor-ext",
        "dst_entity_id": "ip-192.0.2.77",
        "relation": "authenticated_from",
        "confidence": 0.68,
        "first_seen": "2026-12-08T07:20:00.000Z",
        "last_seen": "2026-12-08T07:50:00.000Z",
        "evidence_event_id": "evt-00110001",
    },
    {
        "tenant_id": TENANT,
        "src_entity_id": "user-admin-ops",
        "dst_entity_id": "asset-backup-vault",
        "relation": "accessed",
        "confidence": 0.97,
        "first_seen": "2026-12-08T18:45:00.000Z",
        "last_seen": "2026-12-08T18:55:00.000Z",
        "evidence_event_id": "evt-00080001",
    },
    {
        "tenant_id": TENANT,
        "src_entity_id": "device-srv-db-02",
        "dst_entity_id": "asset-db-prod",
        "relation": "hosted_on",
        "confidence": 1.0,
        "first_seen": "2026-11-02T08:35:00.000Z",
        "last_seen": "2026-12-09T03:02:00.000Z",
        "evidence_event_id": "evt-00060004",
    },
    {
        "tenant_id": TENANT,
        "src_entity_id": "device-hst-jump-03",
        "dst_entity_id": "asset-db-prod",
        "relation": "connected_to",
        "confidence": 0.8,
        "first_seen": "2026-12-07T16:00:00.000Z",
        "last_seen": "2026-12-07T16:05:00.000Z",
        "evidence_event_id": "evt-00060005",
    },
    {
        "tenant_id": TENANT,
        "src_entity_id": "user-service-acct",
        "dst_entity_id": "asset-build-runner",
        "relation": "authenticated_from",
        "confidence": 0.92,
        "first_seen": "2026-11-05T09:30:00.000Z",
        "last_seen": "2026-12-08T13:18:00.000Z",
        "evidence_event_id": "evt-00070003",
    },
    {
        "tenant_id": TENANT,
        "src_entity_id": "ip-192.0.2.77",
        "dst_entity_id": "asset-web-public",
        "relation": "scanned",
        "confidence": 0.87,
        "first_seen": "2026-12-03T06:40:00.000Z",
        "last_seen": "2026-12-04T10:45:00.000Z",
        "evidence_event_id": "evt-00040001",
    },
    {
        "tenant_id": TENANT,
        "src_entity_id": "user-analyst-l2",
        "dst_entity_id": "asset-web-public",
        "relation": "owns",
        "confidence": 1.0,
        "first_seen": "2026-11-02T08:26:00.000Z",
        "last_seen": "2026-12-08T09:45:00.000Z",
        "evidence_event_id": "evt-00050002",
    },
    {
        "tenant_id": TENANT,
        "src_entity_id": "user-analyst-l1",
        "dst_entity_id": "asset-web-public",
        "relation": "owns",
        "confidence": 1.0,
        "first_seen": "2026-11-02T08:25:00.000Z",
        "last_seen": "2026-12-08T21:40:00.000Z",
        "evidence_event_id": "evt-00020003",
    },
]

# ---------------------------------------------------------------------------
# Events
# ---------------------------------------------------------------------------

EVENT_TEMPLATES: list[dict[str, Any]] = [
    # case 0001 - SQL injection campaign
    {
        "case_id": "case-2026-0001",
        "event_id": "evt-00010001",
        "observed_at": "2026-12-09T03:55:00.000Z",
        "event_type": "detection",
        "event_class": "detection_finding",
        "title": "Blocked SQL injection attempt on public frontend",
        "description": "Edge policy rejected a request whose parameter payload matched the injection rule set.",
        "source_id": "edge-main",
        "source_type": "highwall.edge",
        "rule_ids": ["HW-WAF-001"],
        "entity_ids": ["asset-web-public", "ip-203.0.113.10"],
        "decision": "blocked",
        "severity": "critical",
        "technique_candidates": ["T1190"],
        "normalized": {"action": "block", "rule_name": "sql_injection", "sensor": "waf", "http_method": "POST"},
    },
    {
        "case_id": "case-2026-0001",
        "event_id": "evt-00010002",
        "observed_at": "2026-12-09T04:05:00.000Z",
        "event_type": "network",
        "event_class": "network_detection",
        "title": "Repeated hostile requests from a single egress address",
        "description": "Flow records show one source address generating denied requests across twelve endpoints.",
        "source_id": "net-flow-sim",
        "source_type": "sim.netflow",
        "rule_ids": ["HW-NET-002"],
        "entity_ids": ["ip-203.0.113.10", "asset-web-public"],
        "decision": "detected",
        "severity": "high",
        "technique_candidates": ["T1595"],
        "normalized": {"action": "observe", "flow_direction": "inbound", "packets": 4211},
    },
    {
        "case_id": "case-2026-0001",
        "event_id": "evt-00010003",
        "observed_at": "2026-12-09T04:12:00.000Z",
        "event_type": "endpoint",
        "event_class": "process_activity",
        "title": "Web worker spawned an unexpected child shell",
        "description": "Endpoint telemetry recorded a shell child started from the web worker service account.",
        "source_id": "edr-sim",
        "source_type": "sim.edr",
        "rule_ids": ["HW-EDR-007"],
        "entity_ids": ["device-web-01", "asset-web-public"],
        "decision": "escalated",
        "severity": "critical",
        "technique_candidates": ["T1059"],
        "normalized": {"action": "observe", "process": "shell", "parent": "web-worker"},
    },
    {
        "case_id": "case-2026-0001",
        "event_id": "evt-00010004",
        "observed_at": "2026-12-09T04:20:00.000Z",
        "event_type": "identity",
        "event_class": "authentication",
        "title": "Service account token presented from an unapproved host",
        "description": "Identity provider accepted an assertion for the deploy service account from a host that is not registered.",
        "source_id": "idp-sim",
        "source_type": "sim.idp",
        "rule_ids": ["HW-IAM-004"],
        "entity_ids": ["user-service-acct", "device-wks-build-07"],
        "decision": "detected",
        "severity": "high",
        "technique_candidates": ["T1078"],
        "normalized": {"action": "observe", "authentication_method": "oauth_assertion", "result": "accepted"},
    },
    {
        "case_id": "case-2026-0001",
        "event_id": "evt-00010005",
        "observed_at": "2026-12-09T04:45:00.000Z",
        "event_type": "response",
        "event_class": "policy_decision",
        "title": "Edge rate limit applied to the offending egress address",
        "description": "Rate limiting was applied to the source address; no further blocked requests were observed.",
        "source_id": "edge-main",
        "source_type": "highwall.edge",
        "rule_ids": ["HW-WAF-002"],
        "entity_ids": ["ip-203.0.113.10"],
        "decision": "responded",
        "severity": "medium",
        "technique_candidates": [],
        "normalized": {"action": "rate_limit", "scope": "source_address"},
    },
    # case 0002 - impossible travel
    {
        "case_id": "case-2026-0002",
        "event_id": "evt-00020001",
        "observed_at": "2026-12-08T21:05:00.000Z",
        "event_type": "identity",
        "event_class": "authentication_observation",
        "title": "Impossible travel sign-in detected for an analyst account",
        "description": "Two successful sign-ins occurred from addresses separated by an impossible travel distance.",
        "source_id": "idp-sim",
        "source_type": "sim.idp",
        "rule_ids": ["HW-IAM-001"],
        "entity_ids": ["user-analyst-l1", "ip-198.51.100.24"],
        "decision": "detected",
        "severity": "high",
        "technique_candidates": ["T1078"],
        "normalized": {"action": "observe", "result": "success", "distance_km": 6120, "elapsed_minutes": 11},
    },
    {
        "case_id": "case-2026-0002",
        "event_id": "evt-00020002",
        "observed_at": "2026-12-08T21:40:00.000Z",
        "event_type": "network",
        "event_class": "network_activity",
        "title": "Sign-in source range differs from the registered egress set",
        "description": "The observed source range is not part of the egress allow list for this account.",
        "source_id": "net-flow-sim",
        "source_type": "sim.netflow",
        "rule_ids": ["HW-NET-004"],
        "entity_ids": ["ip-198.51.100.24", "user-analyst-l1"],
        "decision": "observed",
        "severity": "medium",
        "technique_candidates": [],
        "normalized": {"action": "observe", "allow_list_match": False},
    },
    {
        "case_id": "case-2026-0002",
        "event_id": "evt-00020003",
        "observed_at": "2026-12-08T22:10:00.000Z",
        "event_type": "identity",
        "event_class": "iam_change",
        "title": "Password reset requested outside working hours",
        "description": "A self-service reset was requested shortly after the anomalous sign-in.",
        "source_id": "idp-sim",
        "source_type": "sim.idp",
        "rule_ids": ["HW-IAM-006"],
        "entity_ids": ["user-analyst-l1"],
        "decision": "escalated",
        "severity": "medium",
        "technique_candidates": [],
        "normalized": {"action": "observe", "change": "password_reset"},
    },
    {
        "case_id": "case-2026-0002",
        "event_id": "evt-00020004",
        "observed_at": "2026-12-08T22:20:00.000Z",
        "event_type": "access",
        "event_class": "session",
        "title": "Suspicious inbox automation rule created",
        "description": "A forwarding rule was created on the account. Message content is not collected by the platform.",
        "source_id": "idp-sim",
        "source_type": "sim.idp",
        "rule_ids": ["HW-IAM-009"],
        "entity_ids": ["user-analyst-l1"],
        "decision": "detected",
        "severity": "high",
        "technique_candidates": ["T1114.003"],
        "normalized": {"action": "observe", "change": "inbox_rule", "content_collected": False},
    },
    # case 0003 - credential replay
    {
        "case_id": "case-2026-0003",
        "event_id": "evt-00030001",
        "observed_at": "2026-12-08T13:10:00.000Z",
        "event_type": "identity",
        "event_class": "authentication_observation",
        "title": "Service account password replayed from a new host",
        "description": "The deploy service account password was replayed from a new host.",
        "source_id": "idp-sim",
        "source_type": "sim.idp",
        "rule_ids": ["HW-IAM-003"],
        "entity_ids": ["user-service-acct", "device-wks-build-07"],
        "decision": "detected",
        "severity": "medium",
        "technique_candidates": ["T1078.004"],
        "normalized": {"action": "observe", "authentication_method": "password", "known_host": False},
    },
    {
        "case_id": "case-2026-0003",
        "event_id": "evt-00030002",
        "observed_at": "2026-12-08T13:20:00.000Z",
        "event_type": "endpoint",
        "event_class": "process_activity",
        "title": "Credential material read from a process environment block",
        "description": "Endpoint telemetry observed a build step reading an environment block that carries a deployment token.",
        "source_id": "edr-sim",
        "source_type": "sim.edr",
        "rule_ids": ["HW-EDR-003"],
        "entity_ids": ["device-wks-build-07"],
        "decision": "detected",
        "severity": "high",
        "technique_candidates": ["T1552.001"],
        "normalized": {"action": "observe", "technique": "credentials_from_environment", "value_recorded": False},
    },
    {
        "case_id": "case-2026-0003",
        "event_id": "evt-00030003",
        "observed_at": "2026-12-08T13:26:00.000Z",
        "event_type": "response",
        "event_class": "policy_decision",
        "title": "Build runner credentials rotated",
        "description": "The deploy service account secret was rotated and the previous value was invalidated.",
        "source_id": "collector-gateway",
        "source_type": "highwall.collector",
        "rule_ids": ["HW-RESP-001"],
        "entity_ids": ["user-service-acct"],
        "decision": "responded",
        "severity": "low",
        "technique_candidates": [],
        "normalized": {"action": "rotate_credential", "reversible": True},
    },
    {
        "case_id": "case-2026-0003",
        "event_id": "evt-00030004",
        "observed_at": "2026-12-08T13:32:00.000Z",
        "event_type": "access",
        "event_class": "api_activity",
        "title": "Build pipeline executed with an elevated token",
        "description": "A pipeline run used an elevated token scope that the build definition does not declare.",
        "source_id": "edr-sim",
        "source_type": "sim.edr",
        "rule_ids": ["HW-EDR-011"],
        "entity_ids": ["device-wks-build-07", "user-service-acct"],
        "decision": "contained",
        "severity": "medium",
        "technique_candidates": [],
        "normalized": {"action": "observe", "token_scope": "elevated", "declared": False},
    },
    # case 0004 - scanner probing
    {
        "case_id": "case-2026-0004",
        "event_id": "evt-00040001",
        "observed_at": "2026-12-03T06:40:00.000Z",
        "event_type": "detection",
        "event_class": "detection_finding",
        "title": "Known scanner signature seen on the edge listener",
        "description": "Request fingerprint matches the registered external vulnerability scanner.",
        "source_id": "edge-main",
        "source_type": "highwall.edge",
        "rule_ids": ["HW-WAF-011"],
        "entity_ids": ["asset-web-public", "ip-192.0.2.77"],
        "decision": "blocked",
        "severity": "low",
        "technique_candidates": ["T1595.002"],
        "normalized": {"action": "block", "rule_name": "scanner_signature"},
    },
    {
        "case_id": "case-2026-0004",
        "event_id": "evt-00040002",
        "observed_at": "2026-12-04T10:45:00.000Z",
        "event_type": "network",
        "event_class": "network_activity",
        "title": "Scanner fingerprint confirmed against the asset inventory",
        "description": "The address is registered in the scanner inventory; no exploitation was observed.",
        "source_id": "net-flow-sim",
        "source_type": "sim.netflow",
        "rule_ids": ["HW-NET-007"],
        "entity_ids": ["ip-192.0.2.77"],
        "decision": "observed",
        "severity": "informational",
        "technique_candidates": [],
        "normalized": {"action": "observe", "inventory_match": True},
    },
    # case 0005 - nightly vulnerability scan
    {
        "case_id": "case-2026-0005",
        "event_id": "evt-00050001",
        "observed_at": "2026-12-03T07:20:00.000Z",
        "event_type": "detection",
        "event_class": "detection_finding",
        "title": "Nightly vulnerability scan triggered a payload rule",
        "description": "A scheduled internal scan produced traffic that matched the injection payload rule.",
        "source_id": "edge-main",
        "source_type": "highwall.edge",
        "rule_ids": ["HW-WAF-014"],
        "entity_ids": ["asset-web-public"],
        "decision": "detected",
        "severity": "informational",
        "technique_candidates": [],
        "normalized": {"action": "detect", "rule_name": "sql_injection", "scheduled_scan": True},
    },
    {
        "case_id": "case-2026-0005",
        "event_id": "evt-00050002",
        "observed_at": "2026-12-03T07:25:00.000Z",
        "event_type": "policy",
        "event_class": "policy_decision",
        "title": "Scan window allow list matched",
        "description": "The request originated inside the approved scan window and was allowed to continue.",
        "source_id": "collector-gateway",
        "source_type": "highwall.collector",
        "rule_ids": ["HW-POL-002"],
        "entity_ids": ["asset-web-public"],
        "decision": "allowed",
        "severity": "informational",
        "technique_candidates": [],
        "normalized": {"action": "allow", "policy": "scan_window"},
    },
    # case 0006 - lateral movement
    {
        "case_id": "case-2026-0006",
        "event_id": "evt-00060001",
        "observed_at": "2026-12-07T15:30:00.000Z",
        "event_type": "detection",
        "event_class": "detection_finding",
        "title": "Database segment reached from an unmanaged workstation",
        "description": "A workstation outside the management group opened an administrative session on the database segment.",
        "source_id": "edge-main",
        "source_type": "highwall.edge",
        "rule_ids": ["HW-WAF-006"],
        "entity_ids": ["device-lt-4412", "asset-db-prod"],
        "decision": "detected",
        "severity": "critical",
        "technique_candidates": ["T1021"],
        "normalized": {"action": "detect", "rule_name": "unmanaged_segment_access"},
    },
    {
        "case_id": "case-2026-0006",
        "event_id": "evt-00060002",
        "observed_at": "2026-12-07T15:38:00.000Z",
        "event_type": "endpoint",
        "event_class": "process_activity",
        "title": "Credential dumping tool signature detected",
        "description": "Endpoint telemetry matched a memory access pattern used by credential dumping tooling.",
        "source_id": "edr-sim",
        "source_type": "sim.edr",
        "rule_ids": ["HW-EDR-002"],
        "entity_ids": ["device-lt-4412"],
        "decision": "escalated",
        "severity": "critical",
        "technique_candidates": ["T1003"],
        "normalized": {"action": "detect", "technique": "credential_dumping", "memory_captured": False},
    },
    {
        "case_id": "case-2026-0006",
        "event_id": "evt-00060003",
        "observed_at": "2026-12-07T15:40:00.000Z",
        "event_type": "network",
        "event_class": "network_detection",
        "title": "Outbound beacon to a rarely contacted destination observed",
        "description": "The workstation contacted a destination that has no historical relationship with the organization.",
        "source_id": "net-flow-sim",
        "source_type": "sim.netflow",
        "rule_ids": ["HW-NET-009"],
        "entity_ids": ["device-lt-4412", "ip-203.0.113.55"],
        "decision": "detected",
        "severity": "high",
        "technique_candidates": ["T1071"],
        "normalized": {"action": "observe", "direction": "outbound", "bytes_out": 18244},
    },
    {
        "case_id": "case-2026-0006",
        "event_id": "evt-00060004",
        "observed_at": "2026-12-07T16:05:00.000Z",
        "event_type": "response",
        "event_class": "policy_decision",
        "title": "Workstation isolated and active session revoked",
        "description": "The approved isolation plan was applied to the workstation and the session token was invalidated.",
        "source_id": "collector-gateway",
        "source_type": "highwall.collector",
        "rule_ids": ["HW-RESP-002"],
        "entity_ids": ["device-lt-4412"],
        "decision": "responded",
        "severity": "medium",
        "technique_candidates": [],
        "normalized": {"action": "isolate_endpoint", "reversible": True},
    },
    {
        "case_id": "case-2026-0006",
        "event_id": "evt-00060005",
        "observed_at": "2026-12-07T16:12:00.000Z",
        "event_type": "endpoint",
        "event_class": "process_activity",
        "title": "Persistence check on the jump host completed without findings",
        "description": "The scheduled persistence check did not find matching indicators on the bastion host.",
        "source_id": "edr-sim",
        "source_type": "sim.edr",
        "rule_ids": ["HW-EDR-021"],
        "entity_ids": ["device-hst-jump-03"],
        "decision": "allowed",
        "severity": "low",
        "technique_candidates": [],
        "normalized": {"action": "observe", "check": "persistence", "findings": 0},
    },
    # case 0007 - service account token misuse
    {
        "case_id": "case-2026-0007",
        "event_id": "evt-00070001",
        "observed_at": "2026-12-08T12:40:00.000Z",
        "event_type": "identity",
        "event_class": "authentication_observation",
        "title": "Service account token used outside the approved host set",
        "description": "The deploy service account presented a token from a host that is not part of the approved set.",
        "source_id": "idp-sim",
        "source_type": "sim.idp",
        "rule_ids": ["HW-IAM-005"],
        "entity_ids": ["user-service-acct", "device-wks-build-07"],
        "decision": "detected",
        "severity": "high",
        "technique_candidates": ["T1078"],
        "normalized": {"action": "observe", "approved_host_set": False},
    },
    {
        "case_id": "case-2026-0007",
        "event_id": "evt-00070002",
        "observed_at": "2026-12-08T12:48:00.000Z",
        "event_type": "access",
        "event_class": "api_activity",
        "title": "Replayed token rejected by the internal API",
        "description": "The internal API rejected the replayed token because its audience did not match.",
        "source_id": "edge-main",
        "source_type": "highwall.edge",
        "rule_ids": ["HW-API-002"],
        "entity_ids": ["user-service-acct", "asset-db-prod"],
        "decision": "blocked",
        "severity": "high",
        "technique_candidates": [],
        "normalized": {"action": "block", "rule_name": "token_audience_mismatch"},
    },
    {
        "case_id": "case-2026-0007",
        "event_id": "evt-00070003",
        "observed_at": "2026-12-08T13:18:00.000Z",
        "event_type": "identity",
        "event_class": "iam_change",
        "title": "Owner of the service account is not confirmed",
        "description": "The account has no confirmed owner in the identity provider; the change request is still open.",
        "source_id": "idp-sim",
        "source_type": "sim.idp",
        "rule_ids": ["HW-IAM-008"],
        "entity_ids": ["user-service-acct"],
        "decision": "observed",
        "severity": "medium",
        "technique_candidates": [],
        "normalized": {"action": "observe", "owner_confirmed": False},
    },
    # case 0008 - backup access outside change window
    {
        "case_id": "case-2026-0008",
        "event_id": "evt-00080001",
        "observed_at": "2026-12-08T18:45:00.000Z",
        "event_type": "access",
        "event_class": "storage_access",
        "title": "Backup archive read outside the approved change window",
        "description": "Archive objects were listed by an operator account without a matching change record.",
        "source_id": "collector-gateway",
        "source_type": "highwall.collector",
        "rule_ids": ["HW-STORAGE-001"],
        "entity_ids": ["asset-backup-vault", "user-admin-ops"],
        "decision": "detected",
        "severity": "medium",
        "technique_candidates": ["T1530"],
        "normalized": {"action": "observe", "operation": "list_objects", "change_record": False},
    },
    {
        "case_id": "case-2026-0008",
        "event_id": "evt-00080002",
        "observed_at": "2026-12-08T18:55:00.000Z",
        "event_type": "identity",
        "event_class": "iam_change",
        "title": "Change record missing for the archive operation",
        "description": "No approved change record was found for the operator account in that time window.",
        "source_id": "idp-sim",
        "source_type": "sim.idp",
        "rule_ids": ["HW-IAM-010"],
        "entity_ids": ["user-admin-ops"],
        "decision": "observed",
        "severity": "low",
        "technique_candidates": [],
        "normalized": {"action": "observe", "change_record": False},
    },
    # case 0009 - device enrollment
    {
        "case_id": "case-2026-0009",
        "event_id": "evt-00090001",
        "observed_at": "2026-12-06T14:20:00.000Z",
        "event_type": "identity",
        "event_class": "user_inventory",
        "title": "Device enrolled without a matching asset record",
        "description": "A workstation enrolled into the management domain but has no inventory entry.",
        "source_id": "idp-sim",
        "source_type": "sim.idp",
        "rule_ids": ["HW-IAM-012"],
        "entity_ids": ["device-wks-build-07", "asset-build-runner"],
        "decision": "observed",
        "severity": "low",
        "technique_candidates": [],
        "normalized": {"action": "observe", "inventory_match": False},
    },
    {
        "case_id": "case-2026-0009",
        "event_id": "evt-00090002",
        "observed_at": "2026-12-06T14:30:00.000Z",
        "event_type": "endpoint",
        "event_class": "user_inventory",
        "title": "Agent check-in reported a missing inventory tag",
        "description": "The endpoint agent reported no asset tag; the enrollment is pending a review.",
        "source_id": "edr-sim",
        "source_type": "sim.edr",
        "rule_ids": ["HW-EDR-030"],
        "entity_ids": ["device-wks-build-07"],
        "decision": "observed",
        "severity": "informational",
        "technique_candidates": [],
        "normalized": {"action": "observe", "inventory_tag": None},
    },
    # case 0010 - certificate expiry
    {
        "case_id": "case-2026-0010",
        "event_id": "evt-00100001",
        "observed_at": "2026-12-02T06:00:00.000Z",
        "event_type": "policy",
        "event_class": "security_control",
        "title": "Management endpoint certificate expiry warning",
        "description": "The listener certificate is inside the renewal window. Key material is not collected.",
        "source_id": "collector-gateway",
        "source_type": "highwall.collector",
        "rule_ids": ["HW-POL-005"],
        "entity_ids": ["asset-web-public"],
        "decision": "observed",
        "severity": "informational",
        "technique_candidates": [],
        "normalized": {"action": "observe", "check": "certificate_expiry", "key_material_collected": False},
    },
    {
        "case_id": "case-2026-0010",
        "event_id": "evt-00100002",
        "observed_at": "2026-12-02T06:40:00.000Z",
        "event_type": "response",
        "event_class": "policy_decision",
        "title": "Certificate renewed and listener reloaded",
        "description": "The certificate was renewed through the configuration pipeline and the listener was reloaded.",
        "source_id": "collector-gateway",
        "source_type": "highwall.collector",
        "rule_ids": ["HW-RESP-004"],
        "entity_ids": ["asset-web-public"],
        "decision": "responded",
        "severity": "informational",
        "technique_candidates": [],
        "normalized": {"action": "reload_listener", "reversible": True},
    },
    # case 0011 - contractor account
    {
        "case_id": "case-2026-0011",
        "event_id": "evt-00110001",
        "observed_at": "2026-12-08T07:20:00.000Z",
        "event_type": "identity",
        "event_class": "authentication_observation",
        "title": "Contractor account active outside the engagement window",
        "description": "The account was used after the engagement window recorded in the identity provider ended.",
        "source_id": "idp-sim",
        "source_type": "sim.idp",
        "rule_ids": ["HW-IAM-011"],
        "entity_ids": ["user-contractor-ext", "ip-192.0.2.77"],
        "decision": "detected",
        "severity": "medium",
        "technique_candidates": ["T1078"],
        "normalized": {"action": "observe", "within_engagement_window": False},
    },
    {
        "case_id": "case-2026-0011",
        "event_id": "evt-00110002",
        "observed_at": "2026-12-08T07:45:00.000Z",
        "event_type": "response",
        "event_class": "policy_decision",
        "title": "Contractor session limited to the shared workspace",
        "description": "Access was reduced to the shared workspace until the engagement window is extended.",
        "source_id": "collector-gateway",
        "source_type": "highwall.collector",
        "rule_ids": ["HW-RESP-003"],
        "entity_ids": ["user-contractor-ext"],
        "decision": "contained",
        "severity": "low",
        "technique_candidates": [],
        "normalized": {"action": "reduce_scope", "reversible": True},
    },
    {
        "case_id": "case-2026-0011",
        "event_id": "evt-00110003",
        "observed_at": "2026-12-08T08:30:00.000Z",
        "event_type": "endpoint",
        "event_class": "process_activity",
        "title": "Local privilege check on the contractor workstation",
        "description": "The privilege check did not find administrator rights on the workstation.",
        "source_id": "edr-sim",
        "source_type": "sim.edr",
        "rule_ids": ["HW-EDR-014"],
        "entity_ids": ["device-wks-build-07"],
        "decision": "allowed",
        "severity": "low",
        "technique_candidates": [],
        "normalized": {"action": "observe", "check": "local_privilege", "findings": 0},
    },
    # case 0012 - false positive internal scanner
    {
        "case_id": "case-2026-0012",
        "event_id": "evt-00120001",
        "observed_at": "2026-12-05T08:40:00.000Z",
        "event_type": "detection",
        "event_class": "detection_finding",
        "title": "Policy alert raised for an internal scan host",
        "description": "Traffic from the registered internal scanner matched a host policy rule.",
        "source_id": "edge-main",
        "source_type": "highwall.edge",
        "rule_ids": ["HW-WAF-009"],
        "entity_ids": ["ip-198.51.100.24", "asset-web-public"],
        "decision": "detected",
        "severity": "high",
        "technique_candidates": [],
        "normalized": {"action": "detect", "rule_name": "internal_host_policy"},
    },
    {
        "case_id": "case-2026-0012",
        "event_id": "evt-00120002",
        "observed_at": "2026-12-05T08:50:00.000Z",
        "event_type": "policy",
        "event_class": "policy_decision",
        "title": "Source confirmed as an authorized internal scanner",
        "description": "The source address is registered in the scanner inventory, so the alert was closed as a false positive.",
        "source_id": "collector-gateway",
        "source_type": "highwall.collector",
        "rule_ids": ["HW-POL-001"],
        "entity_ids": ["ip-198.51.100.24"],
        "decision": "allowed",
        "severity": "informational",
        "technique_candidates": [],
        "normalized": {"action": "allow", "policy": "scanner_inventory"},
    },
    {
        "case_id": "case-2026-0012",
        "event_id": "evt-00120003",
        "observed_at": "2026-12-05T09:00:00.000Z",
        "event_type": "network",
        "event_class": "network_activity",
        "title": "Scan traffic matched the approved profile",
        "description": "Request cadence and headers matched the approved scanning profile.",
        "source_id": "net-flow-sim",
        "source_type": "sim.netflow",
        "rule_ids": ["HW-NET-011"],
        "entity_ids": ["ip-198.51.100.24"],
        "decision": "observed",
        "severity": "low",
        "technique_candidates": [],
        "normalized": {"action": "observe", "profile_match": True},
    },
]

# ---------------------------------------------------------------------------
# Cases
# ---------------------------------------------------------------------------

CASE_TEMPLATES: list[dict[str, Any]] = [
    {
        "case_id": "case-2026-0001",
        "title": "SQL injection campaign against the public web frontend",
        "summary": (
            "A single untrusted egress address produced repeated injection attempts against the internet-facing "
            "frontend. Edge policy blocked every request. A web worker then spawned a child shell shortly after "
            "the last blocked attempt, and a deploy service account token was presented from an unregistered host."
        ),
        "advisory": (
            "Suggested next steps for the analyst: keep the edge block in place, confirm whether the web worker host "
            "is still trusted, and review the deploy service account ownership. These are suggestions from observed "
            "signals and are not an automatic conclusion."
        ),
        "severity": "critical",
        "status": "open",
        "owner": "unassigned",
        "affected_entity_ids": ["asset-web-public", "ip-203.0.113.10", "device-web-01", "user-service-acct"],
        "created_at": "2026-12-09T03:56:00.000Z",
        "updated_at": "2026-12-09T04:46:00.000Z",
    },
    {
        "case_id": "case-2026-0002",
        "title": "Impossible travel sign-in on an analyst account",
        "summary": (
            "Two successful authentications for the L1 analyst account were recorded from addresses separated by an "
            "impossible travel distance within eleven minutes. A password reset and an inbox automation rule followed."
        ),
        "advisory": (
            "Suggested next steps: confirm the second sign-in with the account owner out of band, verify whether the "
            "password reset was requested by the account holder, and inspect the new inbox rule. This is advisory "
            "guidance and not an automatic verdict."
        ),
        "severity": "high",
        "status": "triage",
        "owner": "analyst-l1",
        "affected_entity_ids": ["user-analyst-l1", "ip-198.51.100.24"],
        "created_at": "2026-12-08T21:06:00.000Z",
        "updated_at": "2026-12-08T22:21:00.000Z",
    },
    {
        "case_id": "case-2026-0003",
        "title": "Credential replay against the build runner pool",
        "summary": (
            "The deploy service account authenticated from a build workstation that is not on the registered device "
            "list. Endpoint telemetry observed a build step reading an environment block that carries a deployment "
            "token. The credential was rotated and the pipeline run was contained."
        ),
        "advisory": (
            "Suggested next steps: review which pipeline produced the elevated token scope and confirm the host "
            "registration with the build team. The suggestion does not replace the containment decision."
        ),
        "severity": "medium",
        "status": "contained",
        "owner": "analyst-l1",
        "affected_entity_ids": ["user-service-acct", "device-wks-build-07", "asset-build-runner"],
        "created_at": "2026-12-08T13:11:00.000Z",
        "updated_at": "2026-12-08T13:33:00.000Z",
    },
    {
        "case_id": "case-2026-0004",
        "title": "External scanner probing on the edge listener",
        "summary": (
            "Request fingerprints matched the registered external vulnerability scanner. All requests were blocked "
            "and no exploitation attempt followed."
        ),
        "advisory": "Suggested next steps: no action is required beyond confirming the scan schedule with the owner.",
        "severity": "low",
        "status": "closed",
        "owner": "analyst-l2",
        "affected_entity_ids": ["asset-web-public", "ip-192.0.2.77"],
        "created_at": "2026-12-03T06:41:00.000Z",
        "updated_at": "2026-12-04T10:46:00.000Z",
    },
    {
        "case_id": "case-2026-0005",
        "title": "Nightly vulnerability scan flagged by the injection rule",
        "summary": (
            "The scheduled internal scan produced traffic that matched the injection payload rule. The request "
            "originates inside the approved scan window and was allowed to continue."
        ),
        "advisory": "Suggested next steps: consider adding the scan profile to the rule exception list.",
        "severity": "informational",
        "status": "false_positive",
        "owner": "analyst-l2",
        "affected_entity_ids": ["asset-web-public"],
        "created_at": "2026-12-03T07:21:00.000Z",
        "updated_at": "2026-12-03T07:26:00.000Z",
    },
    {
        "case_id": "case-2026-0006",
        "title": "Lateral movement from an unmanaged workstation into the database segment",
        "summary": (
            "A workstation opened an administrative session on the database segment, matched a credential dumping "
            "signature and beaconed to a rarely contacted destination. The approved isolation plan was applied and "
            "the active session was revoked."
        ),
        "advisory": (
            "Suggested next steps: confirm that the beacon destination is not reachable from other hosts and verify "
            "the bastion host. Isolation is reversible, so the scope can be reduced once the review completes."
        ),
        "severity": "critical",
        "status": "contained",
        "owner": "responder-1",
        "affected_entity_ids": ["device-lt-4412", "asset-db-prod", "ip-203.0.113.55", "device-hst-jump-03"],
        "created_at": "2026-12-07T15:31:00.000Z",
        "updated_at": "2026-12-07T16:13:00.000Z",
    },
    {
        "case_id": "case-2026-0007",
        "title": "Service account token used outside the approved host set",
        "summary": (
            "The deploy service account presented a token from a host outside the approved set. The internal API "
            "rejected the replayed token because the audience did not match. The account owner is not confirmed."
        ),
        "advisory": "Suggested next steps: identify the account owner and re-register the build workstation.",
        "severity": "high",
        "status": "open",
        "owner": "unassigned",
        "affected_entity_ids": ["user-service-acct", "device-wks-build-07", "asset-db-prod"],
        "created_at": "2026-12-08T12:41:00.000Z",
        "updated_at": "2026-12-08T13:19:00.000Z",
    },
    {
        "case_id": "case-2026-0008",
        "title": "Backup archive access outside the change window",
        "summary": (
            "An operator account listed archive objects while no approved change record existed for that window. "
            "The audit trail for the account is intact and no export was observed."
        ),
        "advisory": "Suggested next steps: confirm the operational task with the platform team and attach the record.",
        "severity": "medium",
        "status": "triage",
        "owner": "analyst-l1",
        "affected_entity_ids": ["user-admin-ops", "asset-backup-vault"],
        "created_at": "2026-12-08T18:46:00.000Z",
        "updated_at": "2026-12-08T18:56:00.000Z",
    },
    {
        "case_id": "case-2026-0009",
        "title": "Device enrolled without a matching asset record",
        "summary": (
            "A build workstation enrolled into the management domain without an inventory entry. The agent reports no "
            "asset tag. The device is registered to the build runner pool by hostname only."
        ),
        "advisory": "Suggested next steps: reconcile the enrollment with the asset inventory before the next review.",
        "severity": "low",
        "status": "open",
        "owner": "unassigned",
        "affected_entity_ids": ["device-wks-build-07", "asset-build-runner"],
        "created_at": "2026-12-06T14:21:00.000Z",
        "updated_at": "2026-12-06T14:31:00.000Z",
    },
    {
        "case_id": "case-2026-0010",
        "title": "Management endpoint certificate inside the renewal window",
        "summary": (
            "The listener certificate entered its renewal window. The certificate was renewed through the "
            "configuration pipeline and the listener was reloaded. Key material is never collected by the platform."
        ),
        "advisory": "Suggested next steps: none; this case is kept for the change record.",
        "severity": "informational",
        "status": "closed",
        "owner": "platform-ops",
        "affected_entity_ids": ["asset-web-public"],
        "created_at": "2026-12-02T06:01:00.000Z",
        "updated_at": "2026-12-02T06:41:00.000Z",
    },
    {
        "case_id": "case-2026-0011",
        "title": "Contractor account active outside the engagement window",
        "summary": (
            "The external contractor account was used after the recorded engagement window ended. Access was reduced "
            "to the shared workspace and a local privilege check found no administrator rights on the workstation."
        ),
        "advisory": "Suggested next steps: confirm the engagement end date with the programme owner.",
        "severity": "medium",
        "status": "contained",
        "owner": "responder-1",
        "affected_entity_ids": ["user-contractor-ext", "ip-192.0.2.77", "device-wks-build-07"],
        "created_at": "2026-12-08T07:21:00.000Z",
        "updated_at": "2026-12-08T08:31:00.000Z",
    },
    {
        "case_id": "case-2026-0012",
        "title": "Policy alert raised by the internal scan host",
        "summary": (
            "Traffic from the registered internal scanner matched a host policy rule. The source was confirmed "
            "against the scanner inventory and the request cadence matched the approved profile."
        ),
        "advisory": "Suggested next steps: adjust the policy rule so the approved scan profile does not alert.",
        "severity": "high",
        "status": "false_positive",
        "owner": "analyst-l2",
        "affected_entity_ids": ["ip-198.51.100.24", "asset-web-public"],
        "created_at": "2026-12-05T08:41:00.000Z",
        "updated_at": "2026-12-05T09:01:00.000Z",
    },
]

# ---------------------------------------------------------------------------
# Approvals
# ---------------------------------------------------------------------------

APPROVAL_TEMPLATES: list[dict[str, Any]] = [
    {
        "approval_id": "apr-2026-0041",
        "tenant_id": TENANT,
        "action_type": "quarantine_endpoint",
        "risk_level": "R2",
        "target_ids": ["device-lt-4412"],
        "target_values": ["Laptop LT-4412", "device-lt-4412", "LT-4412"],
        "reason": (
            "Endpoint telemetry matched a credential dumping signature and the host reached the database segment "
            "outside the management group."
        ),
        "requested_by": "detection-engine",
        "created_at": "2026-12-09T02:00:00.000Z",
        "expires_at": "2026-12-31T00:00:00.000Z",
        "status": "pending",
        "execution_status": "not_started",
        "impact_scope": [
            "Device LT-4412 loses network access to the internal segments",
            "Active sessions on the device are revoked",
            "Two open case timelines reference this device",
        ],
        "irreversible_risks": [
            "Forensic state on the device can be lost if the host is powered down during isolation",
            "Business critical workflow on the device stops until the device is released",
        ],
    },
    {
        "approval_id": "apr-2026-0042",
        "tenant_id": TENANT,
        "action_type": "rotate_service_credential",
        "risk_level": "R1",
        "target_ids": ["user-service-acct"],
        "target_values": ["Service Account: CI Deployer", "user-service-acct", "svc-ci-deploy"],
        "reason": (
            "The deploy service account authenticated from a host outside the registered device list and a build step "
            "read an environment block that carries a deployment token."
        ),
        "requested_by": "detection-engine",
        "created_at": "2026-12-09T02:05:00.000Z",
        "expires_at": "2026-12-31T00:00:00.000Z",
        "status": "pending",
        "execution_status": "not_started",
        "impact_scope": [
            "The next scheduled pipeline run fails until the secret is redistributed",
            "One open case timeline references this account",
        ],
        "irreversible_risks": [
            "The previous credential value cannot be recovered after rotation",
        ],
    },
    {
        "approval_id": "apr-2026-0039",
        "tenant_id": TENANT,
        "action_type": "revoke_active_session",
        "risk_level": "R1",
        "target_ids": ["user-analyst-l1"],
        "target_values": ["L1 Analyst", "user-analyst-l1", "analyst.l1"],
        "reason": "Active sessions on the account were used from an impossible travel source address.",
        "requested_by": "detection-engine",
        "created_at": "2026-12-08T22:30:00.000Z",
        "expires_at": "2026-12-31T00:00:00.000Z",
        "status": "approved",
        "execution_status": "not_started",
        "decided_at": "2026-12-08T22:44:00.000Z",
        "decided_by": "responder-1",
        "decision_comment": "Session revoked after the account owner confirmed the travel. Execution is not enabled in this build.",
        "impact_scope": [
            "All active sessions for the account are invalidated",
            "The account holder must sign in again",
        ],
        "irreversible_risks": [
            "Unsaved work in the affected browser session is lost",
        ],
    },
]

# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------

HEALTH_TEMPLATES: list[dict[str, Any]] = [
    {
        "component_id": "edge-main",
        "name": "HighWall Edge",
        "kind": "edge",
        "status": "healthy",
        "last_success_at": "2026-12-09T04:50:00.000Z",
        "latency_ms": 12,
        "error_count": 0,
        "backlog": 0,
        "backlog_state": "ok",
        "message": "Policy evaluation and local allow/deny are operating normally.",
        "config_summary": {"listen": "edge-01.example.test", "mode": "enforce", "policy_bundle": "2026-12-09.1"},
    },
    {
        "component_id": "collector-gateway",
        "name": "Collector Gateway",
        "kind": "collector",
        "status": "healthy",
        "last_success_at": "2026-12-09T04:49:00.000Z",
        "latency_ms": 45,
        "error_count": 2,
        "backlog": 128,
        "backlog_state": "ok",
        "message": "Two schema rejections were recorded in the last hour and routed to the dead letter queue.",
        "config_summary": {"endpoint": "collector.example.test:18092", "batch_size": 256, "auth": "workload-token"},
    },
    {
        "component_id": "event-bus",
        "name": "Kafka / Redpanda Event Bus",
        "kind": "event_bus",
        "status": "degraded",
        "last_success_at": "2026-12-09T04:41:00.000Z",
        "latency_ms": 480,
        "error_count": 37,
        "backlog": 4210,
        "backlog_state": "growing",
        "message": "Replica lag is above the five minute budget. Consumers fall back to the disk queue.",
        "config_summary": {
            "bootstrap_servers": "redpanda.example.test:9092",
            "topic": "highwall.events.v1",
            "client_id": "highwall-console",
            "sasl_credentials": "<redacted>",
        },
    },
    {
        "component_id": "telemetry-store",
        "name": "ClickHouse Telemetry Store",
        "kind": "telemetry",
        "status": "stale",
        "last_success_at": "2026-12-09T02:05:00.000Z",
        "latency_ms": None,
        "error_count": 0,
        "backlog": 18300,
        "backlog_state": "unknown",
        "message": "No successful write since 02:05 UTC. Recent query results may be incomplete.",
        "config_summary": {
            "url": "clickhouse.example.test:8443",
            "database": "highwall",
            "table": "events",
            "user": "highwall_reader",
            "password": "<redacted>",
        },
    },
    {
        "component_id": "entity-store",
        "name": "PostgreSQL Entity Store",
        "kind": "entity",
        "status": "healthy",
        "last_success_at": "2026-12-09T04:47:00.000Z",
        "latency_ms": 9,
        "error_count": 0,
        "backlog": 0,
        "backlog_state": "ok",
        "message": "Entity, alias and relation tables are reachable.",
        "config_summary": {
            "host": "postgres.example.test",
            "port": 5432,
            "database": "highwall",
            "dsn": "<redacted>",
        },
    },
    {
        "component_id": "postgres-replica",
        "name": "PostgreSQL Read Replica",
        "kind": "entity",
        "status": "broken",
        "last_success_at": "2026-12-09T04:12:00.000Z",
        "latency_ms": None,
        "error_count": 96,
        "backlog": 0,
        "backlog_state": "unknown",
        "message": "Replica connection refused since 04:12 UTC. Primary reads are unaffected.",
        "config_summary": {"host": "postgres-replica.example.test", "port": 5432, "database": "highwall"},
    },
    {
        "component_id": "cloud-audit-sim",
        "name": "Cloud Audit Connector",
        "kind": "connector",
        "status": "disabled",
        "last_success_at": None,
        "latency_ms": None,
        "error_count": 0,
        "backlog": 0,
        "backlog_state": "ok",
        "message": "The connector was disabled by the platform owner. No events are collected from this source.",
        "config_summary": {"provider": "sim-cloud", "accounts": 0},
    },
    {
        "component_id": "console-api",
        "name": "Console API",
        "kind": "console",
        "status": "healthy",
        "last_success_at": "2026-12-09T04:50:00.000Z",
        "latency_ms": 3,
        "error_count": 0,
        "backlog": 0,
        "backlog_state": "ok",
        "message": "The workbench console API is serving the read-only investigation surface.",
        "config_summary": {"listen": "127.0.0.1:18093", "mode": "demo", "auth": "demo-role-switch"},
    },
]

# ---------------------------------------------------------------------------
# Saved queries
# ---------------------------------------------------------------------------

QUERY_TEMPLATES: list[dict[str, Any]] = [
    {
        "query_id": "qry-seed-0001",
        "tenant_id": TENANT,
        "name": "Blocked web attacks (edge-main)",
        "created_by": "analyst-l2",
        "created_at": "2026-12-06T09:00:00.000Z",
        "updated_at": "2026-12-06T09:00:00.000Z",
        "parameters": {
            "tenant_id": TENANT,
            "source_id": "edge-main",
            "event_class": "detection_finding",
            "keyword": "",
            "limit": 100,
        },
    },
    {
        "query_id": "qry-seed-0002",
        "tenant_id": TENANT,
        "name": "Service account activity",
        "created_by": "analyst-l1",
        "created_at": "2026-12-07T11:30:00.000Z",
        "updated_at": "2026-12-07T11:30:00.000Z",
        "parameters": {
            "tenant_id": TENANT,
            "source_id": "idp-sim",
            "entity_id": "user-service-acct",
            "keyword": "",
            "limit": 100,
        },
    },
]


def _canonical(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _digest(payload: dict[str, Any]) -> str:
    return "sha256:" + hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest()


def build_events() -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    for index, template in enumerate(EVENT_TEMPLATES, start=1):
        event = dict(template)
        event["timeline_id"] = f"tl-{index:05d}"
        event["tenant_id"] = TENANT
        event["redaction_note"] = REDACTION_NOTE
        material = {key: value for key, value in event.items() if key != "evidence_digest"}
        event["evidence_digest"] = _digest(material)
        events.append(event)
    return events


def build_cases() -> list[dict[str, Any]]:
    events = build_events()
    counts: dict[str, int] = {}
    for event in events:
        counts[event["case_id"]] = counts.get(event["case_id"], 0) + 1
    cases: list[dict[str, Any]] = []
    for template in CASE_TEMPLATES:
        case = dict(template)
        case["tenant_id"] = TENANT
        case["evidence_count"] = counts.get(case["case_id"], 0)
        case["version"] = 1
        cases.append(case)
    return cases


def build_approvals() -> list[dict[str, Any]]:
    approvals: list[dict[str, Any]] = []
    for template in APPROVAL_TEMPLATES:
        payload = dict(template)
        record = ApprovalRecord.model_validate(payload)
        approvals.append(record.model_dump(mode="json"))
        approvals[-1]["plan_sha256"] = compute_plan_hash(record)
    return approvals


def build_queries() -> list[dict[str, Any]]:
    return [dict(template) for template in QUERY_TEMPLATES]


def build_files() -> dict[str, str]:
    cases = build_cases()
    events = build_events()
    approvals = build_approvals()

    files: dict[str, str] = {}
    files["cases.json"] = _canonical({"tenant_id": TENANT, "cases": cases}) + "\n"
    files["events.jsonl"] = "".join(_canonical(event) + "\n" for event in events)
    files["entities.json"] = _canonical(
        {"tenant_id": TENANT, "entities": ENTITIES, "edges": EDGES}
    ) + "\n"
    files["approvals.json"] = _canonical({"tenant_id": TENANT, "approvals": approvals}) + "\n"
    files["health.json"] = _canonical({"tenant_id": TENANT, "components": HEALTH_TEMPLATES}) + "\n"
    files["queries.json"] = _canonical({"tenant_id": TENANT, "queries": build_queries()}) + "\n"
    return files


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build the APT Workbench demo fixtures.")
    parser.add_argument("--check", action="store_true", help="Verify the fixtures on disk are up to date.")
    parser.add_argument("--output", default=str(FIXTURE_DIR), help="Target directory.")
    args = parser.parse_args(argv)

    output_dir = Path(args.output)
    files = build_files()
    failures: list[str] = []

    for name, content in files.items():
        target = output_dir / name
        if args.check:
            current = target.read_text(encoding="utf-8") if target.is_file() else ""
            if current != content:
                failures.append(name)
            continue
        output_dir.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8", newline="\n")

    if args.check:
        if failures:
            print("fixtures are out of date: " + ", ".join(sorted(failures)))
            return 1
        print("fixtures are up to date")
        return 0

    print(f"wrote {len(files)} fixture files to {output_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
