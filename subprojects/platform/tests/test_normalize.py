from __future__ import annotations

import hashlib
import json
import unittest

from highwall_platform.normalize import normalize_highwall_audit, normalize_highwall_audit_json


def _audit_record(**overrides):
    value = {
        "event": "request_blocked",
        "request_id": "abcd1234",
        "client_ip": "203.0.113.10",
        "method": "POST",
        "path": "/admin?token=secret",
        "status": 403,
        "outcome": "blocked",
        "rule_id": "HW-WAF-001",
        "duration_ms": 12,
        "request_bytes": 128,
        "response_bytes": 64,
        "detail": "policy match",
        "timestamp": "2026-12-07T10:00:00.000Z",
    }
    value.update(overrides)
    return value


class HighWallNormalizerTests(unittest.TestCase):
    def test_normalizes_audit_without_original_path(self) -> None:
        event = normalize_highwall_audit(
            _audit_record(),
            tenant_id="tenant_demo",
            source_id="edge-main",
            asset_id="asset_public_web",
        )
        extension = event.extensions["highwall"]
        expected = "sha256:" + hashlib.sha256(b"/admin").hexdigest()
        self.assertEqual(extension["path"], expected)
        self.assertEqual(extension["compatibility_mode"], "strict")
        self.assertNotIn("secret", event.to_json())
        self.assertEqual(event.event_class, "policy_decision")
        self.assertEqual(event.technique_candidates, ("T1190",))
        self.assertEqual(event.entities["asset"], "asset_public_web")
        self.assertEqual(event.entities["network"]["client_ip"], "203.0.113.10")

    def test_event_id_is_stable_for_same_audit_record(self) -> None:
        first = normalize_highwall_audit(
            _audit_record(),
            tenant_id="tenant_demo",
            source_id="edge-main",
            asset_id="asset_public_web",
        )
        second = normalize_highwall_audit(
            _audit_record(),
            tenant_id="tenant_demo",
            source_id="edge-main",
            asset_id="asset_public_web",
        )
        self.assertEqual(first.event_id, second.event_id)

    def test_business_compatibility_mode_is_preserved_in_event_extensions(self) -> None:
        event = normalize_highwall_audit(
            _audit_record(compatibility_mode="business_compatible"),
            tenant_id="tenant_demo",
            source_id="edge-main",
            asset_id="asset_public_web",
        )
        self.assertEqual(
            event.extensions["highwall"]["compatibility_mode"],
            "business_compatible",
        )

    def test_unknown_compatibility_mode_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "compatibility_mode"):
            normalize_highwall_audit(
                _audit_record(compatibility_mode="permissive"),
                tenant_id="tenant_demo",
                source_id="edge-main",
                asset_id="asset_public_web",
            )

    def test_honeypot_becomes_deception_event(self) -> None:
        event = normalize_highwall_audit(
            _audit_record(event="honeypot_hit", path="/env", rule_id="HW-HONEY-env_probe"),
            tenant_id="tenant_demo",
            source_id="edge-main",
            asset_id="asset_public_web",
        )
        self.assertEqual(event.event_class, "deception_hit")
        self.assertEqual(event.technique_candidates, ("T1595",))

    def test_invalid_timestamp_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "timestamp"):
            normalize_highwall_audit(
                _audit_record(timestamp="not-a-time"),
                tenant_id="tenant_demo",
                source_id="edge-main",
                asset_id="asset_public_web",
            )

    def test_path_can_be_preserved_explicitly(self) -> None:
        event = normalize_highwall_audit(
            _audit_record(path="/safe/path"),
            tenant_id="tenant_demo",
            source_id="edge-main",
            asset_id="asset_public_web",
            path_mode="preserve",
        )
        self.assertEqual(event.extensions["highwall"]["path"], "/safe/path")

    def test_client_ip_can_be_excluded(self) -> None:
        event = normalize_highwall_audit(
            _audit_record(client_ip="invalid-ip"),
            tenant_id="tenant_demo",
            source_id="edge-main",
            asset_id="asset_public_web",
            include_client_ip=False,
        )
        self.assertNotIn("network", event.entities)

    def test_json_adapter_and_detection_classification(self) -> None:
        event = normalize_highwall_audit_json(
            json.dumps(_audit_record(event="threat_confirmed", rule_id="HW-THREAT-1002")),
            tenant_id="tenant_demo",
            source_id="edge-main",
            asset_id="asset_public_web",
        )
        self.assertEqual(event.event_class, "detection_finding")

    def test_invalid_audit_values_are_rejected(self) -> None:
        for key, value in (("event", "bad event"), ("path", 1), ("event", "")):
            with self.subTest(key=key, value=value):
                with self.assertRaises(ValueError):
                    normalize_highwall_audit(
                        _audit_record(**{key: value}),
                        tenant_id="tenant_demo",
                        source_id="edge-main",
                        asset_id="asset_public_web",
                    )


if __name__ == "__main__":
    unittest.main()
