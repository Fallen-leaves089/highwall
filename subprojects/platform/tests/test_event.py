from __future__ import annotations

import unittest

from highwall_platform.event import (
    EventEnvelope,
    EventValidationError,
    build_event,
    canonical_timestamp,
    compute_integrity_digest,
)


def _event():
    return build_event(
        tenant_id="tenant_demo",
        source_id="edge-main",
        source_type="highwall.edge",
        event_class="http_activity",
        observed_at="2026-12-07T10:00:00Z",
        request_id="request_123",
        entities={"asset": "asset_public_web", "network": {"client_ip": "203.0.113.10"}},
        technique_candidates=["T1595", "T1190", "T1595"],
        extensions={"highwall": {"status": 403}},
    )


class EventEnvelopeTests(unittest.TestCase):
    def test_round_trip_and_canonical_techniques(self) -> None:
        event = EventEnvelope.from_mapping(_event().to_mapping())
        self.assertEqual(event.technique_candidates, ("T1190", "T1595"))
        self.assertTrue(event.integrity_digest.startswith("sha256:"))
        self.assertEqual(event.event_class, "http_activity")

    def test_tampering_is_rejected(self) -> None:
        value = _event().to_mapping()
        value["extensions"]["highwall"]["status"] = 200
        with self.assertRaisesRegex(EventValidationError, "integrity_digest"):
            EventEnvelope.from_mapping(value)

    def test_unknown_field_is_rejected(self) -> None:
        value = _event().to_mapping()
        value["unexpected"] = "value"
        with self.assertRaisesRegex(EventValidationError, "unknown"):
            EventEnvelope.from_mapping(value)

    def test_invalid_technique_is_rejected(self) -> None:
        value = _event().to_mapping()
        value["technique_candidates"] = ["T1595", "not-a-technique"]
        value["integrity_digest"] = compute_integrity_digest(value)
        with self.assertRaisesRegex(EventValidationError, "technique"):
            EventEnvelope.from_mapping(value)

    def test_timestamp_is_normalized_to_utc(self) -> None:
        self.assertEqual(
            canonical_timestamp("2026-12-07T18:00:00+08:00", "observed_at"),
            "2026-12-07T10:00:00.000Z",
        )

    def test_naive_timestamp_is_rejected(self) -> None:
        with self.assertRaisesRegex(EventValidationError, "timezone"):
            canonical_timestamp("2026-12-07T18:00:00", "observed_at")

    def test_non_finite_entity_value_is_rejected(self) -> None:
        with self.assertRaises(EventValidationError):
            build_event(
                tenant_id="tenant_demo",
                source_id="edge-main",
                source_type="highwall.edge",
                event_class="http_activity",
                entities={"value": float("nan")},
            )

    def test_invalid_fields_are_rejected(self) -> None:
        cases = [
            ("event_class", "unsupported"),
            ("source_type", "Bad Source"),
            ("tenant_id", "bad tenant"),
            ("trace_id", "xyz"),
            ("event_id", "bad"),
            ("entities", []),
            ("extensions", []),
        ]
        for field_name, value in cases:
            with self.subTest(field=field_name):
                event_value = _event().to_mapping()
                event_value[field_name] = value
                if field_name not in {"event_class", "source_type", "tenant_id", "trace_id", "event_id"}:
                    event_value["integrity_digest"] = compute_integrity_digest(event_value)
                with self.assertRaises(EventValidationError):
                    EventEnvelope.from_mapping(event_value)

    def test_missing_required_field_is_rejected(self) -> None:
        value = _event().to_mapping()
        del value["source_id"]
        with self.assertRaisesRegex(EventValidationError, "missing"):
            EventEnvelope.from_mapping(value)
        value = _event().to_mapping()
        del value["extensions"]
        with self.assertRaisesRegex(EventValidationError, "missing"):
            EventEnvelope.from_mapping(value)

    def test_invalid_entity_key_is_rejected(self) -> None:
        value = _event().to_mapping()
        value["entities"] = {"bad key": "value"}
        value["integrity_digest"] = compute_integrity_digest(value)
        with self.assertRaisesRegex(EventValidationError, "invalid key"):
            EventEnvelope.from_mapping(value)

    def test_unserializable_digest_is_rejected(self) -> None:
        with self.assertRaisesRegex(EventValidationError, "serialized"):
            compute_integrity_digest({"value": object()})


if __name__ == "__main__":
    unittest.main()
