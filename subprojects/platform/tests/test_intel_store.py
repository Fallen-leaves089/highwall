"""Threat intelligence indicator storage and import tests."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from highwall_platform.cli import main
from highwall_platform.intel_store import IntelIndicator, IntelStore


def _indicator(
    value: str,
    *,
    indicator_type: str = "ip",
    tenant_id: str = "tenant-demo",
    expires_at: str = "",
):
    return IntelIndicator(
        tenant_id=tenant_id,
        indicator_type=indicator_type,
        value=value,
        severity="high",
        confidence=0.9,
        source="test-intel",
        first_seen="2026-12-01T00:00:00.000Z",
        last_seen="2026-12-12T00:00:00.000Z",
        expires_at=expires_at,
        description="Documentation-range indicator",
        tags=("apt-test",),
    )


class IntelStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.path = self.root / "intel.sqlite3"

    def test_indicators_match_by_type_tenant_and_expiry(self) -> None:
        expired = _indicator(
            "198.51.100.99",
            expires_at="2026-12-10T00:00:00.000Z",
        )
        with IntelStore(self.path) as store:
            store.put_many(
                [
                    _indicator("203.0.113.10"),
                    _indicator("Example.TEST.", indicator_type="domain"),
                    _indicator("A" * 64, indicator_type="sha256"),
                    expired,
                    _indicator("203.0.113.11", tenant_id="other-tenant"),
                ]
            )
            matched = store.match(
                tenant_id="tenant-demo",
                values={
                    "ip": ["203.0.113.10", "198.51.100.99", "203.0.113.11"],
                    "domain": ["example.test"],
                    "sha256": ["a" * 64],
                },
                at="2026-12-12T00:00:00.000Z",
            )
            health = store.health()
        self.assertEqual(
            sorted(item.value for item in matched),
            ["203.0.113.10", "a" * 64, "example.test"],
        )
        self.assertEqual(health["indicators"], 5)

    def test_upsert_is_idempotent_and_persists(self) -> None:
        indicator = _indicator("203.0.113.20")
        with IntelStore(self.path) as store:
            store.put_many([indicator])
            store.put_many([indicator])
        with IntelStore(self.path) as store:
            matched = store.match(
                tenant_id="tenant-demo",
                values={"ip": ["203.0.113.20"]},
                at="2026-12-12T00:00:00.000Z",
            )
        self.assertEqual(len(matched), 1)
        self.assertEqual(matched[0].indicator_id, indicator.indicator_id)

    def test_cli_imports_jsonl(self) -> None:
        source = self.root / "intel.jsonl"
        source.write_text(
            json.dumps(
                {
                    "indicator_type": "domain",
                    "value": "malicious.example.test",
                    "severity": "critical",
                    "confidence": 0.99,
                    "source": "fixture-intel",
                    "first_seen": "2026-12-01T00:00:00.000Z",
                    "last_seen": "2026-12-12T00:00:00.000Z",
                    "description": "Synthetic campaign infrastructure",
                    "tags": ["apt-test"],
                }
            )
            + "\n",
            encoding="utf-8",
        )
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            status = main(
                [
                    "intel-import",
                    "--database",
                    str(self.path),
                    "--tenant-id",
                    "tenant-demo",
                    "--input",
                    str(source),
                    "--json",
                ]
            )
        self.assertEqual(status, 0)
        self.assertEqual(json.loads(stdout.getvalue())["imported"], 1)


if __name__ == "__main__":
    unittest.main()
