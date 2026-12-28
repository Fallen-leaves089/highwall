"""Durable canonical source connector tests."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from highwall_platform.canonical_connector import CanonicalConnectorError, CanonicalJsonlConnector
from highwall_platform.query import EventFilter, SQLiteEventQueryService
from highwall_platform.state import SQLiteStateStore
from highwall_platform.storage import StorageError
from highwall_platform.store import EventStore


def _idp_line(index: int) -> str:
    observed_at = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return json.dumps(
        {
            "source_event_id": f"idp-{index}",
            "observed_at": observed_at,
            "event_type": "authentication",
            "result": "failed",
            "subject_id": "user-1",
            "source_ip": "203.0.113.10",
        }
    ) + "\n"


def _agent_line(sequence: int) -> str:
    return json.dumps(
        {
            "schema_version": "highwall.agent-decision-audit.v1",
            "sequence": sequence,
            "recorded_at_unix_ms": 1798348800000 + sequence,
            "action_id": "act_0123456789abcdef0123456789abcdef",
            "tenant_id": "tenant_demo",
            "policy_id": "agent-policy",
            "policy_sha256": "a" * 64,
            "agent_id": "analysis-agent",
            "agent_version": "1.0.0",
            "session_id": "session-1",
            "principal_id": "alice@example.com",
            "tool_id": "http/send",
            "operation": "upload",
            "resource_sha256": "b" * 64,
            "destination": "https://safe.example/upload",
            "data_classification": "confidential",
            "risk": "high",
            "decision": "deny",
            "reason_code": "rule_denied",
            "matched_rule_id": "rules/http.send@prod",
            "approval_id": None,
            "previous_hash": "c" * 64,
            "record_hash": "d" * 64,
        }
    ) + "\n"


class FailingSink:
    def put(self, event):
        raise StorageError("forced")

    def put_many(self, events):
        raise StorageError("forced")

    def count(self):
        return 0

    def health(self):
        return {"status": "broken"}

    def close(self):
        return None


class CanonicalConnectorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.source = root / "idp.jsonl"
        self.events = root / "events.sqlite3"
        self.state = root / "state.sqlite3"
        self.dlq = root / "idp.dlq"

    def _connector(self, *, store=None):
        state = SQLiteStateStore(self.state)
        event_store = store or EventStore(self.events)
        connector = CanonicalJsonlConnector(
            self.source,
            source_type="idp",
            tenant_id="tenant_demo",
            source_id="idp-main",
            state_store=state,
            event_store=event_store,
            dead_letter_path=self.dlq,
            start_at="beginning",
        )
        return connector, state, event_store

    def _clocked_connector(self, clock):
        state = SQLiteStateStore(self.state)
        event_store = EventStore(self.events)
        connector = CanonicalJsonlConnector(
            self.source,
            source_type="idp",
            tenant_id="tenant_demo",
            source_id="idp-main",
            state_store=state,
            event_store=event_store,
            dead_letter_path=self.dlq,
            start_at="beginning",
            clock=clock,
        )
        return connector, state, event_store

    def test_valid_records_are_ingested_once(self) -> None:
        self.source.write_text(_idp_line(1) + _idp_line(2), encoding="utf-8")
        connector, state, event_store = self._connector()
        try:
            first = connector.run_once()
            second = connector.run_once()
        finally:
            event_store.close()
            state.close()
        self.assertEqual(first.accepted, 2)
        self.assertEqual(first.duplicates, 0)
        self.assertEqual(second.records, 0)
        with EventStore(self.events) as store:
            self.assertEqual(store.count(), 2)
        connector, state, event_store = self._connector()
        try:
            health = connector.health()
        finally:
            event_store.close()
            state.close()
        self.assertEqual(health["connector_state"], "healthy")
        self.assertEqual(health["source_events_total"], 2)
        self.assertEqual(health["source_accepted_total"], 2)
        self.assertEqual(health["source_backlog_bytes"], 0)

    def test_agent_gateway_audit_is_ingested_as_typed_evidence(self) -> None:
        self.source.write_text(_agent_line(1), encoding="utf-8")
        state = SQLiteStateStore(self.state)
        event_store = EventStore(self.events)
        connector = CanonicalJsonlConnector(
            self.source,
            source_type="agent",
            tenant_id="tenant_demo",
            source_id="agent-gateway-main",
            state_store=state,
            event_store=event_store,
            dead_letter_path=self.dlq,
            start_at="beginning",
        )
        try:
            result = connector.run_once()
        finally:
            event_store.close()
            state.close()

        self.assertEqual(result.accepted, 1)
        with SQLiteEventQueryService(self.events) as query:
            events = query.query_events(
                EventFilter(
                    "tenant_demo",
                    source_id="agent-gateway-main",
                    event_class="agent_activity",
                    agent_id="analysis-agent",
                    tool_id="http/send",
                    agent_decision="deny",
                )
            )
        self.assertEqual(len(events), 1)
        event = events[0]
        self.assertEqual(event.source_type, "agent")
        self.assertEqual(event.extensions["agent"]["decision"], "deny")
        self.assertEqual(
            event.extensions["agent"]["resource_sha256"],
            "b" * 64,
        )
        self.assertNotIn("resource", event.extensions["agent"])

    def test_bad_record_goes_to_dlq_and_does_not_block_later_records(self) -> None:
        self.source.write_text('{"bad":"shape"}\n' + _idp_line(1), encoding="utf-8")
        connector, state, event_store = self._connector()
        try:
            result = connector.run_once()
        finally:
            event_store.close()
            state.close()
        self.assertEqual(result.dead_letters, 1)
        self.assertEqual(result.accepted, 1)
        dlq = json.loads(self.dlq.read_text(encoding="utf-8").splitlines()[0])
        self.assertIn("raw_sha256", dlq)
        self.assertNotIn("bad", json.dumps(dlq))
        with EventStore(self.events) as store:
            self.assertEqual(store.count(), 1)
        connector, state, event_store = self._connector()
        try:
            health = connector.health()
        finally:
            event_store.close()
            state.close()
        self.assertEqual(health["connector_state"], "degraded")
        self.assertEqual(health["source_schema_errors_total"], 1)
        self.assertIn("schema_errors", health["connector_reasons"])

    def test_event_store_failure_does_not_advance_cursor(self) -> None:
        self.source.write_text(_idp_line(1), encoding="utf-8")
        connector, state, _ = self._connector(store=FailingSink())
        try:
            with self.assertRaises(CanonicalConnectorError):
                connector.run_once()
            health = connector.health()
        finally:
            state.close()
        with SQLiteStateStore(self.state) as state:
            self.assertIsNone(state.get("canonical-source:idp:idp-main:tenant_demo:" + str(self.source.resolve())))
        self.assertEqual(health["connector_state"], "broken")
        self.assertEqual(health["connector_last_error_code"], "event_store_write_failed")

    def test_dead_letter_failure_does_not_advance_cursor(self) -> None:
        self.source.write_text('{"bad":"shape"}\n', encoding="utf-8")
        self.dlq.mkdir()
        connector, state, event_store = self._connector()
        cursor_key = "canonical-source:idp:idp-main:tenant_demo:" + str(self.source.resolve())
        try:
            with self.assertRaises(CanonicalConnectorError):
                connector.run_once()
            health = connector.health()
            cursor = state.get(cursor_key)
        finally:
            event_store.close()
            state.close()
        self.assertIsNone(cursor)
        self.assertEqual(health["connector_state"], "broken")
        self.assertEqual(health["connector_last_error_code"], "dead_letter_write_failed")

    def test_dead_letter_replay_is_idempotent(self) -> None:
        self.source.write_text('{"bad":"shape"}\n', encoding="utf-8")
        connector, state, event_store = self._connector()
        cursor_key = "canonical-source:idp:idp-main:tenant_demo:" + str(self.source.resolve())
        try:
            connector.run_once()
            cursor = json.loads(state.get(cursor_key) or "{}")
            state.set(
                cursor_key,
                json.dumps({"identity": cursor["identity"], "offset": 0}, separators=(",", ":")),
            )
            second = connector.run_once()
        finally:
            event_store.close()
            state.close()
        self.assertEqual(second.dead_letters, 1)
        self.assertEqual(len(self.dlq.read_text(encoding="utf-8").splitlines()), 1)

    def test_start_at_end_skips_existing_content(self) -> None:
        self.source.write_text(_idp_line(1), encoding="utf-8")
        state = SQLiteStateStore(self.state)
        event_store = EventStore(self.events)
        connector = CanonicalJsonlConnector(
            self.source,
            source_type="idp",
            tenant_id="tenant_demo",
            source_id="idp-main",
            state_store=state,
            event_store=event_store,
            dead_letter_path=self.dlq,
            start_at="end",
        )
        try:
            result = connector.run_once()
        finally:
            event_store.close()
            state.close()
        self.assertEqual(result.records, 0)
        with EventStore(self.events) as store:
            self.assertEqual(store.count(), 0)

    def test_missing_source_is_reported_as_broken(self) -> None:
        connector, state, event_store = self._connector()
        try:
            result = connector.run_once()
            health = connector.health()
        finally:
            event_store.close()
            state.close()
        self.assertFalse(result.source_present)
        self.assertEqual(health["connector_state"], "broken")
        self.assertIn("source_missing", health["connector_reasons"])

    def test_source_becoming_missing_after_success_is_reported(self) -> None:
        self.source.write_text(_idp_line(1), encoding="utf-8")
        connector, state, event_store = self._connector()
        try:
            connector.run_once()
            self.source.unlink()
            health = connector.health()
        finally:
            event_store.close()
            state.close()
        self.assertEqual(health["connector_state"], "broken")
        self.assertFalse(health["source_present"])
        self.assertIn("source_missing", health["connector_reasons"])

    def test_status_becomes_stale_without_successful_polls(self) -> None:
        current = [datetime(2026, 12, 12, 1, 0, tzinfo=timezone.utc)]
        record = json.loads(_idp_line(1))
        record["observed_at"] = "2026-12-12T01:00:00.000Z"
        self.source.write_text(json.dumps(record) + "\n", encoding="utf-8")
        modified = current[0].timestamp()
        os.utime(self.source, (modified, modified))
        connector, state, event_store = self._clocked_connector(lambda: current[0])
        try:
            connector.run_once()
            current[0] += timedelta(seconds=301)
            health = connector.health(stale_after_seconds=300)
        finally:
            event_store.close()
            state.close()
        self.assertEqual(health["connector_state"], "stale")
        self.assertEqual(health["source_lag_seconds"], 301)
        self.assertIn("stale", health["connector_reasons"])

    def test_unfinished_run_is_visible_and_becomes_broken_after_timeout(self) -> None:
        current = [datetime(2026, 12, 12, 1, 0, tzinfo=timezone.utc)]
        self.source.write_text(_idp_line(1), encoding="utf-8")
        modified = current[0].timestamp()
        os.utime(self.source, (modified, modified))
        connector, state, event_store = self._clocked_connector(lambda: current[0])
        try:
            connector._record_started(current[0])
            running = connector.health(stale_after_seconds=300)
            current[0] += timedelta(seconds=301)
            interrupted = connector.health(stale_after_seconds=300)
        finally:
            event_store.close()
            state.close()
        self.assertEqual(running["connector_state"], "running")
        self.assertEqual(interrupted["connector_state"], "broken")
        self.assertIn("run_interrupted", interrupted["connector_reasons"])

    def test_json_and_schema_errors_are_counted_separately(self) -> None:
        self.source.write_text(
            "{bad-json}\n" + '{"bad":"shape"}\n' + _idp_line(1),
            encoding="utf-8",
        )
        connector, state, event_store = self._connector()
        try:
            result = connector.run_once()
            health = connector.health()
        finally:
            event_store.close()
            state.close()
        self.assertEqual(result.dead_letters, 2)
        self.assertEqual(health["source_json_errors_total"], 1)
        self.assertEqual(health["source_schema_errors_total"], 1)
        self.assertEqual(health["source_rejected_total"], 2)
        self.assertEqual(health["last_batch_records"], 3)

    def test_unread_tail_is_reported_as_backlog(self) -> None:
        self.source.write_text(_idp_line(1), encoding="utf-8")
        connector, state, event_store = self._connector()
        try:
            connector.run_once()
            with self.source.open("a", encoding="utf-8") as handle:
                handle.write(_idp_line(2))
            health = connector.health()
        finally:
            event_store.close()
            state.close()
        self.assertEqual(health["connector_state"], "degraded")
        self.assertGreater(int(health["source_backlog_bytes"]), 0)
        self.assertIn("backlog_pending", health["connector_reasons"])

    def test_duplicate_replay_is_reported_as_degraded(self) -> None:
        self.source.write_text(_idp_line(1), encoding="utf-8")
        connector, state, event_store = self._connector()
        cursor_key = "canonical-source:idp:idp-main:tenant_demo:" + str(self.source.resolve())
        try:
            connector.run_once()
            cursor = json.loads(state.get(cursor_key) or "{}")
            state.set(
                cursor_key,
                json.dumps({"identity": cursor["identity"], "offset": 0}, separators=(",", ":")),
            )
            result = connector.run_once()
            health = connector.health()
        finally:
            event_store.close()
            state.close()
        self.assertEqual(result.duplicates, 1)
        self.assertEqual(health["connector_state"], "degraded")
        self.assertEqual(health["source_duplicate_total"], 1)
        self.assertIn("duplicates", health["connector_reasons"])


if __name__ == "__main__":
    unittest.main()
