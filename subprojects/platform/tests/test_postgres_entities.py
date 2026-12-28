from __future__ import annotations

import sys
import unittest
from contextlib import nullcontext
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import patch

from highwall_platform.entities import (
    AliasConflictError,
    EntityAlias,
    EntityEdge,
    EntityRecord,
)
from highwall_platform.postgres_entities import (
    PostgresConfig,
    PostgresEntityStore,
    PostgresEntityStoreError,
)


class _FakeJsonb:
    def __init__(self, value):
        self.value = value


class _FakePsycopg:
    rows = SimpleNamespace(dict_row=object())
    types = SimpleNamespace(json=SimpleNamespace(Jsonb=_FakeJsonb))
    connection = None

    @classmethod
    def connect(cls, dsn, **kwargs):
        cls.connection = _FakeConnection()
        return cls.connection


class _FakeConnection:
    def __init__(self):
        self.closed = False
        self.queries = []
        self.alias_owner = "asset-1"

    def cursor(self, row_factory=None):
        return _FakeCursor(self)

    def transaction(self):
        return nullcontext()

    def commit(self):
        return None

    def close(self):
        self.closed = True


class _FakeCursor:
    def __init__(self, connection):
        self.connection = connection
        self.rows = []

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        return None

    def execute(self, sql, params=()):
        query = " ".join(sql.split())
        self.connection.queries.append((query, params))
        self.rows = _result_for(query, params, self.connection)

    def fetchone(self):
        return self.rows[0] if self.rows else None

    def fetchall(self):
        return list(self.rows)


def _entity_row():
    return {
        "tenant_id": "tenant_demo",
        "entity_id": "asset-1",
        "entity_type": "asset",
        "display_name": "Public Web",
        "attributes": {"criticality": "high"},
        "first_seen": datetime(2026, 12, 9, 4, tzinfo=timezone.utc),
        "last_seen": datetime(2026, 12, 9, 5, tzinfo=timezone.utc),
        "source_id": "edge-main",
    }


def _result_for(query: str, params, connection: _FakeConnection):
    if query.startswith("SELECT set_config("):
        return [{"set_config": "10000"}]
    if query.startswith("CREATE "):
        return []
    if query.startswith("INSERT "):
        return []
    if query.startswith("SELECT entity_id FROM platform_entity_aliases"):
        return [{"entity_id": connection.alias_owner}]
    if query.startswith("SELECT tenant_id, entity_id, entity_type"):
        return [_entity_row()]
    if query.startswith("SELECT alias_type, alias_value"):
        return [{"alias_type": "hostname", "alias_value": "web.example.test", "confidence": 1.0}]
    if query.startswith("SELECT e.tenant_id"):
        return [_entity_row()]
    if query.startswith("SELECT n.tenant_id"):
        row = _entity_row()
        row.update(
            {
                "relation": "connects_to",
                "direction": "out",
                "confidence": 0.9,
                "edge_last_seen": datetime(2026, 12, 9, 4, 40, tzinfo=timezone.utc),
            }
        )
        return [row]
    if "FROM platform_entities" in query and "count(*)" in query:
        return [{"count": 1}]
    if "FROM platform_entity_edges" in query and "count(*)" in query:
        return [{"count": 1}]
    raise AssertionError(f"unexpected query: {query}")


class PostgresEntityStoreTests(unittest.TestCase):
    def _store(self, config=None):
        _FakePsycopg.connection = None
        with patch("highwall_platform.postgres_entities._load_psycopg", return_value=_FakePsycopg):
            return PostgresEntityStore(config or PostgresConfig("postgresql://example/db"))

    def test_schema_entity_alias_edge_and_health(self) -> None:
        store = self._store()
        entity = EntityRecord(
            tenant_id="tenant_demo",
            entity_id="asset-1",
            entity_type="asset",
            display_name="Public Web",
            attributes={"criticality": "high"},
            aliases=(EntityAlias("hostname", "web.example.test"),),
            first_seen="2026-12-09T04:00:00Z",
            last_seen="2026-12-09T05:00:00Z",
            source_id="edge-main",
        )
        store.upsert_entity(entity)
        loaded = store.get_entity("tenant_demo", "asset-1")
        self.assertIsNotNone(loaded)
        assert loaded is not None
        self.assertEqual(loaded.aliases[0].alias_value, "web.example.test")
        self.assertEqual(store.resolve_alias("tenant_demo", "hostname", "web.example.test").entity_id, "asset-1")
        store.link_entities(
            EntityEdge(
                tenant_id="tenant_demo",
                src_entity_id="asset-1",
                dst_entity_id="ip-203.0.113.10",
                relation="connects_to",
                first_seen="2026-12-09T04:30:00Z",
                last_seen="2026-12-09T04:40:00Z",
            )
        )
        neighbors = store.neighbors("tenant_demo", "asset-1")
        self.assertEqual(neighbors[0].relation, "connects_to")
        self.assertEqual(store.health()["entities"], 1)
        store.close()
        self.assertTrue(_FakePsycopg.connection.closed)

    def test_alias_conflict_is_fail_closed(self) -> None:
        store = self._store()
        _FakePsycopg.connection.alias_owner = "asset-2"
        entity = EntityRecord(
            tenant_id="tenant_demo",
            entity_id="asset-1",
            entity_type="asset",
            aliases=(EntityAlias("hostname", "web.example.test"),),
        )
        with self.assertRaises(AliasConflictError):
            store.upsert_entity(entity)

    def test_configuration_validation(self) -> None:
        PostgresConfig("postgresql://example/db")
        with self.assertRaisesRegex(ValueError, "DSN"):
            PostgresConfig("")
        with self.assertRaisesRegex(ValueError, "connect timeout"):
            PostgresConfig("postgresql://example/db", connect_timeout_seconds=0)
        with self.assertRaisesRegex(ValueError, "statement timeout"):
            PostgresConfig("postgresql://example/db", statement_timeout_ms=1)
        with self.assertRaisesRegex(ValueError, "application name"):
            PostgresConfig("postgresql://example/db", application_name="")

    def test_missing_optional_dependency_is_actionable(self) -> None:
        with patch.dict(sys.modules, {"psycopg": None}):
            with self.assertRaisesRegex(PostgresEntityStoreError, "highwall-platform\\[postgres\\]"):
                PostgresEntityStore(PostgresConfig("postgresql://example/db"))


if __name__ == "__main__":
    unittest.main()
