"""Optional PostgreSQL implementation of the platform entity graph."""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping

from .entities import (
    AliasConflictError,
    EntityAlias,
    EntityEdge,
    EntityRecord,
    EntityStoreError,
    EntityValidationError,
    NeighborRecord,
)
from .event import canonical_timestamp


class PostgresEntityStoreError(EntityStoreError):
    """Raised when PostgreSQL entity graph operations fail."""


@dataclass(frozen=True)
class PostgresConfig:
    dsn: str = field(repr=False)
    connect_timeout_seconds: int = 10
    statement_timeout_ms: int = 10_000
    ensure_schema: bool = True
    application_name: str = "highwall-platform"

    def __post_init__(self) -> None:
        if not isinstance(self.dsn, str) or not self.dsn or len(self.dsn) > 8192:
            raise ValueError("PostgreSQL DSN must be a non-empty string up to 8192 characters")
        if "\x00" in self.dsn:
            raise ValueError("PostgreSQL DSN contains a NUL byte")
        if isinstance(self.connect_timeout_seconds, bool) or not 1 <= self.connect_timeout_seconds <= 60:
            raise ValueError("PostgreSQL connect timeout must be between 1 and 60 seconds")
        if not 100 <= self.statement_timeout_ms <= 600_000:
            raise ValueError("PostgreSQL statement timeout must be between 100 and 600000 ms")
        if not self.application_name or len(self.application_name) > 64:
            raise ValueError("PostgreSQL application name is invalid")
        if any(ord(char) < 0x20 for char in self.application_name):
            raise ValueError("PostgreSQL application name contains control characters")


class PostgresEntityStore:
    def __init__(self, config: PostgresConfig) -> None:
        self.config = config
        self._lock = threading.Lock()
        try:
            self._psycopg = _load_psycopg()
            self._dict_row = self._psycopg.rows.dict_row
            self._connection = self._psycopg.connect(
                config.dsn,
                connect_timeout=config.connect_timeout_seconds,
                application_name=config.application_name,
            )
            with self._connection.cursor() as cursor:
                cursor.execute(
                    "SELECT set_config('statement_timeout', %s, false)",
                    (str(config.statement_timeout_ms),),
                )
            self._connection.commit()
            if config.ensure_schema:
                self._ensure_schema()
        except Exception as exc:
            connection = getattr(self, "_connection", None)
            if connection is not None:
                try:
                    connection.close()
                except Exception:
                    pass
            if isinstance(exc, PostgresEntityStoreError):
                raise
            raise PostgresEntityStoreError("cannot initialize PostgreSQL entity store") from exc

    def upsert_entity(self, entity: EntityRecord) -> None:
        with self._lock:
            try:
                with self._connection.transaction():
                    with self._cursor() as cursor:
                        cursor.execute(
                            """
                            INSERT INTO platform_entities(
                                tenant_id, entity_id, entity_type, display_name, attributes,
                                first_seen, last_seen, source_id
                            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                            ON CONFLICT (tenant_id, entity_id) DO UPDATE SET
                                entity_type = EXCLUDED.entity_type,
                                display_name = EXCLUDED.display_name,
                                attributes = platform_entities.attributes || EXCLUDED.attributes,
                                first_seen = LEAST(platform_entities.first_seen, EXCLUDED.first_seen),
                                last_seen = GREATEST(platform_entities.last_seen, EXCLUDED.last_seen),
                                source_id = EXCLUDED.source_id
                            """,
                            (
                                entity.tenant_id,
                                entity.entity_id,
                                entity.entity_type,
                                entity.display_name,
                                self._jsonb(entity.attributes),
                                entity.first_seen,
                                entity.last_seen,
                                entity.source_id,
                            ),
                        )
                        for alias in entity.aliases:
                            self._upsert_alias(cursor, entity.tenant_id, entity.entity_id, alias)
            except AliasConflictError:
                raise
            except Exception as exc:
                raise PostgresEntityStoreError("entity upsert failed") from exc

    def get_entity(self, tenant_id: str, entity_id: str) -> EntityRecord | None:
        _validate_lookup(tenant_id, entity_id)
        try:
            with self._lock, self._connection.transaction():
                with self._cursor() as cursor:
                    cursor.execute(
                        """
                        SELECT tenant_id, entity_id, entity_type, display_name, attributes,
                               first_seen, last_seen, source_id
                        FROM platform_entities
                        WHERE tenant_id = %s AND entity_id = %s
                        """,
                        (tenant_id, entity_id),
                    )
                    row = cursor.fetchone()
                    if row is None:
                        return None
                    cursor.execute(
                        """
                        SELECT alias_type, alias_value, confidence
                        FROM platform_entity_aliases
                        WHERE tenant_id = %s AND entity_id = %s
                        ORDER BY alias_type, alias_value
                        """,
                        (tenant_id, entity_id),
                    )
                    aliases = tuple(
                        EntityAlias(
                            alias_type=str(alias_row["alias_type"]),
                            alias_value=str(alias_row["alias_value"]),
                            confidence=float(alias_row["confidence"]),
                        )
                        for alias_row in cursor.fetchall()
                    )
            return _entity_from_row(row, aliases)
        except Exception as exc:
            raise PostgresEntityStoreError("entity read failed") from exc

    def resolve_alias(self, tenant_id: str, alias_type: str, alias_value: str) -> EntityRecord | None:
        try:
            alias = EntityAlias(alias_type=alias_type, alias_value=alias_value)
        except EntityValidationError as exc:
            raise PostgresEntityStoreError("alias lookup input is invalid") from exc
        _validate_lookup(tenant_id)
        try:
            with self._lock, self._connection.transaction():
                with self._cursor() as cursor:
                    cursor.execute(
                        """
                        SELECT e.tenant_id, e.entity_id, e.entity_type, e.display_name, e.attributes,
                               e.first_seen, e.last_seen, e.source_id
                        FROM platform_entity_aliases a
                        JOIN platform_entities e
                          ON e.tenant_id = a.tenant_id AND e.entity_id = a.entity_id
                        WHERE a.tenant_id = %s AND a.alias_type = %s AND a.alias_value = %s
                        """,
                        (tenant_id, alias.alias_type, alias.alias_value),
                    )
                    row = cursor.fetchone()
            return None if row is None else _entity_from_row(row)
        except Exception as exc:
            raise PostgresEntityStoreError("alias resolution failed") from exc

    def link_entities(self, edge: EntityEdge) -> None:
        try:
            with self._lock:
                with self._connection.transaction():
                    with self._cursor() as cursor:
                        cursor.execute(
                            """
                            INSERT INTO platform_entity_edges(
                                tenant_id, src_entity_id, dst_entity_id, relation, confidence,
                                first_seen, last_seen, evidence_event_id
                            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                            ON CONFLICT (tenant_id, src_entity_id, dst_entity_id, relation)
                            DO UPDATE SET
                                confidence = GREATEST(
                                    platform_entity_edges.confidence,
                                    EXCLUDED.confidence
                                ),
                                first_seen = LEAST(
                                    platform_entity_edges.first_seen,
                                    EXCLUDED.first_seen
                                ),
                                last_seen = GREATEST(
                                    platform_entity_edges.last_seen,
                                    EXCLUDED.last_seen
                                ),
                                evidence_event_id = COALESCE(
                                    EXCLUDED.evidence_event_id,
                                    platform_entity_edges.evidence_event_id
                                )
                            """,
                            (
                                edge.tenant_id,
                                edge.src_entity_id,
                                edge.dst_entity_id,
                                edge.relation,
                                edge.confidence,
                                edge.first_seen,
                                edge.last_seen,
                                edge.evidence_event_id,
                            ),
                        )
        except Exception as exc:
            raise PostgresEntityStoreError("entity edge write failed") from exc

    def neighbors(
        self,
        tenant_id: str,
        entity_id: str,
        *,
        relation: str | None = None,
        limit: int = 100,
    ) -> list[NeighborRecord]:
        _validate_lookup(tenant_id, entity_id)
        if relation is not None and (not relation or len(relation) > 64):
            raise PostgresEntityStoreError("relation filter is invalid")
        if not 1 <= limit <= 1000:
            raise PostgresEntityStoreError("neighbor limit must be between 1 and 1000")
        query = """
            SELECT n.tenant_id, n.entity_id, n.entity_type, n.display_name, n.attributes,
                   n.first_seen, n.last_seen, n.source_id,
                   q.relation, q.direction, q.confidence, q.last_seen AS edge_last_seen
            FROM (
                SELECT e.dst_entity_id AS neighbor_id, e.relation, 'out' AS direction,
                       e.confidence, e.last_seen
                FROM platform_entity_edges e
                WHERE e.tenant_id = %s AND e.src_entity_id = %s
                  AND (%s::text IS NULL OR e.relation = %s::text)
                UNION ALL
                SELECT e.src_entity_id AS neighbor_id, e.relation, 'in' AS direction,
                       e.confidence, e.last_seen
                FROM platform_entity_edges e
                WHERE e.tenant_id = %s AND e.dst_entity_id = %s
                  AND (%s::text IS NULL OR e.relation = %s::text)
            ) q
            JOIN platform_entities n
              ON n.tenant_id = %s AND n.entity_id = q.neighbor_id
            ORDER BY q.last_seen DESC, n.entity_id
            LIMIT %s
        """
        try:
            with self._lock, self._connection.transaction():
                with self._cursor() as cursor:
                    cursor.execute(
                        query,
                        (
                            tenant_id,
                            entity_id,
                            relation,
                            relation,
                            tenant_id,
                            entity_id,
                            relation,
                            relation,
                            tenant_id,
                            limit,
                        ),
                    )
                    rows = cursor.fetchall()
            return [
                NeighborRecord(
                    entity=_entity_from_row(row),
                    relation=str(row["relation"]),
                    direction=str(row["direction"]),
                    confidence=float(row["confidence"]),
                    last_seen=_db_timestamp(row["edge_last_seen"]),
                )
                for row in rows
            ]
        except Exception as exc:
            raise PostgresEntityStoreError("neighbor query failed") from exc

    def health(self) -> dict[str, object]:
        try:
            with self._lock, self._connection.transaction():
                with self._cursor() as cursor:
                    cursor.execute("SELECT count(*) AS count FROM platform_entities")
                    entity_count = int(cursor.fetchone()["count"])
                    cursor.execute("SELECT count(*) AS count FROM platform_entity_edges")
                    edge_count = int(cursor.fetchone()["count"])
            return {
                "status": "ok",
                "backend": "postgresql",
                "entities": entity_count,
                "edges": edge_count,
            }
        except Exception as exc:
            raise PostgresEntityStoreError("PostgreSQL health check failed") from exc

    def close(self) -> None:
        with self._lock:
            try:
                self._connection.close()
            except Exception:
                pass

    def _ensure_schema(self) -> None:
        statements = (
            """
            CREATE TABLE IF NOT EXISTS platform_entities (
                tenant_id TEXT NOT NULL,
                entity_id TEXT NOT NULL,
                entity_type TEXT NOT NULL,
                display_name TEXT NOT NULL DEFAULT '',
                attributes JSONB NOT NULL DEFAULT '{}'::jsonb,
                first_seen TIMESTAMPTZ NOT NULL,
                last_seen TIMESTAMPTZ NOT NULL,
                source_id TEXT NOT NULL DEFAULT '',
                PRIMARY KEY (tenant_id, entity_id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS platform_entity_aliases (
                tenant_id TEXT NOT NULL,
                alias_type TEXT NOT NULL,
                alias_value TEXT NOT NULL,
                entity_id TEXT NOT NULL,
                confidence DOUBLE PRECISION NOT NULL DEFAULT 1.0,
                PRIMARY KEY (tenant_id, alias_type, alias_value),
                FOREIGN KEY (tenant_id, entity_id)
                    REFERENCES platform_entities(tenant_id, entity_id) ON DELETE CASCADE
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS platform_entity_edges (
                tenant_id TEXT NOT NULL,
                src_entity_id TEXT NOT NULL,
                dst_entity_id TEXT NOT NULL,
                relation TEXT NOT NULL,
                confidence DOUBLE PRECISION NOT NULL DEFAULT 1.0,
                first_seen TIMESTAMPTZ NOT NULL,
                last_seen TIMESTAMPTZ NOT NULL,
                evidence_event_id TEXT NOT NULL DEFAULT '',
                PRIMARY KEY (tenant_id, src_entity_id, dst_entity_id, relation),
                FOREIGN KEY (tenant_id, src_entity_id)
                    REFERENCES platform_entities(tenant_id, entity_id) ON DELETE CASCADE,
                FOREIGN KEY (tenant_id, dst_entity_id)
                    REFERENCES platform_entities(tenant_id, entity_id) ON DELETE CASCADE
            )
            """,
            """
            CREATE INDEX IF NOT EXISTS platform_entity_edges_src_idx
            ON platform_entity_edges(tenant_id, src_entity_id, last_seen DESC)
            """,
            """
            CREATE INDEX IF NOT EXISTS platform_entity_edges_dst_idx
            ON platform_entity_edges(tenant_id, dst_entity_id, last_seen DESC)
            """,
        )
        try:
            with self._connection.transaction():
                with self._connection.cursor() as cursor:
                    for statement in statements:
                        cursor.execute(statement)
        except Exception as exc:
            raise PostgresEntityStoreError("cannot create PostgreSQL entity schema") from exc

    def _cursor(self) -> Any:
        return self._connection.cursor(row_factory=self._dict_row)

    def _jsonb(self, value: Mapping[str, Any]) -> Any:
        return self._psycopg.types.json.Jsonb(dict(value))

    def _upsert_alias(self, cursor: Any, tenant_id: str, entity_id: str, alias: EntityAlias) -> None:
        cursor.execute(
            """
            INSERT INTO platform_entity_aliases(
                tenant_id, alias_type, alias_value, entity_id, confidence
            ) VALUES (%s, %s, %s, %s, %s)
            ON CONFLICT (tenant_id, alias_type, alias_value) DO NOTHING
            """,
            (tenant_id, alias.alias_type, alias.alias_value, entity_id, alias.confidence),
        )
        cursor.execute(
            """
            SELECT entity_id FROM platform_entity_aliases
            WHERE tenant_id = %s AND alias_type = %s AND alias_value = %s
            """,
            (tenant_id, alias.alias_type, alias.alias_value),
        )
        row = cursor.fetchone()
        if row is None or str(row["entity_id"]) != entity_id:
            raise AliasConflictError("alias is already bound to a different entity")


def _load_psycopg() -> Any:
    try:
        import psycopg  # type: ignore[import-not-found,unused-ignore]
        import psycopg.rows  # type: ignore[import-not-found,unused-ignore]
        import psycopg.types.json  # type: ignore[import-not-found,unused-ignore]
    except ImportError as exc:
        raise PostgresEntityStoreError(
            "psycopg is required for PostgreSQL entity storage; install highwall-platform[postgres]"
        ) from exc
    return psycopg


def _entity_from_row(row: Mapping[str, Any], aliases: tuple[EntityAlias, ...] = ()) -> EntityRecord:
    attributes = row["attributes"]
    if isinstance(attributes, str):
        try:
            attributes = json.loads(attributes)
        except json.JSONDecodeError as exc:
            raise PostgresEntityStoreError("entity attributes are invalid JSON") from exc
    if not isinstance(attributes, dict):
        raise PostgresEntityStoreError("entity attributes are not an object")
    return EntityRecord(
        tenant_id=str(row["tenant_id"]),
        entity_id=str(row["entity_id"]),
        entity_type=str(row["entity_type"]),
        display_name=str(row["display_name"]),
        attributes=attributes,
        aliases=aliases,
        first_seen=_db_timestamp(row["first_seen"]),
        last_seen=_db_timestamp(row["last_seen"]),
        source_id=str(row["source_id"]),
    )


def _db_timestamp(value: Any) -> str:
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return canonical_timestamp(value, "timestamp")


def _validate_lookup(tenant_id: str, entity_id: str = "") -> None:
    try:
        if not tenant_id or len(tenant_id) > 128:
            raise EntityValidationError("tenant_id is invalid")
        if entity_id and (not entity_id or len(entity_id) > 128):
            raise EntityValidationError("entity_id is invalid")
    except EntityValidationError as exc:
        raise PostgresEntityStoreError(str(exc)) from exc
