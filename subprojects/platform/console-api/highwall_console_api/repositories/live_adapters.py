"""Adapters that bind the workbench repository to the platform data plane.

The platform adapters are optional at console-api import time. Demo mode does
not load this module; live mode imports it only after the required storage
settings have passed validation. This keeps the demo dependency-free while
making missing live dependencies fail at startup rather than silently serving
fixtures.
"""

from __future__ import annotations

from typing import Any

from ..config import Settings
from ..errors import DependencyFailure
from .control_postgres import PostgresWorkbenchControlStore
from .live import LiveEventQuery, LiveWorkbenchRepository


class PlatformEventSource:
    """Expose ClickHouseEventSink through the workbench event-source protocol."""

    def __init__(self, sink: Any) -> None:
        self._sink = sink

    def query_events(self, query: LiveEventQuery) -> list[object]:
        from highwall_platform.query import EventFilter  # type: ignore[import-not-found]

        event_filter = EventFilter(
            tenant_id=query.tenant_id,
            source_id=query.source_id,
            event_class=query.event_class,
            entity_id=query.entity_id,
            compatibility_mode=query.compatibility_mode,
            agent_id=query.agent_id,
            tool_id=query.tool_id,
            agent_decision=query.agent_decision,
            keyword=query.keyword,
            start_time=query.start_time,
            end_time=query.end_time,
            limit=query.limit,
            deadline=query.deadline,
        )
        return list(self._sink.query_events(event_filter))

    def health(self) -> dict[str, object]:
        value = self._sink.health()
        return dict(value) if isinstance(value, dict) else {"status": "broken"}

    def close(self) -> None:
        close = getattr(self._sink, "close", None)
        if callable(close):
            close()


class PlatformEntitySource:
    """Expose PostgresEntityStore through the workbench entity-source protocol."""

    def __init__(self, store: Any) -> None:
        self._store = store

    def get_entity(self, tenant_id: str, entity_id: str) -> object | None:
        return self._store.get_entity(tenant_id, entity_id)

    def neighbors(
        self,
        tenant_id: str,
        entity_id: str,
        *,
        relation: str = "",
        limit: int = 100,
    ) -> list[object]:
        return list(
            self._store.neighbors(
                tenant_id,
                entity_id,
                relation=relation or None,
                limit=limit,
            )
        )

    def health(self) -> dict[str, object]:
        value = self._store.health()
        return dict(value) if isinstance(value, dict) else {"status": "broken"}

    def close(self) -> None:
        close = getattr(self._store, "close", None)
        if callable(close):
            close()


def build_live_workbench_repository(settings: Settings) -> LiveWorkbenchRepository:
    """Instantiate the two real platform stores for a live console."""

    try:
        from highwall_platform.clickhouse import (  # type: ignore[import-not-found]
            ClickHouseConfig,
            ClickHouseEventSink,
        )
        from highwall_platform.postgres_entities import (  # type: ignore[import-not-found]
            PostgresConfig,
            PostgresEntityStore,
        )
    except ImportError as exc:
        raise DependencyFailure(
            "Live mode requires the highwall-platform package and its postgres extra. "
            "Install highwall-platform[postgres] before starting the console API.",
            code="live_store_unavailable",
        ) from exc

    try:
        clickhouse = ClickHouseEventSink(
            ClickHouseConfig(
                endpoint=settings.clickhouse_endpoint,
                database=settings.clickhouse_database,
                user=settings.clickhouse_user,
                password=settings.clickhouse_password,
                timeout_seconds=settings.clickhouse_timeout_seconds,
                allow_insecure_http=settings.clickhouse_allow_insecure_http,
                ensure_schema=True,
            )
        )
        entities = PostgresEntityStore(
            PostgresConfig(
                dsn=settings.postgres_dsn,
                statement_timeout_ms=settings.postgres_statement_timeout_ms,
                ensure_schema=True,
            )
        )
        controls = PostgresWorkbenchControlStore(
            settings.postgres_dsn,
            statement_timeout_ms=settings.postgres_statement_timeout_ms,
        )
    except Exception as exc:
        raise DependencyFailure(
            "The live telemetry or entity store could not be initialized.",
            code="live_store_unavailable",
        ) from exc

    return LiveWorkbenchRepository(
        event_source=PlatformEventSource(clickhouse),
        entity_source=PlatformEntitySource(entities),
        control_store=controls,
    )


__all__ = [
    "PlatformEntitySource",
    "PlatformEventSource",
    "build_live_workbench_repository",
]
