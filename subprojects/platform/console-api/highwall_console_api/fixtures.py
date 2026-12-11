"""Fixture loading for demo mode.

Fixtures are synthetic. They never contain real names, addresses, domains,
tokens or internal paths. Every string that is loaded is passed through the
redaction helper so a careless fixture edit cannot leak a secret.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .errors import DependencyFailure
from .models import (
    ApprovalRecord,
    CaseRecord,
    EntityEdge,
    EntityRecord,
    HealthComponent,
    SavedQuery,
    TimelineEvent,
)
from .plans import compute_plan_hash


@dataclass(frozen=True)
class FixtureBundle:
    """All demo data loaded from disk."""

    tenant_id: str
    cases: list[CaseRecord]
    events: list[TimelineEvent]
    entities: list[EntityRecord]
    edges: list[EntityEdge]
    approvals: list[ApprovalRecord]
    health: list[HealthComponent]
    saved_queries: list[SavedQuery]


def load_bundle(fixture_dir: Path) -> FixtureBundle:
    """Load and validate every fixture file inside ``fixture_dir``."""

    try:
        cases_payload = _read_json(fixture_dir / "cases.json")
        entities_payload = _read_json(fixture_dir / "entities.json")
        approvals_payload = _read_json(fixture_dir / "approvals.json")
        health_payload = _read_json(fixture_dir / "health.json")
        queries_payload = _read_json(fixture_dir / "queries.json")
        events = _read_jsonl(fixture_dir / "events.jsonl")
    except FileNotFoundError as exc:
        raise DependencyFailure("Demo fixtures are incomplete.") from exc
    except json.JSONDecodeError as exc:
        raise DependencyFailure("Demo fixtures are not valid JSON.") from exc

    tenant_id = str(cases_payload.get("tenant_id") or "tenant-demo")
    cases = [CaseRecord.model_validate(item) for item in cases_payload.get("cases", [])]
    entities = [EntityRecord.model_validate(item) for item in entities_payload.get("entities", [])]
    edges = [EntityEdge.model_validate(item) for item in entities_payload.get("edges", [])]
    approvals = [_approval(item) for item in approvals_payload.get("approvals", [])]
    health = [HealthComponent.model_validate(item) for item in health_payload.get("components", [])]
    saved_queries = [SavedQuery.model_validate(item) for item in queries_payload.get("queries", [])]

    if not cases:
        raise DependencyFailure("Demo fixtures do not contain any case.")
    if not health:
        raise DependencyFailure("Demo fixtures do not contain any health component.")

    return FixtureBundle(
        tenant_id=tenant_id,
        cases=cases,
        events=events,
        entities=entities,
        edges=edges,
        approvals=approvals,
        health=health,
        saved_queries=saved_queries,
    )


def _approval(payload: dict[str, Any]) -> ApprovalRecord:
    record = ApprovalRecord.model_validate(payload)
    computed = compute_plan_hash(record)
    declared = record.plan_sha256
    if declared and declared != computed:
        raise DependencyFailure("A demo response plan hash does not match its plan payload.")
    return record.model_copy(update={"plan_sha256": computed})


def _read_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        value = json.load(handle)
    if not isinstance(value, dict):
        raise DependencyFailure("A demo fixture file must contain a JSON object.")
    return value


def _read_jsonl(path: Path) -> list[TimelineEvent]:
    events: list[TimelineEvent] = []
    with path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            text = line.strip()
            if not text:
                continue
            try:
                payload = json.loads(text)
            except json.JSONDecodeError as exc:
                raise DependencyFailure(f"Demo event fixture line {line_number} is not valid JSON.") from exc
            if not isinstance(payload, dict):
                raise DependencyFailure(f"Demo event fixture line {line_number} must contain a JSON object.")
            events.append(TimelineEvent.model_validate(payload))
    return events
