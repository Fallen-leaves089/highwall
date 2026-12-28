"""Entity and relationship contracts for the platform investigation graph."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Mapping, Protocol

from .event import canonical_timestamp
from .jsonutil import JsonValidationError, validate_json_value

_ENTITY_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_TYPE_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")


class EntityValidationError(ValueError):
    """Raised when entity graph input is unsafe or inconsistent."""


class EntityStoreError(RuntimeError):
    """Base error for entity store operations."""


class AliasConflictError(EntityStoreError):
    """Raised when an alias is already bound to a different entity."""


@dataclass(frozen=True)
class EntityAlias:
    alias_type: str
    alias_value: str
    confidence: float = 1.0

    def __post_init__(self) -> None:
        if not _TYPE_RE.fullmatch(self.alias_type):
            raise EntityValidationError("alias_type is invalid")
        _safe_text(self.alias_value, "alias_value", maximum=512)
        _confidence(self.confidence)


@dataclass(frozen=True)
class EntityRecord:
    tenant_id: str
    entity_id: str
    entity_type: str
    display_name: str = ""
    attributes: Mapping[str, Any] = field(default_factory=dict)
    aliases: tuple[EntityAlias, ...] = ()
    first_seen: str = "1970-01-01T00:00:00.000Z"
    last_seen: str = "1970-01-01T00:00:00.000Z"
    source_id: str = ""

    def __post_init__(self) -> None:
        _safe_id(self.tenant_id, "tenant_id")
        _safe_id(self.entity_id, "entity_id")
        if not _TYPE_RE.fullmatch(self.entity_type):
            raise EntityValidationError("entity_type is invalid")
        if len(self.display_name) > 512 or any(ord(char) < 0x20 for char in self.display_name):
            raise EntityValidationError("display_name is invalid")
        if not isinstance(self.attributes, Mapping):
            raise EntityValidationError("attributes must be a mapping")
        try:
            validate_json_value(dict(self.attributes), field="attributes", max_depth=4, max_items=128)
        except JsonValidationError as exc:
            raise EntityValidationError(str(exc)) from exc
        canonical_timestamp(self.first_seen, "first_seen")
        canonical_timestamp(self.last_seen, "last_seen")
        if self.first_seen > self.last_seen:
            raise EntityValidationError("first_seen must not be after last_seen")
        if self.source_id:
            _safe_id(self.source_id, "source_id")
        seen_aliases: set[tuple[str, str]] = set()
        for alias in self.aliases:
            if not isinstance(alias, EntityAlias):
                raise EntityValidationError("aliases must contain EntityAlias values")
            key = (alias.alias_type, alias.alias_value)
            if key in seen_aliases:
                raise EntityValidationError("aliases must be unique")
            seen_aliases.add(key)


@dataclass(frozen=True)
class EntityEdge:
    tenant_id: str
    src_entity_id: str
    dst_entity_id: str
    relation: str
    confidence: float = 1.0
    first_seen: str = "1970-01-01T00:00:00.000Z"
    last_seen: str = "1970-01-01T00:00:00.000Z"
    evidence_event_id: str = ""

    def __post_init__(self) -> None:
        _safe_id(self.tenant_id, "tenant_id")
        _safe_id(self.src_entity_id, "src_entity_id")
        _safe_id(self.dst_entity_id, "dst_entity_id")
        if not _TYPE_RE.fullmatch(self.relation):
            raise EntityValidationError("relation is invalid")
        _confidence(self.confidence)
        canonical_timestamp(self.first_seen, "first_seen")
        canonical_timestamp(self.last_seen, "last_seen")
        if self.first_seen > self.last_seen:
            raise EntityValidationError("first_seen must not be after last_seen")
        if self.evidence_event_id:
            _safe_id(self.evidence_event_id, "evidence_event_id")


@dataclass(frozen=True)
class NeighborRecord:
    entity: EntityRecord
    relation: str
    direction: str
    confidence: float
    last_seen: str


class EntityStore(Protocol):
    def upsert_entity(self, entity: EntityRecord) -> None:
        ...

    def get_entity(self, tenant_id: str, entity_id: str) -> EntityRecord | None:
        ...

    def resolve_alias(self, tenant_id: str, alias_type: str, alias_value: str) -> EntityRecord | None:
        ...

    def link_entities(self, edge: EntityEdge) -> None:
        ...

    def neighbors(
        self,
        tenant_id: str,
        entity_id: str,
        *,
        relation: str | None = None,
        limit: int = 100,
    ) -> list[NeighborRecord]:
        ...

    def health(self) -> dict[str, object]:
        ...

    def close(self) -> None:
        ...


def _safe_id(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not _ENTITY_ID_RE.fullmatch(value):
        raise EntityValidationError(f"{field_name} is invalid")
    return value


def _safe_text(value: str, field_name: str, *, maximum: int) -> str:
    if not isinstance(value, str) or not value or len(value) > maximum:
        raise EntityValidationError(f"{field_name} must be a non-empty string up to {maximum} characters")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise EntityValidationError(f"{field_name} contains control characters")
    return value


def _confidence(value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= 1:
        raise EntityValidationError("confidence must be between 0 and 1")
    return float(value)
