"""Domain models and request contracts for the console API.

The models mirror the data model defined in
``docs/APT-WORKBENCH-IMPLEMENTATION-SPEC.md`` section 6.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .redaction import redact_mapping

MAX_TITLE_LENGTH = 200
MAX_SUMMARY_LENGTH = 4000
_AGENT_CONTEXT_IDENTIFIER_FIELDS = (
    "action_id",
    "policy_id",
    "agent_id",
    "agent_version",
    "session_id",
    "principal_id",
    "tool_id",
    "operation",
    "data_classification",
    "reason_code",
    "matched_rule_id",
    "approval_id",
)


def utc_now() -> str:
    """Return the current UTC time as a millisecond precision ISO-8601 string."""

    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def canonical_timestamp(value: str) -> str:
    """Normalize an ISO-8601 timestamp into UTC with millisecond precision."""

    text = value.strip()
    if not text:
        raise ValueError("timestamp must not be empty")
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError("timestamp is not valid ISO-8601") from exc
    if parsed.tzinfo is None:
        raise ValueError("timestamp must include an explicit timezone")
    return parsed.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class Severity(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    informational = "informational"


class CaseStatus(str, Enum):
    open = "open"
    triage = "triage"
    contained = "contained"
    closed = "closed"
    false_positive = "false_positive"


class CampaignStatus(str, Enum):
    open = "open"
    investigating = "investigating"
    contained = "contained"
    closed = "closed"
    false_positive = "false_positive"
    suppressed = "suppressed"


class TimelineEventType(str, Enum):
    agent = "agent"
    detection = "detection"
    identity = "identity"
    network = "network"
    endpoint = "endpoint"
    response = "response"
    access = "access"
    policy = "policy"


class CompatibilityMode(str, Enum):
    strict = "strict"
    business_compatible = "business_compatible"


class AgentDecision(str, Enum):
    allow = "allow"
    deny = "deny"
    require_approval = "require_approval"


class AgentRisk(str, Enum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class Decision(str, Enum):
    blocked = "blocked"
    allowed = "allowed"
    detected = "detected"
    responded = "responded"
    observed = "observed"
    escalated = "escalated"
    contained = "contained"
    dropped = "dropped"


class RiskLevel(str, Enum):
    R0 = "R0"
    R1 = "R1"
    R2 = "R2"
    R3 = "R3"


class ApprovalStatus(str, Enum):
    pending = "pending"
    approved = "approved"
    rejected = "rejected"
    expired = "expired"


class ExecutionStatus(str, Enum):
    not_started = "not_started"
    blocked = "blocked"
    queued = "queued"
    succeeded = "succeeded"
    failed = "failed"
    unknown = "unknown"


class HealthStatus(str, Enum):
    healthy = "healthy"
    degraded = "degraded"
    stale = "stale"
    broken = "broken"
    disabled = "disabled"


class CaseRecord(BaseModel):
    """A workbench case."""

    model_config = ConfigDict(frozen=True)

    case_id: str
    tenant_id: str
    title: str = Field(max_length=MAX_TITLE_LENGTH)
    summary: str = Field(max_length=MAX_SUMMARY_LENGTH)
    advisory: str = Field(default="", max_length=MAX_SUMMARY_LENGTH)
    severity: Severity
    status: CaseStatus
    owner: str
    affected_entity_ids: list[str] = Field(default_factory=list)
    evidence_count: int = 0
    created_at: str
    updated_at: str
    version: int = 1

    @field_validator("created_at", "updated_at")
    @classmethod
    def _canonical(cls, value: str) -> str:
        return canonical_timestamp(value)


class AgentEventContext(BaseModel):
    """Trusted, typed projection of an Agent Gateway decision event."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    action_id: str = Field(min_length=1, max_length=128)
    policy_id: str = Field(min_length=1, max_length=128)
    policy_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    agent_id: str = Field(min_length=1, max_length=128)
    agent_version: str = Field(min_length=1, max_length=128)
    session_id: str = Field(min_length=1, max_length=128)
    principal_id: str = Field(min_length=1, max_length=128)
    tool_id: str = Field(min_length=1, max_length=128)
    operation: str = Field(min_length=1, max_length=128)
    resource_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    destination: str = Field(min_length=1, max_length=2048)
    data_classification: str = Field(min_length=1, max_length=128)
    risk: AgentRisk
    decision: AgentDecision
    reason_code: str = Field(min_length=1, max_length=128)
    matched_rule_id: str = Field(default="", max_length=128)
    approval_id: str = Field(default="", max_length=128)
    audit_sequence: int = Field(ge=1)
    previous_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    record_hash: str = Field(pattern=r"^[0-9a-f]{64}$")

    @field_validator(*_AGENT_CONTEXT_IDENTIFIER_FIELDS)
    @classmethod
    def _gateway_identifiers(cls, value: str) -> str:
        if value and not _valid_gateway_identifier(value):
            raise ValueError("must use the Agent Gateway identifier contract")
        return value


class TimelineEvent(BaseModel):
    """A normalized, redacted event attached to a case timeline."""

    model_config = ConfigDict(frozen=True)

    timeline_id: str
    case_id: str
    event_id: str
    tenant_id: str = "tenant-demo"
    observed_at: str
    event_type: TimelineEventType
    event_class: str = "detection_finding"
    title: str = Field(max_length=MAX_TITLE_LENGTH)
    description: str = Field(default="", max_length=MAX_SUMMARY_LENGTH)
    source_id: str
    source_type: str = "highwall.workbench"
    compatibility_mode: CompatibilityMode | None = None
    agent: AgentEventContext | None = None
    rule_ids: list[str] = Field(default_factory=list)
    entity_ids: list[str] = Field(default_factory=list)
    decision: Decision = Decision.observed
    severity: Severity = Severity.informational
    evidence_digest: str = ""
    redaction_note: str = "Redacted before storage: no cookies, tokens, request or response bodies."
    technique_candidates: list[str] = Field(default_factory=list)
    normalized: dict[str, Any] = Field(default_factory=dict)

    @field_validator("observed_at")
    @classmethod
    def _canonical(cls, value: str) -> str:
        return canonical_timestamp(value)


class EntityAlias(BaseModel):
    model_config = ConfigDict(frozen=True)

    alias_type: str
    alias_value: str
    confidence: float = 1.0


class EntityRecord(BaseModel):
    """An entity in the investigation graph."""

    model_config = ConfigDict(frozen=True)

    tenant_id: str
    entity_id: str
    entity_type: str
    display_name: str = ""
    aliases: list[EntityAlias] = Field(default_factory=list)
    attributes: dict[str, Any] = Field(default_factory=dict)
    first_seen: str
    last_seen: str
    source_id: str = ""

    @field_validator("first_seen", "last_seen")
    @classmethod
    def _canonical(cls, value: str) -> str:
        return canonical_timestamp(value)


class EntityEdge(BaseModel):
    """A directed, scored relation between two entities."""

    model_config = ConfigDict(frozen=True)

    tenant_id: str
    src_entity_id: str
    dst_entity_id: str
    relation: str
    confidence: float = 1.0
    first_seen: str
    last_seen: str
    evidence_event_id: str = ""

    @field_validator("first_seen", "last_seen")
    @classmethod
    def _canonical(cls, value: str) -> str:
        return canonical_timestamp(value)


class NeighborRecord(BaseModel):
    """A one-hop neighbour of an entity."""

    model_config = ConfigDict(frozen=True)

    entity: EntityRecord
    relation: str
    direction: str
    confidence: float
    last_seen: str


class ApprovalRecord(BaseModel):
    """A typed response plan awaiting approval."""

    model_config = ConfigDict(frozen=True)

    approval_id: str
    tenant_id: str
    action_type: str
    risk_level: RiskLevel
    target_ids: list[str] = Field(default_factory=list)
    target_values: list[str] = Field(default_factory=list)
    reason: str = Field(default="", max_length=MAX_SUMMARY_LENGTH)
    requested_by: str
    plan_sha256: str = ""
    status: ApprovalStatus = ApprovalStatus.pending
    created_at: str
    expires_at: str
    decided_at: str | None = None
    decided_by: str | None = None
    decision_comment: str | None = None
    execution_status: ExecutionStatus = ExecutionStatus.not_started
    impact_scope: list[str] = Field(default_factory=list)
    irreversible_risks: list[str] = Field(default_factory=list)

    @field_validator("created_at", "expires_at")
    @classmethod
    def _canonical(cls, value: str) -> str:
        return canonical_timestamp(value)


class ResponseExecutionRecord(BaseModel):
    """A durable, idempotent attempt to execute an approved response plan."""

    model_config = ConfigDict(frozen=True)

    execution_id: str
    tenant_id: str
    approval_id: str
    action_type: str
    plan_sha256: str
    status: ExecutionStatus
    attempt: int = 0
    requested_by: str
    started_at: str
    updated_at: str
    completed_at: str | None = None
    result_summary: str = ""
    error_code: str = ""

    @field_validator("started_at", "updated_at", "completed_at")
    @classmethod
    def _canonical(cls, value: str | None) -> str | None:
        return None if value is None else canonical_timestamp(value)


class HealthComponent(BaseModel):
    """A monitored platform component."""

    model_config = ConfigDict(frozen=True)

    component_id: str
    name: str
    kind: str
    status: HealthStatus
    last_success_at: str | None = None
    latency_ms: int | None = None
    error_count: int = 0
    backlog: int = 0
    backlog_state: str = "unknown"
    message: str = ""
    config_summary: dict[str, Any] = Field(default_factory=dict)


class SavedQuery(BaseModel):
    """A named structured hunt query."""

    model_config = ConfigDict(frozen=True)

    query_id: str
    tenant_id: str
    name: str
    created_by: str
    created_at: str
    updated_at: str
    parameters: dict[str, Any] = Field(default_factory=dict)


class QueryRequest(BaseModel):
    """Structured hunt request. Raw SQL is not accepted anywhere."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(default="tenant-demo", min_length=1, max_length=128)
    source_id: str = Field(default="", max_length=128)
    event_class: str = Field(default="", max_length=64)
    event_type: str = Field(default="", max_length=64)
    entity_id: str = Field(default="", max_length=128)
    compatibility_mode: CompatibilityMode | None = None
    agent_id: str = Field(default="", max_length=128)
    tool_id: str = Field(default="", max_length=128)
    agent_decision: AgentDecision | None = None
    keyword: str = Field(default="", max_length=256)
    start_time: str = Field(default="", max_length=64)
    end_time: str = Field(default="", max_length=64)
    limit: int = Field(default=100, ge=1, le=1000)
    confirm_wide_window: bool = False

    @field_validator("agent_id", "tool_id")
    @classmethod
    def _agent_filter_identifiers(cls, value: str) -> str:
        if value and not _valid_gateway_identifier(value):
            raise ValueError("must use the Agent Gateway identifier contract")
        return value


class ReplayRequest(QueryRequest):
    """Replay request. ``preview`` is always read-only."""

    dry_run: bool = True
    confirmation: str = Field(default="", max_length=128)


class CaseUpdateRequest(BaseModel):
    """Case mutation request with optimistic concurrency."""

    model_config = ConfigDict(extra="forbid")

    status: CaseStatus | None = None
    owner: str | None = Field(default=None, max_length=128)
    version: int | None = Field(default=None, ge=1)


class ApprovalDecisionRequest(BaseModel):
    """Approval decision request."""

    model_config = ConfigDict(extra="forbid")

    decision: str = Field(pattern=r"^(approve|reject)$")
    comment: str = Field(default="", max_length=2000)
    plan_sha256: str = Field(default="", max_length=128)


class ResponsePlanRequest(BaseModel):
    """Create or preview one typed response plan."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(default="tenant-demo", min_length=1, max_length=128)
    action_type: str = Field(
        min_length=3,
        max_length=64,
        pattern=r"^[a-z][a-z0-9_]{2,63}$",
    )
    target_ids: list[str] = Field(min_length=1, max_length=32)
    target_values: list[str] = Field(default_factory=list, max_length=32)
    reason: str = Field(min_length=1, max_length=2000)
    ttl_seconds: int = Field(ge=60, le=2_592_000)
    impact_scope: list[str] = Field(default_factory=list, max_length=32)
    irreversible_risks: list[str] = Field(default_factory=list, max_length=16)

    @field_validator("target_ids", "target_values", "impact_scope", "irreversible_risks")
    @classmethod
    def _bounded_items(cls, value: list[str]) -> list[str]:
        if any(not isinstance(item, str) or not item.strip() or len(item) > 512 for item in value):
            raise ValueError("list items must be non-empty strings up to 512 characters")
        return [item.strip() for item in value]


class ResponseExecutionRequest(BaseModel):
    """Explicitly confirmed request to execute one approved response plan."""

    model_config = ConfigDict(extra="forbid")

    plan_sha256: str = Field(min_length=1, max_length=128)
    confirmation: str = Field(min_length=1, max_length=256)
    acknowledge_irreversible: bool = False


class CampaignStatusUpdateRequest(BaseModel):
    """Optimistic campaign lifecycle transition."""

    model_config = ConfigDict(extra="forbid")

    status: CampaignStatus
    expected_version: int = Field(ge=1)
    reason: str = Field(min_length=1, max_length=1000)


class SavedQueryRequest(BaseModel):
    """Save a named hunt query."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=120)
    parameters: dict[str, Any] = Field(default_factory=dict)


class ExportRequest(QueryRequest):
    """Export a bounded result set as controlled JSONL."""

    max_rows: int = Field(default=500, ge=1, le=1000)


def redact_record(record: BaseModel) -> BaseModel:
    """Return a copy of ``record`` with secret-shaped values removed."""

    payload = redact_mapping(record.model_dump(mode="json"))
    return type(record).model_validate(payload)


def _valid_gateway_identifier(value: str) -> bool:
    encoded = value.encode("utf-8")
    return bool(encoded) and len(encoded) <= 128 and all(
        byte >= 0x21 and byte != 0x7F for byte in encoded
    )
