"""Long-window campaign correlation over persisted detection findings."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Sequence

from .detection import DetectionFinding
from .event import canonical_timestamp, utc_now

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_SEVERITIES = frozenset({"critical", "high", "medium", "low"})
_STATUSES = frozenset(
    {"open", "investigating", "contained", "closed", "false_positive", "suppressed"}
)
ALLOWED_CAMPAIGN_TRANSITIONS = {
    "open": frozenset({"investigating", "closed", "false_positive"}),
    "investigating": frozenset({"open", "contained", "closed", "false_positive"}),
    "contained": frozenset({"investigating", "closed"}),
    "closed": frozenset({"open"}),
    "false_positive": frozenset({"open"}),
    "suppressed": frozenset({"open"}),
}


class CampaignError(ValueError):
    """Raised when campaign correlation input or output is invalid."""


class CampaignTransitionError(CampaignError):
    """Raised when a campaign lifecycle transition is rejected."""

    def __init__(self, message: str, *, code: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class Campaign:
    campaign_id: str
    tenant_id: str
    name: str
    summary: str
    severity: str
    finding_ids: tuple[str, ...]
    entity_ids: tuple[str, ...]
    techniques: tuple[str, ...]
    tactics: tuple[str, ...]
    data_sources: tuple[str, ...]
    evidence_event_ids: tuple[str, ...]
    first_seen: str
    last_seen: str
    confidence: float
    status: str = "open"
    owner: str = ""
    version: int = 1
    created_at: str = field(default_factory=utc_now)
    updated_at: str = field(default_factory=utc_now)

    def __post_init__(self) -> None:
        _safe_id(self.campaign_id, "campaign_id")
        _safe_id(self.tenant_id, "tenant_id")
        _safe_text(self.name, "name", maximum=200)
        _safe_text(self.summary, "summary", maximum=2000)
        if self.severity not in _SEVERITIES:
            raise CampaignError("campaign severity is unsupported")
        if len(self.finding_ids) < 2:
            raise CampaignError("campaign requires at least two findings")
        if len(set(self.finding_ids)) != len(self.finding_ids):
            raise CampaignError("campaign finding IDs must be unique")
        if self.status not in _STATUSES:
            raise CampaignError("campaign status is unsupported")
        if len(self.owner) > 128 or any(ord(char) < 0x20 for char in self.owner):
            raise CampaignError("campaign owner is invalid")
        if isinstance(self.version, bool) or not 1 <= self.version <= 1_000_000:
            raise CampaignError("campaign version must be positive")
        canonical_timestamp(self.first_seen, "first_seen")
        canonical_timestamp(self.last_seen, "last_seen")
        canonical_timestamp(self.created_at, "created_at")
        canonical_timestamp(self.updated_at, "updated_at")
        if self.first_seen > self.last_seen:
            raise CampaignError("first_seen must not be after last_seen")
        if isinstance(self.confidence, bool) or not 0 <= self.confidence <= 1:
            raise CampaignError("campaign confidence must be between 0 and 1")

    def to_mapping(self) -> dict[str, object]:
        return {
            "campaign_id": self.campaign_id,
            "tenant_id": self.tenant_id,
            "name": self.name,
            "summary": self.summary,
            "severity": self.severity,
            "finding_ids": list(self.finding_ids),
            "entity_ids": list(self.entity_ids),
            "techniques": list(self.techniques),
            "tactics": list(self.tactics),
            "data_sources": list(self.data_sources),
            "evidence_event_ids": list(self.evidence_event_ids),
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "confidence": self.confidence,
            "status": self.status,
            "owner": self.owner,
            "version": self.version,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass(frozen=True)
class CampaignTransition:
    transition_id: str
    campaign_id: str
    tenant_id: str
    from_status: str
    to_status: str
    actor: str
    role: str
    reason: str
    version: int
    created_at: str

    def __post_init__(self) -> None:
        _safe_id(self.transition_id, "transition_id")
        _safe_id(self.campaign_id, "campaign_id")
        _safe_id(self.tenant_id, "tenant_id")
        if self.from_status not in _STATUSES or self.to_status not in _STATUSES:
            raise CampaignError("campaign transition status is invalid")
        _safe_text(self.actor, "actor", maximum=128)
        _safe_text(self.role, "role", maximum=64)
        if len(self.reason) > 1000 or any(ord(char) < 0x20 for char in self.reason):
            raise CampaignError("campaign transition reason is invalid")
        if isinstance(self.version, bool) or not 2 <= self.version <= 1_000_001:
            raise CampaignError("campaign transition version is invalid")
        canonical_timestamp(self.created_at, "created_at")

    def to_mapping(self) -> dict[str, object]:
        return {
            "transition_id": self.transition_id,
            "campaign_id": self.campaign_id,
            "tenant_id": self.tenant_id,
            "from_status": self.from_status,
            "to_status": self.to_status,
            "actor": self.actor,
            "role": self.role,
            "reason": self.reason,
            "version": self.version,
            "created_at": self.created_at,
        }


class CampaignCorrelator:
    """Cluster multi-technique findings without bridging unrelated long activity."""

    def __init__(self, *, window_days: int = 7, max_gap_hours: int = 72) -> None:
        if isinstance(window_days, bool) or not 1 <= window_days <= 90:
            raise CampaignError("window_days must be between 1 and 90")
        if isinstance(max_gap_hours, bool) or not 1 <= max_gap_hours <= 24 * 30:
            raise CampaignError("max_gap_hours must be between 1 and 720")
        self.window_seconds = window_days * 86400
        self.max_gap_seconds = max_gap_hours * 3600

    def correlate(self, findings: Sequence[DetectionFinding]) -> tuple[Campaign, ...]:
        candidates = sorted(
            (
                finding
                for finding in findings
                if finding.status == "open"
            ),
            key=lambda finding: (finding.window_start, finding.finding_id),
        )
        unique: dict[str, DetectionFinding] = {}
        for finding in candidates:
            unique.setdefault(finding.finding_id, finding)
        ordered = list(unique.values())
        assigned: set[str] = set()
        campaigns: list[Campaign] = []
        for seed in ordered:
            if seed.finding_id in assigned:
                continue
            group = [seed]
            assigned.add(seed.finding_id)
            changed = True
            while changed:
                changed = False
                first = _timestamp(group[0].window_start)
                last = max(_timestamp(item.window_end) for item in group)
                shared_entities = {entity for item in group for entity in item.entity_ids}
                for candidate in ordered:
                    if candidate.finding_id in assigned:
                        continue
                    if candidate.tenant_id != seed.tenant_id:
                        continue
                    if not shared_entities & set(candidate.entity_ids):
                        continue
                    if _timestamp(candidate.window_start) - last > self.max_gap_seconds:
                        continue
                    if _timestamp(candidate.window_end) - first > self.window_seconds:
                        continue
                    group.append(candidate)
                    assigned.add(candidate.finding_id)
                    changed = True
                    break
            if len(group) < 2:
                continue
            if len({finding.rule_id for finding in group}) < 2:
                continue
            campaigns.append(_build_campaign(group))
        return tuple(sorted(campaigns, key=lambda campaign: (campaign.first_seen, campaign.campaign_id)))


def _build_campaign(findings: Sequence[DetectionFinding]) -> Campaign:
    ordered = sorted(findings, key=lambda finding: (finding.window_start, finding.finding_id))
    tenant_id = ordered[0].tenant_id
    finding_ids = tuple(sorted(finding.finding_id for finding in ordered))
    entity_ids = tuple(sorted({entity for finding in ordered for entity in finding.entity_ids}))
    techniques = tuple(sorted({technique for finding in ordered for technique in finding.techniques}))
    tactics = tuple(sorted({tactic for finding in ordered for tactic in finding.tactics}))
    sources = tuple(sorted({source for finding in ordered for source in finding.data_sources}))
    event_ids = tuple(sorted({event_id for finding in ordered for event_id in finding.event_ids}))
    first_seen = min(finding.window_start for finding in ordered)
    last_seen = max(finding.window_end for finding in ordered)
    anchor = min(finding_ids)
    campaign_id = _digest(
        "campaign",
        {
            "tenant_id": tenant_id,
            "anchor_finding_id": anchor,
        },
    ).replace("sha256:", "campaign_", 1)
    primary_entity = entity_ids[0] if entity_ids else "shared entity"
    rule_ids = sorted({finding.rule_id for finding in ordered})
    confidence = round(sum(finding.confidence for finding in ordered) / len(ordered), 4)
    created_at = min(finding.created_at for finding in ordered)
    return Campaign(
        campaign_id=campaign_id,
        tenant_id=tenant_id,
        name=f"Long-running campaign involving {primary_entity}",
        summary=(
            f"{len(ordered)} findings across {len(rule_ids)} rules and "
            f"{len(techniques)} ATT&CK techniques."
        ),
        severity=_severity(ordered),
        finding_ids=finding_ids,
        entity_ids=entity_ids,
        techniques=techniques,
        tactics=tactics,
        data_sources=sources,
        evidence_event_ids=event_ids,
        first_seen=first_seen,
        last_seen=last_seen,
        confidence=confidence,
        created_at=created_at,
        updated_at=created_at,
    )


def _severity(findings: Sequence[DetectionFinding]) -> str:
    priorities = {finding.priority for finding in findings}
    if "P0" in priorities:
        return "critical"
    if "P1" in priorities:
        return "high"
    return "medium"


def validate_campaign_transition(from_status: str, to_status: str) -> None:
    if from_status not in _STATUSES or to_status not in _STATUSES:
        raise CampaignTransitionError("campaign status is invalid", code="transition_invalid")
    if to_status not in ALLOWED_CAMPAIGN_TRANSITIONS[from_status]:
        raise CampaignTransitionError(
            f"campaign transition {from_status} -> {to_status} is not allowed",
            code="transition_invalid",
        )


def _timestamp(value: str) -> float:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def _safe_id(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not _ID_RE.fullmatch(value):
        raise CampaignError(f"{field_name} is invalid")
    return value


def _safe_text(value: str, field_name: str, *, maximum: int) -> str:
    if not isinstance(value, str) or not value or len(value) > maximum:
        raise CampaignError(f"{field_name} must be a non-empty string up to {maximum} characters")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise CampaignError(f"{field_name} contains control characters")
    return value


def _digest(kind: str, value: object) -> str:
    encoded = json.dumps(
        {"kind": kind, "value": value},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return "sha256:" + hashlib.sha256(encoded.encode("utf-8")).hexdigest()


__all__ = [
    "ALLOWED_CAMPAIGN_TRANSITIONS",
    "Campaign",
    "CampaignCorrelator",
    "CampaignError",
    "CampaignTransition",
    "CampaignTransitionError",
    "validate_campaign_transition",
]
