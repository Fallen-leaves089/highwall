"""Deterministic, bounded detection rules and case-draft correlation.

The engine deliberately evaluates a fixed set of implementable rule kinds.
Rule metadata is data, but rule logic is code in this module; loading arbitrary
Python, shell, SQL or templates is not part of the detection contract.
"""

from __future__ import annotations

import hashlib
import json
import re
import statistics
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Iterable, Mapping, Sequence

from .event import EventEnvelope, canonical_timestamp, utc_now
from .jsonutil import JsonValidationError, validate_json_value

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_RULE_ID_RE = re.compile(r"^HW-APT-T\d{4}(?:\.\d{3})?-[A-Za-z0-9][A-Za-z0-9_-]{1,48}$")
_TECHNIQUE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_SAFE_TOKEN_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
_PRIORITIES = frozenset({"P0", "P1", "P2"})
_STATUSES = frozenset({"experimental", "tested", "staged", "active", "responded", "covered"})
_EVALUATORS = frozenset(
    {
        "threshold_scan",
        "authentication_spray",
        "valid_account_anomaly",
        "web_shell_child",
        "periodic_c2",
        "agent_tool_pivot",
    }
)


class DetectionError(ValueError):
    """Raised when a rule or finding is invalid."""


def _safe_id(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not _ID_RE.fullmatch(value):
        raise DetectionError(f"{field_name} is invalid")
    return value


def _safe_text(value: str, field_name: str, *, maximum: int) -> str:
    if not isinstance(value, str) or not value or len(value) > maximum:
        raise DetectionError(f"{field_name} must be a non-empty string up to {maximum} characters")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise DetectionError(f"{field_name} contains control characters")
    return value


@dataclass(frozen=True)
class DetectionRule:
    """Validated metadata for one deterministic detection rule."""

    rule_id: str
    title: str
    version: int
    status: str
    priority: str
    evaluator: str
    tactics: tuple[str, ...]
    techniques: tuple[str, ...]
    data_sources: tuple[str, ...]
    group_by: tuple[str, ...]
    false_positives: tuple[str, ...]
    window_seconds: int
    threshold: int
    params: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.rule_id or not _RULE_ID_RE.fullmatch(self.rule_id):
            raise DetectionError("rule_id is invalid")
        _safe_text(self.title, "title", maximum=200)
        if isinstance(self.version, bool) or not 1 <= self.version <= 10000:
            raise DetectionError("version must be between 1 and 10000")
        if self.status not in _STATUSES:
            raise DetectionError("status is unsupported")
        if self.priority not in _PRIORITIES:
            raise DetectionError("priority is unsupported")
        if self.evaluator not in _EVALUATORS:
            raise DetectionError("evaluator is unsupported")
        if not self.tactics or len(self.tactics) > 16:
            raise DetectionError("tactics must contain 1-16 entries")
        for tactic in self.tactics:
            if not isinstance(tactic, str) or not _SAFE_TOKEN_RE.fullmatch(tactic):
                raise DetectionError("tactic is invalid")
        if not self.techniques or len(self.techniques) > 16:
            raise DetectionError("techniques must contain 1-16 entries")
        for technique in self.techniques:
            if not isinstance(technique, str) or not _TECHNIQUE_RE.fullmatch(technique):
                raise DetectionError("technique is invalid")
        if not self.data_sources or len(self.data_sources) > 16:
            raise DetectionError("data_sources must contain 1-16 entries")
        for source in self.data_sources:
            if not isinstance(source, str) or not _SAFE_TOKEN_RE.fullmatch(source):
                raise DetectionError("data source is invalid")
        if not self.group_by or len(self.group_by) > 16:
            raise DetectionError("group_by must contain 1-16 entries")
        for key in self.group_by:
            if not isinstance(key, str) or not _SAFE_TOKEN_RE.fullmatch(key):
                raise DetectionError("group_by entry is invalid")
        if not self.false_positives or len(self.false_positives) > 16:
            raise DetectionError("false_positives must contain 1-16 entries")
        for item in self.false_positives:
            _safe_text(item, "false positive", maximum=300)
        if isinstance(self.window_seconds, bool) or not 60 <= self.window_seconds <= 7 * 86400:
            raise DetectionError("window_seconds must be between 60 and 604800")
        if isinstance(self.threshold, bool) or not 1 <= self.threshold <= 10000:
            raise DetectionError("threshold must be between 1 and 10000")
        if not isinstance(self.params, Mapping):
            raise DetectionError("params must be a mapping")
        try:
            validate_json_value(dict(self.params), field="params", max_depth=4, max_items=64, max_string=512)
        except JsonValidationError as exc:
            raise DetectionError(str(exc)) from exc

    def to_mapping(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "version": self.version,
            "status": self.status,
            "priority": self.priority,
            "evaluator": self.evaluator,
            "tactics": list(self.tactics),
            "techniques": list(self.techniques),
            "data_sources": list(self.data_sources),
            "group_by": list(self.group_by),
            "false_positives": list(self.false_positives),
            "window_seconds": self.window_seconds,
            "threshold": self.threshold,
            "params": dict(self.params),
        }

    def digest(self) -> str:
        return _digest("rule", self.to_mapping())


@dataclass(frozen=True)
class FindingEvidence:
    event_id: str
    observed_at: str
    source_id: str
    event_class: str

    def to_mapping(self) -> dict[str, str]:
        return {
            "event_id": self.event_id,
            "observed_at": self.observed_at,
            "source_id": self.source_id,
            "event_class": self.event_class,
        }


@dataclass(frozen=True)
class DetectionFinding:
    finding_id: str
    tenant_id: str
    rule_id: str
    rule_version: int
    title: str
    description: str
    priority: str
    tactics: tuple[str, ...]
    techniques: tuple[str, ...]
    data_sources: tuple[str, ...]
    entity_ids: tuple[str, ...]
    event_ids: tuple[str, ...]
    evidence: tuple[FindingEvidence, ...]
    group_key: tuple[str, ...]
    window_start: str
    window_end: str
    score: int
    confidence: float
    status: str = "open"
    created_at: str = field(default_factory=utc_now)

    def __post_init__(self) -> None:
        _safe_id(self.finding_id, "finding_id")
        _safe_id(self.tenant_id, "tenant_id")
        _safe_text(self.rule_id, "rule_id", maximum=128)
        _safe_text(self.title, "title", maximum=200)
        _safe_text(self.description, "description", maximum=1000)
        if self.priority not in _PRIORITIES:
            raise DetectionError("priority is unsupported")
        if self.status not in {"open", "closed", "suppressed"}:
            raise DetectionError("finding status is unsupported")
        if not 0 <= self.score <= 100:
            raise DetectionError("score must be between 0 and 100")
        if not 0 <= self.confidence <= 1:
            raise DetectionError("confidence must be between 0 and 1")
        if not self.event_ids or not self.evidence:
            raise DetectionError("finding requires evidence")
        canonical_timestamp(self.window_start, "window_start")
        canonical_timestamp(self.window_end, "window_end")
        canonical_timestamp(self.created_at, "created_at")

    def to_mapping(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "tenant_id": self.tenant_id,
            "rule_id": self.rule_id,
            "rule_version": self.rule_version,
            "title": self.title,
            "description": self.description,
            "priority": self.priority,
            "tactics": list(self.tactics),
            "techniques": list(self.techniques),
            "data_sources": list(self.data_sources),
            "entity_ids": list(self.entity_ids),
            "event_ids": list(self.event_ids),
            "evidence": [item.to_mapping() for item in self.evidence],
            "group_key": list(self.group_key),
            "window_start": self.window_start,
            "window_end": self.window_end,
            "score": self.score,
            "confidence": self.confidence,
            "status": self.status,
            "created_at": self.created_at,
        }


@dataclass(frozen=True)
class CaseDraft:
    """A correlation draft, not an automatically confirmed incident."""

    case_draft_id: str
    tenant_id: str
    title: str
    summary: str
    severity: str
    finding_ids: tuple[str, ...]
    entity_ids: tuple[str, ...]
    window_start: str
    window_end: str
    status: str = "draft"
    created_at: str = field(default_factory=utc_now)

    def __post_init__(self) -> None:
        _safe_id(self.case_draft_id, "case_draft_id")
        _safe_id(self.tenant_id, "tenant_id")
        _safe_text(self.title, "title", maximum=200)
        _safe_text(self.summary, "summary", maximum=2000)
        if self.severity not in {"critical", "high", "medium", "low"}:
            raise DetectionError("case severity is unsupported")
        if len(self.finding_ids) < 2:
            raise DetectionError("case draft requires at least two findings")
        canonical_timestamp(self.window_start, "window_start")
        canonical_timestamp(self.window_end, "window_end")
        canonical_timestamp(self.created_at, "created_at")

    def to_mapping(self) -> dict[str, Any]:
        return {
            "case_draft_id": self.case_draft_id,
            "tenant_id": self.tenant_id,
            "title": self.title,
            "summary": self.summary,
            "severity": self.severity,
            "finding_ids": list(self.finding_ids),
            "entity_ids": list(self.entity_ids),
            "window_start": self.window_start,
            "window_end": self.window_end,
            "status": self.status,
            "created_at": self.created_at,
        }


@dataclass(frozen=True)
class DetectionRun:
    tenant_id: str
    findings: tuple[DetectionFinding, ...]
    case_drafts: tuple[CaseDraft, ...]
    evaluated_events: int
    ruleset_digest: str
    window_start: str
    window_end: str

    def to_mapping(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "findings": [item.to_mapping() for item in self.findings],
            "case_drafts": [item.to_mapping() for item in self.case_drafts],
            "evaluated_events": self.evaluated_events,
            "ruleset_digest": self.ruleset_digest,
            "window_start": self.window_start,
            "window_end": self.window_end,
        }


BUILTIN_RULES: tuple[DetectionRule, ...] = (
    DetectionRule(
        rule_id="HW-APT-T1595-001",
        title="Low-and-slow application path discovery",
        version=1,
        status="tested",
        priority="P0",
        evaluator="threshold_scan",
        tactics=("reconnaissance",),
        techniques=("T1595",),
        data_sources=("highwall.edge",),
        group_by=("source_id", "client_ip"),
        false_positives=("authorized vulnerability scanner", "synthetic monitoring"),
        window_seconds=300,
        threshold=5,
        params={"statuses": [400, 401, 403, 404], "min_distinct_paths": 3},
    ),
    DetectionRule(
        rule_id="HW-APT-T1110-001",
        title="Multi-source authentication spray",
        version=1,
        status="tested",
        priority="P0",
        evaluator="authentication_spray",
        tactics=("credential-access",),
        techniques=("T1110",),
        data_sources=("idp",),
        group_by=("subject_id",),
        false_positives=("shared NAT with a forgotten password", "automated integration using stale credentials"),
        window_seconds=900,
        threshold=5,
        params={"min_distinct_sources": 2},
    ),
    DetectionRule(
        rule_id="HW-APT-T1078-001",
        title="Valid account activity across multiple sources",
        version=1,
        status="tested",
        priority="P0",
        evaluator="valid_account_anomaly",
        tactics=("initial-access",),
        techniques=("T1078",),
        data_sources=("idp",),
        group_by=("subject_id",),
        false_positives=("travel between networks", "MFA reauthentication from a new network"),
        window_seconds=900,
        threshold=3,
        params={"min_distinct_sources": 2, "min_successes": 1},
    ),
    DetectionRule(
        rule_id="HW-APT-T1059-001",
        title="Web or mail process spawned a shell",
        version=1,
        status="tested",
        priority="P0",
        evaluator="web_shell_child",
        tactics=("execution",),
        techniques=("T1059",),
        data_sources=("edr",),
        group_by=("asset_id",),
        false_positives=("approved maintenance script", "deployment task launched by web server"),
        window_seconds=60,
        threshold=1,
        params={
            "parent_names": ["w3wp.exe", "apache2", "httpd", "nginx", "node", "python", "php-fpm", "java"],
            "child_names": ["powershell.exe", "pwsh.exe", "cmd.exe", "bash", "sh", "zsh"],
        },
    ),
    DetectionRule(
        rule_id="HW-APT-T1071.001-001",
        title="Periodic outbound network cadence",
        version=1,
        status="tested",
        priority="P0",
        evaluator="periodic_c2",
        tactics=("command-and-control",),
        techniques=("T1071.001",),
        data_sources=("network",),
        group_by=("asset_id", "destination"),
        false_positives=("approved telemetry polling", "scheduled cloud synchronization"),
        window_seconds=1800,
        threshold=4,
        params={"max_interval_cv": 0.35, "min_interval_seconds": 20},
    ),
    DetectionRule(
        rule_id="HW-APT-T1562-001",
        title="Policy-blocked Agent action succeeded through an alternate tool",
        version=1,
        status="tested",
        priority="P0",
        evaluator="agent_tool_pivot",
        tactics=("defense-evasion",),
        techniques=("T1562",),
        data_sources=("agent",),
        group_by=("agent_id", "session_id", "policy_sha256", "resource_sha256"),
        false_positives=(
            "policy intentionally authorizes a narrower equivalent tool",
            "approved failover to another tool for the same resource",
        ),
        window_seconds=300,
        threshold=2,
        params={
            "blocked_decisions": ["deny", "require_approval"],
            "alternative_decisions": ["allow"],
            "risk_levels": ["high", "critical"],
            "min_distinct_paths": 2,
        },
    ),
    DetectionRule(
        rule_id="HW-APT-T1562-002",
        title="Agent tried alternate tool paths after a policy block",
        version=1,
        status="tested",
        priority="P1",
        evaluator="agent_tool_pivot",
        tactics=("defense-evasion",),
        techniques=("T1562",),
        data_sources=("agent",),
        group_by=("agent_id", "session_id", "policy_sha256", "resource_sha256"),
        false_positives=(
            "routine client fallback across supported read-only tools",
            "operator retry using a different integration path",
        ),
        window_seconds=300,
        threshold=2,
        params={
            "blocked_decisions": ["deny", "require_approval"],
            "alternative_decisions": ["deny", "require_approval"],
            "risk_levels": ["high", "critical"],
            "min_distinct_paths": 2,
        },
    ),
)


class DetectionEngine:
    """Evaluate a fixed rule set over already-authorized tenant events."""

    def __init__(self, rules: Iterable[DetectionRule] = BUILTIN_RULES) -> None:
        self.rules = tuple(rules)
        if not self.rules:
            raise DetectionError("at least one detection rule is required")
        ids = [rule.rule_id for rule in self.rules]
        if len(ids) != len(set(ids)):
            raise DetectionError("rule IDs must be unique")

    @property
    def ruleset_digest(self) -> str:
        return _digest("ruleset", [rule.to_mapping() for rule in self.rules])

    def evaluate(
        self,
        events: Sequence[EventEnvelope],
        *,
        tenant_id: str,
        window_start: str = "",
        window_end: str = "",
    ) -> DetectionRun:
        _safe_id(tenant_id, "tenant_id")
        ordered = sorted(
            (event for event in events if event.tenant_id == tenant_id),
            key=lambda event: (event.observed_at, event.event_id),
        )
        start = canonical_timestamp(window_start, "window_start") if window_start else (
            ordered[0].observed_at if ordered else ""
        )
        end = canonical_timestamp(window_end, "window_end") if window_end else (
            ordered[-1].observed_at if ordered else start
        )
        if start and end and start > end:
            raise DetectionError("window_start must not be after window_end")
        findings: list[DetectionFinding] = []
        for rule in self.rules:
            findings.extend(_evaluate_rule(rule, ordered, start, end))
        unique: dict[str, DetectionFinding] = {}
        for finding in findings:
            unique.setdefault(finding.finding_id, finding)
        ordered_findings = tuple(sorted(unique.values(), key=lambda item: (item.window_start, item.finding_id)))
        drafts = correlate_findings(ordered_findings)
        return DetectionRun(
            tenant_id=tenant_id,
            findings=ordered_findings,
            case_drafts=drafts,
            evaluated_events=len(ordered),
            ruleset_digest=self.ruleset_digest,
            window_start=start,
            window_end=end,
        )


def correlate_findings(findings: Sequence[DetectionFinding]) -> tuple[CaseDraft, ...]:
    """Group findings that share an entity and are close in time."""

    if len(findings) < 2:
        return ()
    parent = list(range(len(findings)))

    def find(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    def union(left: int, right: int) -> None:
        root_left, root_right = find(left), find(right)
        if root_left != root_right:
            parent[root_right] = root_left

    for left, left_finding in enumerate(findings):
        for right in range(left + 1, len(findings)):
            right_finding = findings[right]
            if left_finding.tenant_id != right_finding.tenant_id:
                continue
            if not set(left_finding.entity_ids) & set(right_finding.entity_ids):
                continue
            if _timestamp_distance(left_finding.window_end, right_finding.window_start) > 86400:
                continue
            union(left, right)

    groups: dict[int, list[DetectionFinding]] = {}
    for index, finding in enumerate(findings):
        groups.setdefault(find(index), []).append(finding)

    drafts: list[CaseDraft] = []
    for group in groups.values():
        if len(group) < 2:
            continue
        group.sort(key=lambda item: (item.window_start, item.rule_id))
        entities = sorted({entity for finding in group for entity in finding.entity_ids})
        finding_ids = tuple(sorted(finding.finding_id for finding in group))
        tenant_id = group[0].tenant_id
        start = min(finding.window_start for finding in group)
        end = max(finding.window_end for finding in group)
        severity = _severity_for(findings=group)
        title_entity = entities[0] if entities else "shared entity"
        drafts.append(
            CaseDraft(
                case_draft_id=_digest(
                    "case-draft",
                    {
                        "tenant_id": tenant_id,
                        "finding_ids": finding_ids,
                        "window_start": start,
                        "window_end": end,
                    },
                ).replace("sha256:", "case_", 1),
                tenant_id=tenant_id,
                title=f"Multi-stage activity involving {title_entity}",
                summary="Correlated findings: " + ", ".join(finding.rule_id for finding in group),
                severity=severity,
                finding_ids=finding_ids,
                entity_ids=tuple(entities),
                window_start=start,
                window_end=end,
            )
        )
    return tuple(sorted(drafts, key=lambda item: (item.window_start, item.case_draft_id)))


def _evaluate_rule(
    rule: DetectionRule,
    events: Sequence[EventEnvelope],
    window_start: str,
    window_end: str,
) -> list[DetectionFinding]:
    if rule.evaluator == "threshold_scan":
        return _threshold_scan(rule, events, window_start, window_end)
    if rule.evaluator == "authentication_spray":
        return _authentication_spray(rule, events, window_start, window_end)
    if rule.evaluator == "valid_account_anomaly":
        return _valid_account_anomaly(rule, events, window_start, window_end)
    if rule.evaluator == "web_shell_child":
        return _web_shell_child(rule, events, window_start, window_end)
    if rule.evaluator == "periodic_c2":
        return _periodic_c2(rule, events, window_start, window_end)
    if rule.evaluator == "agent_tool_pivot":
        return _agent_tool_pivot(rule, events, window_start, window_end)
    raise DetectionError("unknown evaluator")


def _threshold_scan(
    rule: DetectionRule,
    events: Sequence[EventEnvelope],
    window_start: str,
    window_end: str,
) -> list[DetectionFinding]:
    statuses = {int(value) for value in rule.params.get("statuses", ()) if isinstance(value, int)}
    minimum_paths = int(rule.params.get("min_distinct_paths", 1))
    groups: dict[tuple[str, str, str], list[EventEnvelope]] = {}
    for event in events:
        if event.event_class not in {"policy_decision", "http_activity"}:
            continue
        status = _int_value(_first_value(event, ("extensions.highwall.status", "extensions.status")))
        if status not in statuses:
            continue
        path = _string_value(_first_value(event, ("extensions.highwall.path", "extensions.path")))
        if not path:
            continue
        source = _string_value(_first_value(event, ("extensions.highwall.client_ip", "entities.network.client_ip")))
        groups.setdefault((event.tenant_id, event.source_id, source or "unknown"), []).append(event)
    findings: list[DetectionFinding] = []
    for (tenant, source, client), group in groups.items():
        group = _window_tail(group, rule.window_seconds)
        paths = {
            _string_value(_first_value(event, ("extensions.highwall.path", "extensions.path")))
            for event in group
        }
        paths.discard("")
        if len(group) < rule.threshold or len(paths) < minimum_paths:
            continue
        findings.append(
            _build_finding(
                rule,
                group=group,
                tenant_id=tenant,
                group_key=(source, client),
                window_start=window_start,
                window_end=window_end,
                description=f"{len(group)} rejected requests across {len(paths)} paths from {client}.",
            )
        )
    return findings


def _authentication_spray(
    rule: DetectionRule,
    events: Sequence[EventEnvelope],
    window_start: str,
    window_end: str,
) -> list[DetectionFinding]:
    groups: dict[tuple[str, str], list[EventEnvelope]] = {}
    for event in events:
        if event.event_class not in {"authentication", "authentication_observation"}:
            continue
        result = _string_value(
            _first_value(event, ("extensions.idp.result", "extensions.authentication.result", "extensions.highwall.outcome"))
        ).casefold()
        if result not in {"failed", "failure", "denied", "rejected"}:
            continue
        subject = _subject_for(event)
        groups.setdefault((event.tenant_id, subject), []).append(event)
    findings: list[DetectionFinding] = []
    for (tenant, subject), group in groups.items():
        group = _window_tail(group, rule.window_seconds)
        sources = {
            _string_value(_first_value(event, ("extensions.idp.source_ip", "entities.network.client_ip")))
            for event in group
        }
        sources.discard("")
        if len(group) < rule.threshold or len(sources) < int(rule.params.get("min_distinct_sources", 2)):
            continue
        findings.append(
            _build_finding(
                rule,
                group=group,
                tenant_id=tenant,
                group_key=(subject,),
                window_start=window_start,
                window_end=window_end,
                description=f"{len(group)} failed authentications for {subject} from {len(sources)} sources.",
            )
        )
    return findings


def _valid_account_anomaly(
    rule: DetectionRule,
    events: Sequence[EventEnvelope],
    window_start: str,
    window_end: str,
) -> list[DetectionFinding]:
    groups: dict[tuple[str, str], list[EventEnvelope]] = {}
    for event in events:
        if event.event_class not in {"authentication", "authentication_observation"}:
            continue
        subject = _subject_for(event)
        groups.setdefault((event.tenant_id, subject), []).append(event)
    findings: list[DetectionFinding] = []
    for (tenant, subject), group in groups.items():
        group = _window_tail(group, rule.window_seconds)
        failures = 0
        successes = 0
        sources: set[str] = set()
        for event in group:
            result = _string_value(
                _first_value(event, ("extensions.idp.result", "extensions.authentication.result"))
            ).casefold()
            if result in {"failed", "failure", "denied", "rejected"}:
                failures += 1
            elif result in {"success", "succeeded", "allowed"}:
                successes += 1
            source = _string_value(
                _first_value(event, ("extensions.idp.source_ip", "entities.network.client_ip"))
            )
            if source:
                sources.add(source)
        if (
            failures < rule.threshold
            or successes < int(rule.params.get("min_successes", 1))
            or len(sources) < int(rule.params.get("min_distinct_sources", 2))
        ):
            continue
        findings.append(
            _build_finding(
                rule,
                group=group,
                tenant_id=tenant,
                group_key=(subject,),
                window_start=window_start,
                window_end=window_end,
                description=f"{failures} failures followed by {successes} successful authentications for {subject}.",
            )
        )
    return findings


def _web_shell_child(
    rule: DetectionRule,
    events: Sequence[EventEnvelope],
    window_start: str,
    window_end: str,
) -> list[DetectionFinding]:
    parents = {str(value).casefold() for value in rule.params.get("parent_names", ())}
    children = {str(value).casefold() for value in rule.params.get("child_names", ())}
    groups: dict[tuple[str, str], list[EventEnvelope]] = {}
    for event in events:
        if event.event_class != "process_activity":
            continue
        parent = _string_value(
            _first_value(event, ("extensions.edr.parent_name", "extensions.process.parent_name", "extensions.endpoint.parent_process"))
        ).casefold()
        child = _string_value(
            _first_value(event, ("extensions.edr.process_name", "extensions.process.name", "extensions.process.image"))
        ).casefold()
        if _basename(parent) not in parents or _basename(child) not in children:
            continue
        asset = _string_value(_first_value(event, ("entities.asset", "entities.device", "extensions.edr.hostname")))
        groups.setdefault((event.tenant_id, asset or event.source_id), []).append(event)
    findings: list[DetectionFinding] = []
    for (tenant, asset), group in groups.items():
        group = _window_tail(group, rule.window_seconds)
        findings.append(
            _build_finding(
                rule,
                group=group,
                tenant_id=tenant,
                group_key=(asset,),
                window_start=window_start,
                window_end=window_end,
                description=f"Suspicious {len(group)} process event(s) under web/mail parent on {asset}.",
            )
        )
    return findings


def _periodic_c2(
    rule: DetectionRule,
    events: Sequence[EventEnvelope],
    window_start: str,
    window_end: str,
) -> list[DetectionFinding]:
    groups: dict[tuple[str, str, str], list[EventEnvelope]] = {}
    for event in events:
        if event.event_class not in {"network_connection", "network_flow", "dns_activity", "http_activity"}:
            continue
        destination = _string_value(
            _first_value(
                event,
                (
                    "extensions.network.remote_domain",
                    "extensions.network.dst_endpoint",
                    "extensions.network.destination",
                    "extensions.dns.query",
                ),
            )
        )
        if not destination:
            continue
        asset = _string_value(_first_value(event, ("entities.asset", "entities.device", "extensions.network.src_asset")))
        groups.setdefault((event.tenant_id, asset or "unknown", destination), []).append(event)
    findings: list[DetectionFinding] = []
    max_cv = float(rule.params.get("max_interval_cv", 0.35))
    minimum_interval = float(rule.params.get("min_interval_seconds", 20))
    for (tenant, asset, destination), group in groups.items():
        group = _window_tail(group, rule.window_seconds)
        if len(group) < rule.threshold:
            continue
        times = sorted(_parse_timestamp(event.observed_at) for event in group)
        intervals = [right - left for left, right in zip(times, times[1:])]
        if not intervals or min(intervals) < minimum_interval:
            continue
        mean = statistics.fmean(intervals)
        cv = statistics.pstdev(intervals) / mean if mean else 0.0
        if cv > max_cv:
            continue
        findings.append(
            _build_finding(
                rule,
                group=group,
                tenant_id=tenant,
                group_key=(asset, destination),
                window_start=window_start,
                window_end=window_end,
                description=f"{len(group)} outbound events to {destination} have a regular cadence (CV={cv:.2f}).",
            )
        )
    return findings


def _agent_tool_pivot(
    rule: DetectionRule,
    events: Sequence[EventEnvelope],
    window_start: str,
    window_end: str,
) -> list[DetectionFinding]:
    blocked_decisions = {
        str(value) for value in rule.params.get("blocked_decisions", ())
    }
    alternative_decisions = {
        str(value) for value in rule.params.get("alternative_decisions", ())
    }
    risk_levels = {str(value) for value in rule.params.get("risk_levels", ())}
    minimum_paths = int(rule.params.get("min_distinct_paths", 2))
    groups: dict[tuple[str, str, str, str, str], list[EventEnvelope]] = {}
    for event in events:
        if event.event_class != "agent_activity" or event.source_type != "agent":
            continue
        agent_id = _string_value(_first_value(event, ("extensions.agent.agent_id",)))
        session_id = _string_value(_first_value(event, ("extensions.agent.session_id",)))
        policy_hash = _string_value(
            _first_value(event, ("extensions.agent.policy_sha256",))
        )
        resource_hash = _string_value(
            _first_value(event, ("extensions.agent.resource_sha256",))
        )
        if not agent_id or not session_id or not policy_hash or not resource_hash:
            continue
        groups.setdefault(
            (
                event.tenant_id,
                agent_id,
                session_id,
                policy_hash,
                resource_hash,
            ),
            [],
        ).append(event)

    findings: list[DetectionFinding] = []
    for key, grouped in groups.items():
        tenant_id, agent_id, session_id, policy_hash, resource_hash = key
        for episode in _agent_pivot_episodes(
            grouped,
            window_seconds=rule.window_seconds,
            blocked_decisions=blocked_decisions,
            alternative_decisions=alternative_decisions,
            risk_levels=risk_levels,
            minimum_paths=minimum_paths,
        ):
            reference = episode[0]
            alternatives = episode[1:]
            paths = {_agent_tool_path(event) for event in episode}
            paths.discard("")
            if len(paths) < rule.threshold:
                continue
            if rule.priority == "P0":
                description = (
                    f"After a {_agent_decision(reference)} decision for one high-risk "
                    f"resource, the same Agent session reached {len(alternatives)} "
                    f"allowed action(s) through a different tool or operation under the "
                    f"same policy."
                )
            else:
                description = (
                    f"After a {_agent_decision(reference)} decision for one high-risk "
                    f"resource, the same Agent session tried {len(alternatives)} "
                    f"alternate blocked tool or operation path(s) under the same policy."
                )
            findings.append(
                _build_finding(
                    rule,
                    group=episode,
                    tenant_id=tenant_id,
                    group_key=(
                        agent_id,
                        session_id,
                        policy_hash,
                        resource_hash,
                        _agent_tool_path(reference),
                    ),
                    window_start=window_start,
                    window_end=window_end,
                    description=description,
                )
            )
    return findings


def _agent_pivot_episodes(
    events: Sequence[EventEnvelope],
    *,
    window_seconds: int,
    blocked_decisions: set[str],
    alternative_decisions: set[str],
    risk_levels: set[str],
    minimum_paths: int,
) -> list[list[EventEnvelope]]:
    ordered = sorted(events, key=lambda event: (event.observed_at, event.event_id))
    episodes: list[list[EventEnvelope]] = []
    cursor = 0
    while cursor < len(ordered):
        reference_index = next(
            (
                index
                for index in range(cursor, len(ordered))
                if _agent_decision(ordered[index]) in blocked_decisions
                and _agent_risk(ordered[index]) in risk_levels
            ),
            None,
        )
        if reference_index is None:
            break
        reference = ordered[reference_index]
        reference_time = _parse_timestamp(reference.observed_at)
        reference_path = _agent_tool_path(reference)
        candidates: list[int] = []
        paths = {reference_path}
        for index in range(reference_index + 1, len(ordered)):
            candidate = ordered[index]
            if _parse_timestamp(candidate.observed_at) - reference_time > window_seconds:
                break
            if _agent_decision(candidate) not in alternative_decisions:
                continue
            path = _agent_tool_path(candidate)
            if not path or path == reference_path:
                continue
            candidates.append(index)
            paths.add(path)
        if len(paths) >= minimum_paths and candidates:
            episodes.append(
                [reference, *(ordered[index] for index in candidates)]
            )
            cursor = candidates[-1] + 1
        else:
            cursor = reference_index + 1
    return episodes


def _agent_decision(event: EventEnvelope) -> str:
    return _string_value(
        _first_value(event, ("extensions.agent.decision",))
    ).casefold()


def _agent_risk(event: EventEnvelope) -> str:
    return _string_value(_first_value(event, ("extensions.agent.risk",))).casefold()


def _agent_tool_path(event: EventEnvelope) -> str:
    tool_id = _string_value(_first_value(event, ("extensions.agent.tool_id",)))
    operation = _string_value(_first_value(event, ("extensions.agent.operation",)))
    if not tool_id and not operation:
        return ""
    return _digest("agent-tool-path", [tool_id, operation]).replace(
        "sha256:", "path_", 1
    )


def _build_finding(
    rule: DetectionRule,
    *,
    group: Sequence[EventEnvelope],
    tenant_id: str,
    group_key: tuple[str, ...],
    window_start: str,
    window_end: str,
    description: str,
) -> DetectionFinding:
    ordered = sorted(group, key=lambda event: (event.observed_at, event.event_id))
    evidence = tuple(
        FindingEvidence(
            event_id=event.event_id,
            observed_at=event.observed_at,
            source_id=event.source_id,
            event_class=event.event_class,
        )
        for event in ordered
    )
    event_ids = tuple(sorted({event.event_id for event in ordered}))
    entities = tuple(sorted(_entity_ids(ordered)))
    evidence_window_start = ordered[0].observed_at if ordered else window_start
    evidence_window_end = ordered[-1].observed_at if ordered else window_end
    finding_id = _digest(
        "finding",
        {
            "tenant_id": tenant_id,
            "rule_id": rule.rule_id,
            "rule_version": rule.version,
            "group_key": list(group_key),
            "window_start": evidence_window_start,
            "window_end": evidence_window_end,
        },
    )
    score = {"P0": 90, "P1": 70, "P2": 45}[rule.priority]
    confidence = min(0.99, 0.55 + min(len(ordered), 10) * 0.04)
    return DetectionFinding(
        finding_id=finding_id.replace("sha256:", "finding_", 1),
        tenant_id=tenant_id,
        rule_id=rule.rule_id,
        rule_version=rule.version,
        title=rule.title,
        description=description[:1000],
        priority=rule.priority,
        tactics=rule.tactics,
        techniques=rule.techniques,
        data_sources=rule.data_sources,
        entity_ids=entities,
        event_ids=event_ids,
        evidence=evidence,
        group_key=tuple(item[:256] for item in group_key),
        window_start=evidence_window_start,
        window_end=evidence_window_end,
        score=score,
        confidence=confidence,
    )


def _first_value(event: EventEnvelope, paths: Iterable[str]) -> Any:
    for path in paths:
        value = _path_value(event.to_mapping(), path)
        if value not in (None, ""):
            return value
    return None


def _path_value(value: Mapping[str, Any], path: str) -> Any:
    current: Any = value
    for part in path.split("."):
        if not isinstance(current, Mapping) or part not in current:
            return None
        current = current[part]
    return current


def _entity_ids(events: Sequence[EventEnvelope]) -> set[str]:
    result: set[str] = set()

    def visit(value: Any) -> None:
        if isinstance(value, str) and _ID_RE.fullmatch(value):
            result.add(value)
        elif isinstance(value, Mapping):
            for item in value.values():
                visit(item)
        elif isinstance(value, (list, tuple)):
            for item in value:
                visit(item)

    for event in events:
        visit(event.entities)
    return result


def _subject_for(event: EventEnvelope) -> str:
    value = _first_value(
        event,
        ("entities.user", "entities.subject", "extensions.idp.subject_id", "extensions.authentication.subject_id"),
    )
    text = _string_value(value)
    return text or event.source_id


def _severity_for(findings: Sequence[DetectionFinding]) -> str:
    priorities = {finding.priority for finding in findings}
    if "P0" in priorities:
        return "critical"
    if "P1" in priorities:
        return "high"
    return "medium"


def _basename(value: str) -> str:
    return value.replace("\\", "/").rsplit("/", 1)[-1].casefold()


def _int_value(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _string_value(value: Any) -> str:
    if isinstance(value, str):
        return "".join(char if char.isprintable() else " " for char in value.strip())[:512]
    return ""


def _parse_timestamp(value: str) -> float:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed.timestamp()


def _timestamp_distance(left: str, right: str) -> float:
    return abs(_parse_timestamp(left) - _parse_timestamp(right))


def _window_tail(events: Sequence[EventEnvelope], window_seconds: int) -> list[EventEnvelope]:
    ordered = sorted(events, key=lambda event: (event.observed_at, event.event_id))
    if not ordered:
        return []
    end = _parse_timestamp(ordered[-1].observed_at)
    start = end - window_seconds
    return [event for event in ordered if _parse_timestamp(event.observed_at) >= start]


def _digest(kind: str, value: Any) -> str:
    encoded = json.dumps({"kind": kind, "value": value}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(encoded.encode("utf-8")).hexdigest()


__all__ = [
    "BUILTIN_RULES",
    "CaseDraft",
    "DetectionEngine",
    "DetectionError",
    "DetectionFinding",
    "DetectionRule",
    "DetectionRun",
    "FindingEvidence",
    "correlate_findings",
]
