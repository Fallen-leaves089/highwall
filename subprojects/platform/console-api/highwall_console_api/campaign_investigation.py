"""Read-only campaign investigation assembly over detection and entity stores."""

from __future__ import annotations

from collections import deque
from typing import Any

from .detection_repository import DetectionRepository
from .repositories.base import InvestigationRepository

_MAX_GRAPH_NODES = 201


def build_campaign_investigation(
    campaign_id: str,
    *,
    detection: DetectionRepository,
    repository: InvestigationRepository,
    tenant_ids: tuple[str, ...],
    neighbors_per_entity: int = 25,
) -> dict[str, Any] | None:
    if not 1 <= neighbors_per_entity <= 50:
        raise ValueError("neighbors_per_entity must be between 1 and 50")
    campaign_findings = _campaign_and_findings(campaign_id, detection=detection, tenant_ids=tenant_ids)
    if campaign_findings is None:
        return None
    campaign, tenant_id, findings = campaign_findings
    entity_ids = tuple(dict.fromkeys(str(item) for item in campaign.get("entity_ids", [])))
    entity_records = []
    missing_entity_ids: list[str] = []
    for entity_id in entity_ids:
        entity = repository.get_entity(entity_id, tenant_ids=(tenant_id,))
        if entity is None:
            missing_entity_ids.append(entity_id)
        else:
            entity_records.append(entity)

    nodes: dict[str, dict[str, Any]] = {}
    for entity in entity_records:
        nodes[entity.entity_id] = entity.model_dump(mode="json")
    edges: dict[tuple[str, str, str], dict[str, Any]] = {}
    for entity in entity_records:
        if len(nodes) >= _MAX_GRAPH_NODES:
            break
        neighbors = repository.neighbors(
            entity.entity_id,
            limit=neighbors_per_entity,
            tenant_ids=(tenant_id,),
        )
        for neighbor in neighbors:
            neighbor_id = neighbor.entity.entity_id
            if len(nodes) >= _MAX_GRAPH_NODES and neighbor_id not in nodes:
                break
            nodes.setdefault(neighbor_id, neighbor.entity.model_dump(mode="json"))
            if neighbor.direction == "inbound":
                source, destination = neighbor_id, entity.entity_id
            else:
                source, destination = entity.entity_id, neighbor_id
            key = (source, destination, neighbor.relation)
            edges.setdefault(
                key,
                {
                    "source": source,
                    "target": destination,
                    "relation": neighbor.relation,
                    "direction": neighbor.direction,
                    "confidence": neighbor.confidence,
                    "last_seen": neighbor.last_seen,
                },
            )

    related = []
    campaign_entities = set(entity_ids)
    for item in detection.list_campaigns(tenant_ids=tenant_ids, limit=500):
        if item.get("campaign_id") == campaign_id:
            continue
        shared = sorted(campaign_entities & {str(entity) for entity in item.get("entity_ids", [])})
        if not shared:
            continue
        related.append(
            {
                "campaign_id": item.get("campaign_id", ""),
                "name": item.get("name", ""),
                "severity": item.get("severity", ""),
                "status": item.get("status", ""),
                "last_seen": item.get("last_seen", ""),
                "shared_entity_ids": shared,
            }
        )
    related.sort(key=lambda item: (str(item["last_seen"]), str(item["campaign_id"])), reverse=True)

    evidence_event_ids = sorted(
        {
            str(event_id)
            for finding in findings
            for event_id in finding.get("event_ids", [])
        }
    )
    return {
        "campaign": campaign,
        "findings": findings,
        "entities": [item.model_dump(mode="json") for item in entity_records],
        "missing_entity_ids": missing_entity_ids,
        "related_campaigns": related[:50],
        "graph": {
            "nodes": sorted(nodes.values(), key=lambda item: str(item.get("entity_id", ""))),
            "edges": sorted(
                edges.values(),
                key=lambda item: (
                    str(item.get("source", "")),
                    str(item.get("target", "")),
                    str(item.get("relation", "")),
                ),
            ),
        },
        "summary": {
            "finding_count": len(findings),
            "entity_count": len(entity_records),
            "related_campaign_count": len(related),
            "graph_node_count": len(nodes),
            "graph_edge_count": len(edges),
            "evidence_event_count": len(evidence_event_ids),
        },
        "evidence_event_ids": evidence_event_ids,
    }


def build_campaign_timeline(
    campaign_id: str,
    *,
    detection: DetectionRepository,
    tenant_ids: tuple[str, ...],
) -> dict[str, Any] | None:
    campaign_findings = _campaign_and_findings(campaign_id, detection=detection, tenant_ids=tenant_ids)
    if campaign_findings is None:
        return None
    campaign, _, findings = campaign_findings
    events: dict[str, dict[str, Any]] = {}
    for finding in findings:
        finding_id = str(finding.get("finding_id", ""))
        for evidence in finding.get("evidence", []):
            if not isinstance(evidence, dict):
                continue
            event_id = str(evidence.get("event_id", ""))
            if not event_id:
                continue
            events.setdefault(
                event_id,
                {
                    "event_id": event_id,
                    "observed_at": str(evidence.get("observed_at", "")),
                    "source_id": str(evidence.get("source_id", "")),
                    "event_class": str(evidence.get("event_class", "")),
                    "finding_ids": [],
                    "rule_ids": [],
                    "techniques": [],
                    "tactics": [],
                },
            )
            item = events[event_id]
            item["finding_ids"].append(finding_id)
            item["rule_ids"].append(str(finding.get("rule_id", "")))
            item["techniques"].extend(str(value) for value in finding.get("techniques", []))
            item["tactics"].extend(str(value) for value in finding.get("tactics", []))
    ordered_events = sorted(
        (
            {
                **item,
                "finding_ids": sorted(set(item["finding_ids"])),
                "rule_ids": sorted(set(item["rule_ids"])),
                "techniques": sorted(set(item["techniques"])),
                "tactics": sorted(set(item["tactics"])),
            }
            for item in events.values()
        ),
        key=lambda item: (str(item["observed_at"]), str(item["event_id"])),
    )
    gaps = [
        _timestamp_seconds(str(right["observed_at"])) - _timestamp_seconds(str(left["observed_at"]))
        for left, right in zip(ordered_events, ordered_events[1:])
    ]
    return {
        "campaign": campaign,
        "timeline": ordered_events,
        "summary": {
            "finding_count": len(findings),
            "event_count": len(ordered_events),
            "duplicate_evidence_count": sum(
                max(0, len(item["finding_ids"]) - 1) for item in ordered_events
            ),
            "max_gap_seconds": max(gaps, default=0),
            "rule_count": len({str(finding.get("rule_id", "")) for finding in findings}),
        },
    }


def find_entity_path(
    *,
    source_entity_id: str,
    target_entity_id: str,
    repository: InvestigationRepository,
    tenant_ids: tuple[str, ...],
    max_depth: int = 3,
    neighbors_per_entity: int = 20,
    max_expansions: int = 100,
) -> dict[str, Any] | None:
    if not 1 <= max_depth <= 3:
        raise ValueError("max_depth must be between 1 and 3")
    if not 1 <= neighbors_per_entity <= 50:
        raise ValueError("neighbors_per_entity must be between 1 and 50")
    if not 1 <= max_expansions <= 200:
        raise ValueError("max_expansions must be between 1 and 200")
    source = repository.get_entity(source_entity_id, tenant_ids=tenant_ids)
    target = repository.get_entity(target_entity_id, tenant_ids=tenant_ids)
    if source is None or target is None:
        return None
    if source_entity_id == target_entity_id:
        return {
            "source": source.model_dump(mode="json"),
            "target": target.model_dump(mode="json"),
            "path": {
                "nodes": [source.model_dump(mode="json")],
                "edges": [],
                "length": 0,
            },
            "truncated": False,
            "expansions": 0,
        }
    queue: deque[tuple[str, list[dict[str, Any]], list[dict[str, Any]]]] = deque(
        [(source_entity_id, [source.model_dump(mode="json")], [])]
    )
    best_depth = {source_entity_id: 0}
    expansions = 0
    truncated = False
    while queue:
        current_id, path_nodes, path_edges = queue.popleft()
        current_depth = len(path_edges)
        if current_depth >= max_depth:
            continue
        if expansions >= max_expansions:
            truncated = True
            break
        expansions += 1
        for neighbor in repository.neighbors(
            current_id,
            limit=neighbors_per_entity,
            tenant_ids=tenant_ids,
        ):
            neighbor_id = neighbor.entity.entity_id
            next_depth = current_depth + 1
            if neighbor_id in best_depth and best_depth[neighbor_id] <= next_depth:
                continue
            best_depth[neighbor_id] = next_depth
            edge = {
                "source": current_id,
                "target": neighbor_id,
                "relation": neighbor.relation,
                "direction": neighbor.direction,
                "confidence": neighbor.confidence,
                "last_seen": neighbor.last_seen,
            }
            next_nodes = [*path_nodes, neighbor.entity.model_dump(mode="json")]
            next_edges = [*path_edges, edge]
            if neighbor_id == target_entity_id:
                return {
                    "source": source.model_dump(mode="json"),
                    "target": target.model_dump(mode="json"),
                    "path": {
                        "nodes": next_nodes,
                        "edges": next_edges,
                        "length": len(next_edges),
                    },
                    "truncated": False,
                    "expansions": expansions,
                }
            queue.append((neighbor_id, next_nodes, next_edges))
    return {
        "source": source.model_dump(mode="json"),
        "target": target.model_dump(mode="json"),
        "path": None,
        "truncated": truncated,
        "expansions": expansions,
    }


def compare_campaigns(
    left_campaign_id: str,
    right_campaign_id: str,
    *,
    detection: DetectionRepository,
    tenant_ids: tuple[str, ...],
) -> dict[str, Any] | None:
    if left_campaign_id == right_campaign_id:
        raise ValueError("campaign IDs must differ")
    left = detection.get_campaign(left_campaign_id, tenant_ids=tenant_ids)
    right = detection.get_campaign(right_campaign_id, tenant_ids=tenant_ids)
    if left is None or right is None:
        return None
    if left.get("tenant_id") != right.get("tenant_id"):
        return None
    left_entities = {str(item) for item in left.get("entity_ids", [])}
    right_entities = {str(item) for item in right.get("entity_ids", [])}
    left_techniques = {str(item) for item in left.get("techniques", [])}
    right_techniques = {str(item) for item in right.get("techniques", [])}
    left_findings = {str(item) for item in left.get("finding_ids", [])}
    right_findings = {str(item) for item in right.get("finding_ids", [])}
    shared_entities = sorted(left_entities & right_entities)
    shared_techniques = sorted(left_techniques & right_techniques)
    entity_union = left_entities | right_entities
    technique_union = left_techniques | right_techniques
    entity_similarity = len(shared_entities) / len(entity_union) if entity_union else 0.0
    technique_similarity = (
        len(shared_techniques) / len(technique_union) if technique_union else 0.0
    )
    left_start = _timestamp_seconds(str(left.get("first_seen", "")))
    left_end = _timestamp_seconds(str(left.get("last_seen", "")))
    right_start = _timestamp_seconds(str(right.get("first_seen", "")))
    right_end = _timestamp_seconds(str(right.get("last_seen", "")))
    overlap_seconds = max(0, min(left_end, right_end) - max(left_start, right_start))
    if overlap_seconds > 0:
        temporal_similarity = 1.0
        gap_seconds = 0
    else:
        gap_seconds = max(0, max(left_start, right_start) - min(left_end, right_end))
        temporal_similarity = 1 / (1 + gap_seconds / (7 * 86400))
    score = round(
        entity_similarity * 0.45
        + technique_similarity * 0.35
        + temporal_similarity * 0.20,
        4,
    )
    shared_findings = sorted(left_findings & right_findings)
    reasons = []
    if shared_entities:
        reasons.append("shared_entities")
    if shared_techniques:
        reasons.append("shared_techniques")
    if overlap_seconds > 0:
        reasons.append("overlapping_window")
    if shared_findings:
        reasons.append("shared_findings")
    if not reasons:
        reasons.append("no_shared_context")
    recommendation = (
        "likely_merge"
        if score >= 0.75 and (shared_entities or shared_findings)
        else "related"
        if score >= 0.35 and reasons != ["no_shared_context"]
        else "unrelated"
    )
    return {
        "left": _campaign_summary(left),
        "right": _campaign_summary(right),
        "shared_entity_ids": shared_entities,
        "left_only_entity_ids": sorted(left_entities - right_entities),
        "right_only_entity_ids": sorted(right_entities - left_entities),
        "shared_techniques": shared_techniques,
        "shared_finding_ids": shared_findings,
        "temporal": {
            "overlap_seconds": overlap_seconds,
            "gap_seconds": gap_seconds,
            "similarity": round(temporal_similarity, 4),
        },
        "scores": {
            "entity_similarity": round(entity_similarity, 4),
            "technique_similarity": round(technique_similarity, 4),
            "merge_score": score,
        },
        "recommendation": recommendation,
        "reasons": reasons,
    }


def _campaign_summary(campaign: dict[str, Any]) -> dict[str, Any]:
    return {
        "campaign_id": campaign.get("campaign_id", ""),
        "name": campaign.get("name", ""),
        "severity": campaign.get("severity", ""),
        "status": campaign.get("status", ""),
        "first_seen": campaign.get("first_seen", ""),
        "last_seen": campaign.get("last_seen", ""),
        "finding_count": len(campaign.get("finding_ids", [])),
        "entity_count": len(campaign.get("entity_ids", [])),
        "technique_count": len(campaign.get("techniques", [])),
    }


def _campaign_and_findings(
    campaign_id: str,
    *,
    detection: DetectionRepository,
    tenant_ids: tuple[str, ...],
) -> tuple[dict[str, Any], str, list[dict[str, Any]]] | None:
    campaign = detection.get_campaign(campaign_id, tenant_ids=tenant_ids)
    if campaign is None:
        return None
    tenant_id = str(campaign.get("tenant_id", ""))
    if tenant_id not in tenant_ids:
        return None
    finding_ids = tuple(str(item) for item in campaign.get("finding_ids", []))
    findings = detection.get_findings(finding_ids, tenant_ids=(tenant_id,))
    return campaign, tenant_id, findings


def _timestamp_seconds(value: str) -> int:
    from datetime import datetime

    return int(datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp())


__all__ = [
    "build_campaign_investigation",
    "build_campaign_timeline",
    "compare_campaigns",
    "find_entity_path",
]
