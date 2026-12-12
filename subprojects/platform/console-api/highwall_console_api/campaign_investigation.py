"""Read-only campaign investigation assembly over detection and entity stores."""

from __future__ import annotations

from typing import Any

from .detection_repository import DetectionRepository
from .repositories.base import WorkbenchRepository

_MAX_GRAPH_NODES = 201


def build_campaign_investigation(
    campaign_id: str,
    *,
    detection: DetectionRepository,
    repository: WorkbenchRepository,
    tenant_ids: tuple[str, ...],
    neighbors_per_entity: int = 25,
) -> dict[str, Any] | None:
    if not 1 <= neighbors_per_entity <= 50:
        raise ValueError("neighbors_per_entity must be between 1 and 50")
    campaign = detection.get_campaign(campaign_id, tenant_ids=tenant_ids)
    if campaign is None:
        return None
    tenant_id = str(campaign.get("tenant_id", ""))
    if tenant_id not in tenant_ids:
        return None

    finding_ids = tuple(str(item) for item in campaign.get("finding_ids", []))
    findings = detection.get_findings(finding_ids, tenant_ids=(tenant_id,))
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


__all__ = ["build_campaign_investigation"]
