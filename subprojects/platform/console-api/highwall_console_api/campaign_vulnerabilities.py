"""Campaign asset vulnerability context."""

from __future__ import annotations

from typing import Any

from .detection_repository import DetectionRepository
from .repositories.base import InvestigationRepository
from .vulnerability_repository import VulnerabilityRepository


def build_campaign_vulnerability_context(
    campaign_id: str,
    *,
    detection: DetectionRepository,
    vulnerabilities: VulnerabilityRepository,
    repository: InvestigationRepository,
    tenant_ids: tuple[str, ...],
    include_closed: bool = False,
) -> dict[str, Any] | None:
    campaign = detection.get_campaign(campaign_id, tenant_ids=tenant_ids)
    if campaign is None:
        return None
    tenant_id = str(campaign.get("tenant_id", ""))
    if tenant_id not in tenant_ids:
        return None
    asset_ids: list[str] = []
    missing_entity_ids: list[str] = []
    for entity_id in (str(item) for item in campaign.get("entity_ids", [])):
        entity = repository.get_entity(entity_id, tenant_ids=(tenant_id,))
        if entity is None:
            missing_entity_ids.append(entity_id)
            continue
        if entity.entity_type in {"asset", "device"}:
            asset_ids.append(entity.entity_id)
    records = vulnerabilities.list_for_assets(
        tenant_ids=(tenant_id,),
        asset_ids=tuple(dict.fromkeys(asset_ids)),
        include_closed=include_closed,
        limit=500,
    )
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    by_asset: dict[str, list[dict[str, Any]]] = {}
    for record in records:
        severity = str(record.get("severity", "low"))
        severity_counts[severity] = severity_counts.get(severity, 0) + 1
        by_asset.setdefault(str(record.get("asset_id", "")), []).append(record)
    return {
        "campaign_id": campaign_id,
        "tenant_id": tenant_id,
        "vulnerabilities": records,
        "by_asset": [
            {"asset_id": asset_id, "vulnerabilities": items}
            for asset_id, items in sorted(by_asset.items())
        ],
        "missing_entity_ids": missing_entity_ids,
        "summary": {
            "asset_count": len(set(asset_ids)),
            "vulnerability_count": len(records),
            "exploitable_count": sum(1 for item in records if bool(item.get("exploit_available", False))),
            "patch_available_count": sum(1 for item in records if bool(item.get("patch_available", False))),
            "critical_count": severity_counts.get("critical", 0),
            "high_count": severity_counts.get("high", 0),
            "medium_count": severity_counts.get("medium", 0),
            "low_count": severity_counts.get("low", 0),
        },
        "vulnerability_available": vulnerabilities.available,
        "include_closed": include_closed,
    }


__all__ = ["build_campaign_vulnerability_context"]
