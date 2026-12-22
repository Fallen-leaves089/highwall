"""Campaign threat intelligence matching over tenant-scoped entity aliases."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from highwall_platform.intel_store import IntelStoreError, normalize_indicator  # type: ignore[import-not-found]

from .detection_repository import DetectionRepository
from .intel_repository import IntelRepository
from .repositories.base import InvestigationRepository

_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def build_campaign_intel_context(
    campaign_id: str,
    *,
    detection: DetectionRepository,
    intel: IntelRepository,
    repository: InvestigationRepository,
    tenant_ids: tuple[str, ...],
) -> dict[str, Any] | None:
    campaign = detection.get_campaign(campaign_id, tenant_ids=tenant_ids)
    if campaign is None:
        return None
    tenant_id = str(campaign.get("tenant_id", ""))
    if tenant_id not in tenant_ids:
        return None
    entity_ids = [str(item) for item in campaign.get("entity_ids", [])]
    values: dict[str, set[str]] = {"ip": set(), "domain": set(), "sha256": set()}
    value_entities: dict[tuple[str, str], set[str]] = {}
    entity_count = 0
    for entity_id in entity_ids:
        entity = repository.get_entity(entity_id, tenant_ids=(tenant_id,))
        if entity is None:
            continue
        entity_count += 1
        for alias in entity.aliases:
            indicator_type = _indicator_type(alias.alias_type)
            if indicator_type == "":
                continue
            try:
                normalized = normalize_indicator(indicator_type, alias.alias_value)
            except IntelStoreError:
                continue
            values[indicator_type].add(normalized)
            value_entities.setdefault((indicator_type, normalized), set()).add(entity_id)
    active_values = {key: items for key, items in values.items() if items}
    at = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    indicators = intel.match(
        tenant_ids=(tenant_id,),
        values=active_values,
        at=at,
    )
    matches = []
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for indicator in indicators:
        indicator_type = str(indicator.get("indicator_type", ""))
        value = str(indicator.get("value", ""))
        matched_entities = sorted(value_entities.get((indicator_type, value), set()))
        severity = str(indicator.get("severity", "low"))
        severity_counts[severity] = severity_counts.get(severity, 0) + 1
        matches.append(
            {
                **indicator,
                "matched_entity_ids": matched_entities,
            }
        )
    matches.sort(
        key=lambda item: (
            _SEVERITY_RANK.get(str(item.get("severity", "low")), 9),
            -float(item.get("confidence", 0)),
            str(item.get("indicator_id", "")),
        )
    )
    return {
        "campaign_id": campaign_id,
        "tenant_id": tenant_id,
        "matches": matches,
        "summary": {
            "entity_count": entity_count,
            "indicator_count": len(matches),
            "critical_count": severity_counts.get("critical", 0),
            "high_count": severity_counts.get("high", 0),
            "medium_count": severity_counts.get("medium", 0),
            "low_count": severity_counts.get("low", 0),
        },
        "checked_at": at,
        "intel_available": intel.available,
    }


def _indicator_type(alias_type: str) -> str:
    normalized = alias_type.casefold()
    if normalized == "address":
        return "ip"
    if normalized == "domain":
        return "domain"
    if normalized in {"sha256", "file_hash"}:
        return "sha256"
    return ""


__all__ = ["build_campaign_intel_context"]
