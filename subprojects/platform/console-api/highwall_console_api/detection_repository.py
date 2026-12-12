"""Read-only adapters for platform findings, case drafts and campaigns."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Protocol

from .errors import DependencyFailure


class DetectionRepositoryError(DependencyFailure):
    """Raised when platform detection state cannot be read."""

    code = "detection_store_unavailable"


class CampaignStateError(ValueError):
    """Raised when a campaign lifecycle transition is rejected."""

    def __init__(self, message: str, *, code: str) -> None:
        super().__init__(message)
        self.code = code


class DetectionRepository(Protocol):
    available: bool

    def list_findings(
        self,
        *,
        tenant_ids: tuple[str, ...],
        status: str = "",
        rule_id: str = "",
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        ...

    def list_case_drafts(
        self,
        *,
        tenant_ids: tuple[str, ...],
        status: str = "",
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        ...

    def get_case_draft(self, draft_id: str, *, tenant_ids: tuple[str, ...]) -> dict[str, Any] | None:
        ...

    def get_findings(
        self,
        finding_ids: tuple[str, ...],
        *,
        tenant_ids: tuple[str, ...],
    ) -> list[dict[str, Any]]:
        ...

    def list_campaigns(
        self,
        *,
        tenant_ids: tuple[str, ...],
        status: str = "",
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        ...

    def get_campaign(self, campaign_id: str, *, tenant_ids: tuple[str, ...]) -> dict[str, Any] | None:
        ...

    def transition_campaign(
        self,
        campaign_id: str,
        *,
        tenant_ids: tuple[str, ...],
        to_status: str,
        expected_version: int,
        actor: str,
        role: str,
        reason: str,
        updated_at: str,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        ...

    def list_campaign_transitions(
        self,
        campaign_id: str,
        *,
        tenant_ids: tuple[str, ...],
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        ...

    def close(self) -> None:
        ...


class NullDetectionRepository:
    """Empty repository used when detection storage is not configured."""

    available = False

    def list_findings(self, **_: object) -> list[dict[str, Any]]:
        return []

    def list_case_drafts(self, **_: object) -> list[dict[str, Any]]:
        return []

    def get_case_draft(self, draft_id: str, *, tenant_ids: tuple[str, ...]) -> dict[str, Any] | None:
        del draft_id, tenant_ids
        return None

    def get_findings(
        self,
        finding_ids: tuple[str, ...],
        *,
        tenant_ids: tuple[str, ...],
    ) -> list[dict[str, Any]]:
        del finding_ids, tenant_ids
        return []

    def list_campaigns(self, **_: object) -> list[dict[str, Any]]:
        return []

    def get_campaign(self, campaign_id: str, *, tenant_ids: tuple[str, ...]) -> dict[str, Any] | None:
        del campaign_id, tenant_ids
        return None

    def transition_campaign(self, campaign_id: str, **_: object) -> tuple[dict[str, Any], dict[str, Any]]:
        raise CampaignStateError("campaign does not exist", code="campaign_not_found")

    def list_campaign_transitions(self, campaign_id: str, **_: object) -> list[dict[str, Any]]:
        del campaign_id
        return []

    def close(self) -> None:
        return None


class SQLiteDetectionRepository:
    """Read-only facade over the platform's SQLite detection store."""

    available = True

    def __init__(self, path: str | Path) -> None:
        try:
            from highwall_platform.detection_store import DetectionStore  # type: ignore[import-not-found]
        except ImportError as exc:
            raise DetectionRepositoryError(
                "The platform detection package is not installed."
            ) from exc
        try:
            self._store = DetectionStore(path)
        except Exception as exc:
            raise DetectionRepositoryError("Detection storage could not be initialized.") from exc

    def list_findings(
        self,
        *,
        tenant_ids: tuple[str, ...],
        status: str = "",
        rule_id: str = "",
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        findings: dict[str, dict[str, Any]] = {}
        try:
            for tenant_id in tenant_ids:
                for item in self._store.list_findings(
                    tenant_id=tenant_id,
                    status=status,
                    rule_id=rule_id,
                    limit=limit,
                ):
                    findings[item.finding_id] = item.to_mapping()
        except Exception as exc:
            raise DetectionRepositoryError("Detection findings could not be read.") from exc
        ordered = sorted(
            findings.values(),
            key=lambda item: (str(item.get("window_start", "")), str(item.get("finding_id", ""))),
            reverse=True,
        )
        return ordered[:limit]

    def list_case_drafts(
        self,
        *,
        tenant_ids: tuple[str, ...],
        status: str = "",
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        drafts: dict[str, dict[str, Any]] = {}
        try:
            for tenant_id in tenant_ids:
                for item in self._store.list_case_drafts(
                    tenant_id=tenant_id,
                    status=status,
                    limit=limit,
                ):
                    drafts[item.case_draft_id] = item.to_mapping()
        except Exception as exc:
            raise DetectionRepositoryError("Detection case drafts could not be read.") from exc
        ordered = sorted(
            drafts.values(),
            key=lambda item: (str(item.get("window_start", "")), str(item.get("case_draft_id", ""))),
            reverse=True,
        )
        return ordered[:limit]

    def get_case_draft(self, draft_id: str, *, tenant_ids: tuple[str, ...]) -> dict[str, Any] | None:
        try:
            for tenant_id in tenant_ids:
                item = self._store.get_case_draft(draft_id, tenant_id=tenant_id)
                if item is not None:
                    return item.to_mapping()
        except Exception as exc:
            raise DetectionRepositoryError("Detection case draft could not be read.") from exc
        return None

    def get_findings(
        self,
        finding_ids: tuple[str, ...],
        *,
        tenant_ids: tuple[str, ...],
    ) -> list[dict[str, Any]]:
        findings: dict[str, dict[str, Any]] = {}
        try:
            for tenant_id in tenant_ids:
                for item in self._store.get_findings(
                    finding_ids,
                    tenant_id=tenant_id,
                    limit=500,
                ):
                    findings[item.finding_id] = item.to_mapping()
        except Exception as exc:
            raise DetectionRepositoryError("Detection findings could not be read.") from exc
        return sorted(
            findings.values(),
            key=lambda item: (str(item.get("window_start", "")), str(item.get("finding_id", ""))),
        )

    def list_campaigns(
        self,
        *,
        tenant_ids: tuple[str, ...],
        status: str = "",
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        campaigns: dict[str, dict[str, Any]] = {}
        try:
            for tenant_id in tenant_ids:
                for item in self._store.list_campaigns(
                    tenant_id=tenant_id,
                    status=status,
                    limit=limit,
                ):
                    campaigns[item.campaign_id] = item.to_mapping()
        except Exception as exc:
            raise DetectionRepositoryError("Detection campaigns could not be read.") from exc
        ordered = sorted(
            campaigns.values(),
            key=lambda item: (str(item.get("last_seen", "")), str(item.get("campaign_id", ""))),
            reverse=True,
        )
        return ordered[:limit]

    def get_campaign(self, campaign_id: str, *, tenant_ids: tuple[str, ...]) -> dict[str, Any] | None:
        try:
            for tenant_id in tenant_ids:
                item = self._store.get_campaign(campaign_id, tenant_id=tenant_id)
                if item is not None:
                    return item.to_mapping()
        except Exception as exc:
            raise DetectionRepositoryError("Detection campaign could not be read.") from exc
        return None

    def transition_campaign(
        self,
        campaign_id: str,
        *,
        tenant_ids: tuple[str, ...],
        to_status: str,
        expected_version: int,
        actor: str,
        role: str,
        reason: str,
        updated_at: str,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        try:
            from highwall_platform.campaign import CampaignTransitionError  # type: ignore[import-not-found]
        except ImportError as exc:
            raise DetectionRepositoryError("The platform campaign package is not installed.") from exc
        for tenant_id in tenant_ids:
            try:
                campaign, transition = self._store.transition_campaign(
                    campaign_id,
                    tenant_id=tenant_id,
                    to_status=to_status,
                    expected_version=expected_version,
                    actor=actor,
                    role=role,
                    reason=reason,
                    updated_at=updated_at,
                )
                return campaign.to_mapping(), transition.to_mapping()
            except CampaignTransitionError as exc:
                if exc.code == "campaign_not_found":
                    continue
                raise CampaignStateError(str(exc), code=exc.code) from exc
            except Exception as exc:
                raise DetectionRepositoryError("Campaign transition failed.") from exc
        raise CampaignStateError("campaign does not exist", code="campaign_not_found")

    def list_campaign_transitions(
        self,
        campaign_id: str,
        *,
        tenant_ids: tuple[str, ...],
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        transitions: dict[str, dict[str, Any]] = {}
        try:
            for tenant_id in tenant_ids:
                for transition in self._store.list_campaign_transitions(
                    tenant_id=tenant_id,
                    campaign_id=campaign_id,
                    limit=limit,
                ):
                    transitions[transition.transition_id] = transition.to_mapping()
        except Exception as exc:
            raise DetectionRepositoryError("Campaign transitions could not be read.") from exc
        return sorted(
            transitions.values(),
            key=lambda item: int(item.get("version", 0)),
            reverse=True,
        )[:limit]

    def close(self) -> None:
        self._store.close()


__all__ = [
    "DetectionRepository",
    "DetectionRepositoryError",
    "NullDetectionRepository",
    "SQLiteDetectionRepository",
]
