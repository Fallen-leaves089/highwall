"""Read-only adapters for threat intelligence indicators."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Protocol

from .errors import DependencyFailure


class IntelRepositoryError(DependencyFailure):
    """Raised when threat intelligence storage cannot be read."""

    code = "intel_store_unavailable"


class IntelRepository(Protocol):
    available: bool

    def match(
        self,
        *,
        tenant_ids: tuple[str, ...],
        values: dict[str, set[str]],
        at: str,
    ) -> list[dict[str, Any]]:
        ...

    def close(self) -> None:
        ...


class NullIntelRepository:
    available = False

    def match(self, **_: object) -> list[dict[str, Any]]:
        return []

    def close(self) -> None:
        return None


class SQLiteIntelRepository:
    available = True

    def __init__(self, path: str | Path) -> None:
        try:
            from highwall_platform.intel_store import IntelStore  # type: ignore[import-not-found]
        except ImportError as exc:
            raise IntelRepositoryError("The platform intelligence package is not installed.") from exc
        try:
            self._store = IntelStore(path)
        except Exception as exc:
            raise IntelRepositoryError("Threat intelligence storage could not be initialized.") from exc

    def match(
        self,
        *,
        tenant_ids: tuple[str, ...],
        values: dict[str, set[str]],
        at: str,
    ) -> list[dict[str, Any]]:
        matches: dict[str, dict[str, Any]] = {}
        try:
            for tenant_id in tenant_ids:
                for indicator in self._store.match(tenant_id=tenant_id, values=values, at=at):
                    matches[indicator.indicator_id] = indicator.to_mapping()
        except Exception as exc:
            raise IntelRepositoryError("Threat intelligence indicators could not be read.") from exc
        rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        return sorted(
            matches.values(),
            key=lambda item: (
                rank.get(str(item.get("severity", "")), 9),
                -float(item.get("confidence", 0)),
                str(item.get("indicator_id", "")),
            ),
        )

    def close(self) -> None:
        self._store.close()


__all__ = [
    "IntelRepository",
    "IntelRepositoryError",
    "NullIntelRepository",
    "SQLiteIntelRepository",
]
