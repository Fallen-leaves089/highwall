"""Deployment-specific repository, audit and executor selection."""

from __future__ import annotations

from .audit import AuditLog
from .audit_postgres import PostgresAuditLog
from .config import Settings, SettingsError
from .detection_repository import (
    DetectionRepository,
    NullDetectionRepository,
    SQLiteDetectionRepository,
)
from .fixtures import load_bundle
from .intel_repository import IntelRepository, NullIntelRepository, SQLiteIntelRepository
from .repositories.base import WorkbenchRepository
from .repositories.fixture import FixtureWorkbenchRepository
from .repositories.live import LiveWorkbenchRepository
from .services import SimulatedResponseExecutor
from .vulnerability_repository import (
    NullVulnerabilityRepository,
    SQLiteVulnerabilityRepository,
    VulnerabilityRepository,
)


def build_repository(settings: Settings) -> WorkbenchRepository:
    """Select the repository for the active mode."""

    if settings.live_mode:
        if settings.clickhouse_endpoint and settings.postgres_dsn:
            from .repositories.live_adapters import build_live_workbench_repository

            return build_live_workbench_repository(settings)
        return LiveWorkbenchRepository()
    bundle = load_bundle(settings.fixture_dir)
    return FixtureWorkbenchRepository(bundle)


def build_audit(settings: Settings) -> AuditLog | PostgresAuditLog:
    """Keep demo audit in memory and make live audit durable."""

    if settings.live_mode and settings.postgres_dsn and settings.audit_dsn:
        if settings.audit_dsn != settings.postgres_dsn:
            raise SettingsError(
                "atomic live audit requires WORKBENCH_AUDIT_DSN to match WORKBENCH_POSTGRES_DSN"
            )
        return PostgresAuditLog(
            settings.audit_dsn,
            statement_timeout_ms=settings.postgres_statement_timeout_ms,
        )
    if settings.live_mode and settings.postgres_dsn:
        return PostgresAuditLog(
            settings.postgres_dsn,
            statement_timeout_ms=settings.postgres_statement_timeout_ms,
        )
    return AuditLog()


def build_response_executor(
    settings: Settings,
) -> SimulatedResponseExecutor | None:
    """Select only the explicitly configured, side-effect-free demo executor."""

    if settings.response_executor == "simulated":
        if settings.live_mode:
            raise SettingsError("live mode cannot use the simulated response executor")
        return SimulatedResponseExecutor()
    return None


def build_detection_repository(settings: Settings) -> DetectionRepository:
    """Use an empty detection surface unless a platform DB is configured."""

    if settings.detection_database is not None:
        return SQLiteDetectionRepository(settings.detection_database)
    return NullDetectionRepository()


def build_intel_repository(settings: Settings) -> IntelRepository:
    """Use an empty intelligence surface unless a platform DB is configured."""

    if settings.intel_database is not None:
        return SQLiteIntelRepository(settings.intel_database)
    return NullIntelRepository()


def build_vulnerability_repository(
    settings: Settings,
) -> VulnerabilityRepository:
    """Use an empty vulnerability surface unless a platform DB is configured."""

    if settings.vulnerability_database is not None:
        return SQLiteVulnerabilityRepository(settings.vulnerability_database)
    return NullVulnerabilityRepository()
