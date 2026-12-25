"""Runtime configuration for the console API.

Configuration is environment driven. Demo mode is the default and never
requires PostgreSQL, ClickHouse, Kafka or Docker. Live mode fails fast when
authentication or storage configuration is incomplete and never serves
fixture data.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping

MODE_DEMO = "demo"
MODE_LIVE = "live"
RESPONSE_EXECUTOR_DISABLED = "disabled"
RESPONSE_EXECUTOR_SIMULATED = "simulated"

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})

DEFAULT_DEMO_TENANT = "tenant-demo"


class SettingsError(RuntimeError):
    """Raised when the runtime configuration is unusable."""


@dataclass(frozen=True)
class Limits:
    """Resource budgets applied to every list and query endpoint."""

    default_page_size: int = 25
    max_page_size: int = 100
    default_timeline_page_size: int = 100
    max_timeline_page_size: int = 200
    default_query_limit: int = 100
    max_query_limit: int = 1000
    max_query_window_days: int = 7
    query_timeout_ms: int = 5000
    max_request_bytes: int = 64 * 1024
    max_neighbors: int = 200
    max_audit_entries: int = 500


@dataclass(frozen=True)
class Settings:
    """Effective runtime settings."""

    mode: str = MODE_DEMO
    host: str = "127.0.0.1"
    port: int = 14093
    fixture_dir: Path = field(default_factory=Path)
    replay_enabled: bool = False
    console_dist: Path | None = None
    trusted_identity_header: str = ""
    trusted_tenant_header: str = "x-forwarded-tenant"
    allowed_origins: tuple[str, ...] = ()
    demo_tenant: str = DEFAULT_DEMO_TENANT
    clickhouse_endpoint: str = ""
    clickhouse_database: str = "highwall"
    clickhouse_user: str = "default"
    clickhouse_password: str = field(default="", repr=False)
    clickhouse_timeout_seconds: float = 10.0
    clickhouse_allow_insecure_http: bool = False
    postgres_dsn: str = field(default="", repr=False)
    audit_dsn: str = field(default="", repr=False)
    postgres_statement_timeout_ms: int = 10_000
    response_executor: str = RESPONSE_EXECUTOR_DISABLED
    detection_database: Path | None = None
    intel_database: Path | None = None
    vulnerability_database: Path | None = None
    limits: Limits = field(default_factory=Limits)

    @property
    def demo_mode(self) -> bool:
        return self.mode == MODE_DEMO

    @property
    def live_mode(self) -> bool:
        return self.mode == MODE_LIVE

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> "Settings":
        env = os.environ if environ is None else environ

        mode = (env.get("WORKBENCH_MODE") or MODE_DEMO).strip().lower()
        if mode not in {MODE_DEMO, MODE_LIVE}:
            raise SettingsError("WORKBENCH_MODE must be 'demo' or 'live'")

        host = (env.get("WORKBENCH_API_LISTEN") or "127.0.0.1").strip()
        port_text = (env.get("WORKBENCH_API_PORT") or "14093").strip()
        try:
            port = int(port_text)
        except ValueError as exc:
            raise SettingsError("WORKBENCH_API_PORT must be an integer") from exc
        if not 1 <= port <= 65535:
            raise SettingsError("WORKBENCH_API_PORT must be between 1 and 65535")

        if mode == MODE_DEMO and host.lower() not in _LOOPBACK_HOSTS:
            raise SettingsError("demo mode may only listen on a loopback address")

        replay_raw = (env.get("WORKBENCH_REPLAY_ENABLED") or "false").strip().lower()
        replay_enabled = replay_raw in {"1", "true", "yes", "on"}

        console_dist_raw = (env.get("WORKBENCH_CONSOLE_DIST") or "").strip()
        console_dist = Path(console_dist_raw).resolve() if console_dist_raw else None

        origins_raw = (env.get("WORKBENCH_ALLOWED_ORIGINS") or "").strip()
        allowed_origins = tuple(item.strip() for item in origins_raw.split(",") if item.strip())
        for origin in allowed_origins:
            if origin == "*":
                raise SettingsError("WORKBENCH_ALLOWED_ORIGINS must not contain a wildcard")

        trusted_identity_header = (env.get("WORKBENCH_TRUSTED_IDENTITY_HEADER") or "").strip()
        trusted_tenant_header = (env.get("WORKBENCH_TRUSTED_TENANT_HEADER") or "x-forwarded-tenant").strip()
        clickhouse_endpoint = (
            env.get("WORKBENCH_CLICKHOUSE_URL") or env.get("HIGHWALL_CLICKHOUSE_URL") or ""
        ).strip()
        clickhouse_database = (
            env.get("WORKBENCH_CLICKHOUSE_DATABASE") or env.get("HIGHWALL_CLICKHOUSE_DATABASE") or "highwall"
        ).strip()
        clickhouse_user = (
            env.get("WORKBENCH_CLICKHOUSE_USER") or env.get("HIGHWALL_CLICKHOUSE_USER") or "default"
        ).strip()
        clickhouse_password = (
            env.get("WORKBENCH_CLICKHOUSE_PASSWORD") or env.get("HIGHWALL_CLICKHOUSE_PASSWORD") or ""
        ).strip()
        clickhouse_timeout_seconds = _parse_float(
            env.get("WORKBENCH_CLICKHOUSE_TIMEOUT_SECONDS") or "10",
            "WORKBENCH_CLICKHOUSE_TIMEOUT_SECONDS",
        )
        clickhouse_allow_insecure_http = (
            (env.get("WORKBENCH_CLICKHOUSE_ALLOW_INSECURE_HTTP") or "false")
            .strip()
            .lower()
            in {"1", "true", "yes", "on"}
        )
        postgres_dsn = (env.get("WORKBENCH_POSTGRES_DSN") or env.get("HIGHWALL_POSTGRES_DSN") or "").strip()
        audit_dsn = (env.get("WORKBENCH_AUDIT_DSN") or postgres_dsn).strip()
        postgres_statement_timeout_ms = _parse_int(
            env.get("WORKBENCH_POSTGRES_STATEMENT_TIMEOUT_MS") or "10000",
            "WORKBENCH_POSTGRES_STATEMENT_TIMEOUT_MS",
        )
        response_executor = (
            env.get("WORKBENCH_RESPONSE_EXECUTOR") or RESPONSE_EXECUTOR_DISABLED
        ).strip().lower()
        if response_executor not in {RESPONSE_EXECUTOR_DISABLED, RESPONSE_EXECUTOR_SIMULATED}:
            raise SettingsError("WORKBENCH_RESPONSE_EXECUTOR must be 'disabled' or 'simulated'")
        detection_database_raw = (env.get("WORKBENCH_DETECTION_DATABASE") or "").strip()
        detection_database = (
            Path(detection_database_raw).expanduser().resolve() if detection_database_raw else None
        )
        intel_database_raw = (env.get("WORKBENCH_INTEL_DATABASE") or "").strip()
        intel_database = Path(intel_database_raw).expanduser().resolve() if intel_database_raw else None
        vulnerability_database_raw = (env.get("WORKBENCH_VULNERABILITY_DATABASE") or "").strip()
        vulnerability_database = (
            Path(vulnerability_database_raw).expanduser().resolve()
            if vulnerability_database_raw
            else None
        )

        if mode == MODE_LIVE:
            if not trusted_identity_header:
                raise SettingsError(
                    "live mode requires WORKBENCH_TRUSTED_IDENTITY_HEADER so the identity can be verified"
                )
            if not clickhouse_endpoint:
                raise SettingsError("live mode requires WORKBENCH_CLICKHOUSE_URL")
            if not postgres_dsn:
                raise SettingsError("live mode requires WORKBENCH_POSTGRES_DSN")
            if audit_dsn != postgres_dsn:
                raise SettingsError(
                    "WORKBENCH_AUDIT_DSN must match WORKBENCH_POSTGRES_DSN while "
                    "atomic control-plane auditing is enabled"
                )
            if replay_enabled:
                raise SettingsError(
                    "WORKBENCH_REPLAY_ENABLED=true requires a configured replay executor, "
                    "which this release does not provide"
                )
            if response_executor == RESPONSE_EXECUTOR_SIMULATED:
                raise SettingsError("live mode cannot use the simulated response executor")

        fixture_dir = _resolve_fixture_dir(env) if mode == MODE_DEMO else Path()

        return cls(
            mode=mode,
            host=host,
            port=port,
            fixture_dir=fixture_dir,
            replay_enabled=replay_enabled,
            console_dist=console_dist,
            trusted_identity_header=trusted_identity_header,
            trusted_tenant_header=trusted_tenant_header,
            allowed_origins=allowed_origins,
            clickhouse_endpoint=clickhouse_endpoint,
            clickhouse_database=clickhouse_database,
            clickhouse_user=clickhouse_user,
            clickhouse_password=clickhouse_password,
            clickhouse_timeout_seconds=clickhouse_timeout_seconds,
            clickhouse_allow_insecure_http=clickhouse_allow_insecure_http,
            postgres_dsn=postgres_dsn,
            audit_dsn=audit_dsn,
            postgres_statement_timeout_ms=postgres_statement_timeout_ms,
            response_executor=response_executor,
            detection_database=detection_database,
            intel_database=intel_database,
            vulnerability_database=vulnerability_database,
        )


def _parse_float(value: str, name: str) -> float:
    try:
        parsed = float(value)
    except ValueError as exc:
        raise SettingsError(f"{name} must be a number") from exc
    if not 0.1 <= parsed <= 60:
        raise SettingsError(f"{name} must be between 0.1 and 60")
    return parsed


def _parse_int(value: str, name: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise SettingsError(f"{name} must be an integer") from exc
    if not 100 <= parsed <= 600_000:
        raise SettingsError(f"{name} must be between 100 and 600000")
    return parsed


def _resolve_fixture_dir(env: Mapping[str, str]) -> Path:
    override = (env.get("WORKBENCH_FIXTURE_DIR") or "").strip()
    if override:
        candidate = Path(override).expanduser().resolve()
        if not candidate.is_dir():
            raise SettingsError("WORKBENCH_FIXTURE_DIR does not exist")
        return candidate

    package_root = Path(__file__).resolve().parent
    candidates = (
        package_root.parent / "fixtures" / "workbench",
        package_root.parent.parent / "fixtures" / "workbench",
        Path.cwd() / "fixtures" / "workbench",
    )
    for candidate in candidates:
        if candidate.is_dir():
            return candidate
    raise SettingsError("workbench fixtures could not be located; set WORKBENCH_FIXTURE_DIR")
