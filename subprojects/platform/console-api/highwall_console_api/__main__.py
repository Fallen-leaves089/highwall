"""Command line entry point for the console API.

Usage::

    python -m highwall_console_api
    python -m highwall_console_api --port 14093
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Protocol

from .config import Settings, SettingsError
from .migrations import MigrationError, run_postgres_migrations
from .postgres_backup import BackupError, RestoreError, backup_postgres, restore_postgres
from .sqlite_backup import (
    SQLiteBackupError,
    SQLiteRestoreError,
    backup_sqlite,
    restore_sqlite,
)


class _ClickHouseBackupTarget(Protocol):
    def backup_to_disk(self, disk: str, backup_path: str) -> str:
        ...

    def restore_from_disk(
        self,
        disk: str,
        backup_path: str,
        *,
        allow_non_empty: bool = False,
    ) -> str:
        ...


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="highwall-console-api", description="Run the HighWall APT Workbench console API.")
    parser.add_argument("--host", default=None, help="Interface to bind. Demo mode only allows loopback addresses.")
    parser.add_argument("--port", type=int, default=None, help="TCP port to bind.")
    parser.add_argument("--mode", default=None, choices=["demo", "live"], help="Override WORKBENCH_MODE.")
    parser.add_argument("--fixture-dir", default=None, help="Override WORKBENCH_FIXTURE_DIR.")
    postgres_actions = parser.add_mutually_exclusive_group()
    postgres_actions.add_argument(
        "--migrate-postgres",
        action="store_true",
        help="Apply pending PostgreSQL Workbench migrations and exit.",
    )
    postgres_actions.add_argument(
        "--backup-postgres",
        metavar="PATH",
        help="Write a verified logical Workbench control-plane backup and exit.",
    )
    postgres_actions.add_argument(
        "--restore-postgres",
        metavar="PATH",
        help="Verify and restore a logical Workbench control-plane backup and exit.",
    )
    sqlite_actions = parser.add_mutually_exclusive_group()
    sqlite_actions.add_argument(
        "--backup-sqlite",
        nargs=2,
        metavar=("SOURCE", "TARGET"),
        help="Create a verified online snapshot of a SQLite database and exit.",
    )
    sqlite_actions.add_argument(
        "--restore-sqlite",
        nargs=2,
        metavar=("BACKUP", "TARGET"),
        help="Verify and atomically restore a SQLite snapshot and exit.",
    )
    clickhouse_actions = parser.add_mutually_exclusive_group()
    clickhouse_actions.add_argument(
        "--backup-clickhouse",
        nargs=2,
        metavar=("DISK", "PATH"),
        help="Create a native ClickHouse backup on a configured backup disk and exit.",
    )
    clickhouse_actions.add_argument(
        "--restore-clickhouse",
        nargs=2,
        metavar=("DISK", "PATH"),
        help="Restore a native ClickHouse backup from a configured backup disk and exit.",
    )
    parser.add_argument(
        "--confirm-restore",
        action="store_true",
        help="Confirm a PostgreSQL or SQLite restore operation.",
    )
    parser.add_argument(
        "--replace-existing",
        action="store_true",
        help="Allow PostgreSQL or SQLite restore to overwrite the existing target.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    postgres_dsn = (
        os.environ.get("WORKBENCH_POSTGRES_DSN")
        or os.environ.get("HIGHWALL_POSTGRES_DSN")
        or ""
    ).strip()
    if (args.confirm_restore or args.replace_existing) and not (
        args.restore_postgres or args.restore_sqlite or args.restore_clickhouse
    ):
        print(
            "--confirm-restore and --replace-existing require a restore operation",
            file=sys.stderr,
        )
        return 2

    if args.migrate_postgres:
        try:
            applied = run_postgres_migrations(postgres_dsn)
        except MigrationError as exc:
            print(f"postgresql migration error: {exc}", file=sys.stderr)
            return 2
        if applied:
            for migration in applied:
                print(f"applied {migration.label}")
        else:
            print("postgresql migrations are up to date")
        return 0

    if args.backup_postgres:
        try:
            result = backup_postgres(postgres_dsn, Path(args.backup_postgres))
        except BackupError as exc:
            print(f"postgresql backup error: {exc}", file=sys.stderr)
            return 2
        total = sum(result.row_counts.values())
        print(f"backup written rows={total} sha256={result.sha256}")
        return 0

    if args.restore_postgres:
        if not args.confirm_restore:
            print("restore refused: --confirm-restore is required", file=sys.stderr)
            return 2
        try:
            result = restore_postgres(
                postgres_dsn,
                Path(args.restore_postgres),
                confirm=True,
                replace_existing=args.replace_existing,
            )
        except RestoreError as exc:
            print(f"postgresql restore error: {exc}", file=sys.stderr)
            return 2
        total = sum(result.row_counts.values())
        print(f"restore complete rows={total} sha256={result.sha256}")
        return 0

    if args.backup_sqlite:
        source, target = (Path(item) for item in args.backup_sqlite)
        try:
            sqlite_result = backup_sqlite(source, target)
        except SQLiteBackupError as exc:
            print(f"sqlite backup error: {exc}", file=sys.stderr)
            return 2
        print(
            f"sqlite backup written pages={sqlite_result.page_count} "
            f"sha256={sqlite_result.sha256}"
        )
        return 0

    if args.restore_sqlite:
        if not args.confirm_restore:
            print("restore refused: --confirm-restore is required", file=sys.stderr)
            return 2
        source, target = (Path(item) for item in args.restore_sqlite)
        try:
            sqlite_result = restore_sqlite(
                source,
                target,
                confirm=True,
                replace_existing=args.replace_existing,
            )
        except SQLiteRestoreError as exc:
            print(f"sqlite restore error: {exc}", file=sys.stderr)
            return 2
        print(
            f"sqlite restore complete pages={sqlite_result.page_count} "
            f"sha256={sqlite_result.sha256}"
        )
        return 0

    if args.backup_clickhouse:
        disk, backup_path = args.backup_clickhouse
        try:
            sink = _clickhouse_sink_from_env()
            sink.backup_to_disk(disk, backup_path)
        except (RuntimeError, ValueError) as exc:
            print(f"clickhouse backup error: {exc}", file=sys.stderr)
            return 2
        print(f"clickhouse backup complete disk={disk} path={backup_path}")
        return 0

    if args.restore_clickhouse:
        if not args.confirm_restore:
            print("restore refused: --confirm-restore is required", file=sys.stderr)
            return 2
        disk, backup_path = args.restore_clickhouse
        try:
            sink = _clickhouse_sink_from_env()
            sink.restore_from_disk(
                disk,
                backup_path,
                allow_non_empty=args.replace_existing,
            )
        except (RuntimeError, ValueError) as exc:
            print(f"clickhouse restore error: {exc}", file=sys.stderr)
            return 2
        print(f"clickhouse restore complete disk={disk} path={backup_path}")
        return 0

    environ = dict(os.environ)
    if args.host:
        environ["WORKBENCH_API_LISTEN"] = args.host
    if args.port:
        environ["WORKBENCH_API_PORT"] = str(args.port)
    if args.mode:
        environ["WORKBENCH_MODE"] = args.mode
    if args.fixture_dir:
        environ["WORKBENCH_FIXTURE_DIR"] = args.fixture_dir

    try:
        settings = Settings.from_env(environ)
    except SettingsError as exc:
        print(f"console api configuration error: {exc}", file=sys.stderr)
        return 2

    import uvicorn

    from .app import create_app

    uvicorn.run(
        create_app(settings),
        host=settings.host,
        port=settings.port,
        log_level="info",
        access_log=False,
    )
    return 0


def _clickhouse_sink_from_env() -> _ClickHouseBackupTarget:
    try:
        from highwall_platform.clickhouse import (  # type: ignore[import-not-found]
            ClickHouseConfig,
            ClickHouseEventSink,
        )
    except ImportError as exc:
        raise RuntimeError("highwall-platform ClickHouse support is not installed") from exc
    endpoint = (
        os.environ.get("WORKBENCH_CLICKHOUSE_URL")
        or os.environ.get("HIGHWALL_CLICKHOUSE_URL")
        or ""
    ).strip()
    if not endpoint:
        raise RuntimeError("WORKBENCH_CLICKHOUSE_URL is required")
    allow_insecure_http = (
        (
            os.environ.get("WORKBENCH_CLICKHOUSE_ALLOW_INSECURE_HTTP")
            or os.environ.get("HIGHWALL_CLICKHOUSE_ALLOW_INSECURE_HTTP")
            or "false"
        )
        .strip()
        .lower()
        in {"1", "true", "yes", "on"}
    )
    config = ClickHouseConfig(
        endpoint=endpoint,
        database=(
            os.environ.get("WORKBENCH_CLICKHOUSE_DATABASE")
            or os.environ.get("HIGHWALL_CLICKHOUSE_DATABASE")
            or "highwall"
        ).strip(),
        table="events",
        user=(
            os.environ.get("WORKBENCH_CLICKHOUSE_USER")
            or os.environ.get("HIGHWALL_CLICKHOUSE_USER")
            or "default"
        ).strip(),
        password=(
            os.environ.get("WORKBENCH_CLICKHOUSE_PASSWORD")
            or os.environ.get("HIGHWALL_CLICKHOUSE_PASSWORD")
            or ""
        ).strip(),
        ensure_schema=False,
        allow_insecure_http=allow_insecure_http,
    )
    return ClickHouseEventSink(config)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
