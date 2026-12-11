"""Command-line entry points for the HighWall platform foundation."""

from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import os
import secrets
import stat
import sys
import time
from pathlib import Path
from typing import Sequence

from . import __version__
from .bus import EventBus, EventBusError
from .clickhouse import ClickHouseConfig, ClickHouseEventSink, ClickHouseStoreError
from .collector import CollectorConfig, CollectorConfigError, CollectorServer
from .detection import DetectionEngine, DetectionError
from .detection_runner import DetectionRunner, DetectionRunnerError, DetectionRunnerResult
from .detection_store import DetectionStore, DetectionStoreError
from .event import EventEnvelope, EventValidationError
from .jsonutil import JsonValidationError, loads_strict
from .kafka_bus import KafkaBusConfig, KafkaEventBus
from .normalize import normalize_highwall_audit
from .query import EventFilter, QueryError, SQLiteEventQueryService
from .shipper import (
    AuditFileTailer,
    AuditShipper,
    AuditShipperError,
    CollectorClient,
    CollectorDeliveryError,
)
from .source_adapters import (
    SourceAdapterError,
    normalize_cloud_event,
    normalize_edr_event,
    normalize_idp_event,
    normalize_network_event,
)
from .state import SQLiteStateStore, StateStoreError
from .storage import EventSink, StorageError
from .store import EventStore

_LOG = logging.getLogger(__name__)
_FILE_ATTRIBUTE_REPARSE_POINT = 0x400


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, str(args.log_level).upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    try:
        if args.command == "serve":
            return _serve(args)
        if args.command == "normalize":
            return _normalize(args)
        if args.command == "normalize-source":
            return _normalize_source(args)
        if args.command == "export":
            return _export(args)
        if args.command == "check":
            return _check(args)
        if args.command == "ship":
            return _ship(args)
        if args.command == "detect":
            return _detect(args)
    except (
        CollectorConfigError,
        ClickHouseStoreError,
        EventBusError,
        StorageError,
        StateStoreError,
        AuditShipperError,
        DetectionError,
        DetectionStoreError,
        DetectionRunnerError,
        EventValidationError,
        JsonValidationError,
        QueryError,
        OSError,
        ValueError,
    ) as exc:
        print(f"highwall-platform: {exc}", file=sys.stderr)
        return 2
    parser.print_help()
    return 2


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="highwall-platform")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--log-level", default="INFO")
    subparsers = parser.add_subparsers(dest="command")

    serve = subparsers.add_parser("serve", help="run the JSON collector")
    _add_identity_arguments(serve, include_asset=False)
    serve.add_argument("--database", default=".runtime-platform/events.sqlite3")
    serve.add_argument("--listen", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=18092)
    serve.add_argument("--token-env", default="HIGHWALL_COLLECTOR_TOKEN")
    serve.add_argument("--allow-remote-listen", action="store_true")
    serve.add_argument("--max-body-bytes", type=int, default=1024 * 1024)
    serve.add_argument("--max-events-per-batch", type=int, default=1000)
    serve.add_argument("--request-timeout", type=float, default=5.0)
    serve.add_argument("--event-store", choices=("sqlite", "clickhouse"), default="sqlite")
    serve.add_argument("--clickhouse-url", default="http://127.0.0.1:8123")
    serve.add_argument("--clickhouse-database", default="highwall")
    serve.add_argument("--clickhouse-table", default="events")
    serve.add_argument("--clickhouse-user", default="default")
    serve.add_argument("--clickhouse-password-env", default="CLICKHOUSE_PASSWORD")
    serve.add_argument("--clickhouse-ttl-days", type=int, default=90)
    serve.add_argument("--no-clickhouse-schema", action="store_true")
    serve.add_argument("--event-bus", choices=("none", "kafka"), default="none")
    serve.add_argument("--kafka-bootstrap-servers", default="127.0.0.1:9092")
    serve.add_argument("--kafka-topic", default="highwall.events.v1")
    serve.add_argument("--kafka-client-id", default="highwall-platform")
    serve.add_argument("--kafka-timeout", type=float, default=10.0)
    serve.add_argument("--kafka-config-env", default="HIGHWALL_KAFKA_CONFIG")

    normalize = subparsers.add_parser("normalize", help="normalize HighWall audit JSONL")
    _add_identity_arguments(normalize)
    normalize.add_argument("--input", required=True)
    normalize.add_argument("--output")
    normalize.add_argument("--database")
    normalize.add_argument("--path-mode", choices=("hash", "preserve"), default="hash")
    normalize.add_argument("--exclude-client-ip", action="store_true")

    normalize_source = subparsers.add_parser(
        "normalize-source",
        help="normalize canonical IdP/EDR/network/cloud JSONL records",
    )
    _add_identity_arguments(normalize_source, include_asset=False)
    normalize_source.add_argument("--source-type", choices=("idp", "edr", "network", "cloud"), required=True)
    normalize_source.add_argument("--input", required=True)
    normalize_source.add_argument("--output")
    normalize_source.add_argument("--database")

    export = subparsers.add_parser("export", help="export local events as JSONL")
    export.add_argument("--database", required=True)
    export.add_argument("--output", required=True)

    check = subparsers.add_parser("check", help="validate platform events in JSONL")
    check.add_argument("--input", required=True)
    check.add_argument("--json", action="store_true")

    ship = subparsers.add_parser("ship", help="tail and ship HighWall audit JSONL")
    _add_identity_arguments(ship)
    ship.add_argument("--audit-file", required=True)
    ship.add_argument("--collector-url", default="http://127.0.0.1:18092")
    ship.add_argument("--token-env", default="HIGHWALL_COLLECTOR_TOKEN")
    ship.add_argument("--state-database", default=".runtime-platform/shipper-state.sqlite3")
    ship.add_argument("--backup-count", type=int, default=5)
    ship.add_argument("--start-at", choices=("end", "beginning"), default="end")
    ship.add_argument("--batch-size", type=int, default=200)
    ship.add_argument("--max-bytes-per-poll", type=int, default=1024 * 1024)
    ship.add_argument("--poll-interval", type=float, default=1.0)
    ship.add_argument("--collector-timeout", type=float, default=10.0)
    ship.add_argument("--path-mode", choices=("hash", "preserve"), default="hash")
    ship.add_argument("--exclude-client-ip", action="store_true")
    ship.add_argument("--once", action="store_true")

    detect = subparsers.add_parser("detect", help="evaluate bounded detection rules")
    detect.add_argument("--database", required=True)
    detect.add_argument("--tenant-id", required=True)
    detect.add_argument("--detection-database", default=".runtime-platform/detections.sqlite3")
    detect.add_argument("--start-time", default="")
    detect.add_argument("--end-time", default="")
    detect.add_argument("--limit", type=int, default=10000)
    detect.add_argument("--watch", action="store_true")
    detect.add_argument("--batch-size", type=int, default=5000)
    detect.add_argument("--lookback-seconds", type=int, default=86400)
    detect.add_argument("--poll-interval", type=float, default=30.0)
    detect.add_argument("--json", action="store_true")
    return parser


def _add_identity_arguments(parser: argparse.ArgumentParser, *, include_asset: bool = True) -> None:
    parser.add_argument("--tenant-id", required=True)
    parser.add_argument("--source-id", required=True)
    if include_asset:
        parser.add_argument("--asset-id", default="asset_unknown")


def _serve(args: argparse.Namespace) -> int:
    _validate_listen_address(args.listen, allow_remote=args.allow_remote_listen)
    token = _load_token(args.token_env)
    event_bus: EventBus | None = None
    config = CollectorConfig(
        source_id=args.source_id,
        tenant_id=args.tenant_id,
        token=token,
        max_body_bytes=args.max_body_bytes,
        max_events_per_batch=args.max_events_per_batch,
        request_timeout_seconds=args.request_timeout,
    )
    store: EventSink | None = None
    server: CollectorServer | None = None
    try:
        if args.event_bus == "kafka":
            event_bus = KafkaEventBus(
                KafkaBusConfig(
                    bootstrap_servers=args.kafka_bootstrap_servers,
                    topic=args.kafka_topic,
                    client_id=args.kafka_client_id,
                    timeout_seconds=args.kafka_timeout,
                    extra_config=_load_kafka_extra_config(args.kafka_config_env),
                )
            )
            event_bus.health()
        if args.event_store == "clickhouse":
            password = _load_optional_secret(args.clickhouse_password_env)
            store = ClickHouseEventSink(
                ClickHouseConfig(
                    endpoint=args.clickhouse_url,
                    database=args.clickhouse_database,
                    table=args.clickhouse_table,
                    user=args.clickhouse_user,
                    password=password,
                    timeout_seconds=args.request_timeout,
                    ttl_days=args.clickhouse_ttl_days,
                    ensure_schema=not args.no_clickhouse_schema,
                )
            )
        else:
            store = EventStore(args.database)
        server = CollectorServer((args.listen, args.port), config=config, store=store, bus=event_bus)
        display_host = str(server.server_address[0])
        display_port = int(server.server_address[1])
        print(f"highwall-platform collector listening on http://{display_host}:{display_port}", flush=True)
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        if server is not None:
            server.server_close()
        if event_bus is not None:
            event_bus.close()
        if store is not None:
            store.close()
    return 0


def _normalize(args: argparse.Namespace) -> int:
    if not args.output and not args.database:
        raise ValueError("normalize requires --output, --database, or both")
    if args.output and args.database:
        if Path(args.output).expanduser().resolve() == Path(args.database).expanduser().resolve():
            raise ValueError("--output and --database must be different paths")
    events = _load_audit_events(args)
    if args.output:
        _write_event_jsonl(Path(args.output), events)
    if args.database:
        with EventStore(args.database) as store:
            inserted, duplicates = store.put_many(events)
        print(
            json.dumps(
                {
                    "events": len(events),
                    "inserted": inserted,
                    "duplicates": duplicates,
                },
                separators=(",", ":"),
            )
        )
    elif args.output:
        print(json.dumps({"events": len(events)}, separators=(",", ":")))
    return 0


def _normalize_source(args: argparse.Namespace) -> int:
    if not args.output and not args.database:
        raise ValueError("normalize-source requires --output or --database")
    if args.output and args.database:
        if Path(args.output).expanduser().resolve() == Path(args.database).expanduser().resolve():
            raise ValueError("--output and --database must be different paths")
    adapter = {
        "idp": normalize_idp_event,
        "edr": normalize_edr_event,
        "network": normalize_network_event,
        "cloud": normalize_cloud_event,
    }[args.source_type]
    events: list[EventEnvelope] = []
    path = Path(args.input)
    with path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                value = loads_strict(line)
                if not isinstance(value, dict):
                    raise SourceAdapterError("record must be a JSON object")
                events.append(adapter(value, tenant_id=args.tenant_id, source_id=args.source_id))
            except (JsonValidationError, SourceAdapterError) as exc:
                raise ValueError(f"{path}:{line_number}: {exc}") from exc
    if args.output:
        _write_event_jsonl(Path(args.output), events)
    if args.database:
        with EventStore(args.database) as store:
            inserted, duplicates = store.put_many(events)
        print(json.dumps({"events": len(events), "inserted": inserted, "duplicates": duplicates}, separators=(",", ":")))
    elif args.output:
        print(json.dumps({"events": len(events)}, separators=(",", ":")))
    return 0


def _export(args: argparse.Namespace) -> int:
    with EventStore(args.database) as store:
        count = store.export_jsonl(args.output)
    print(json.dumps({"exported": count}, separators=(",", ":")))
    return 0


def _check(args: argparse.Namespace) -> int:
    events = _load_event_jsonl(Path(args.input))
    result = {"events": len(events), "status": "ok"}
    if args.json:
        print(json.dumps(result, separators=(",", ":")))
    else:
        print(f"OK: {len(events)} event(s)")
    return 0


def _ship(args: argparse.Namespace) -> int:
    token = _load_token(args.token_env)
    if not 0.1 <= args.poll_interval <= 300:
        raise ValueError("poll_interval must be between 0.1 and 300 seconds")
    with SQLiteStateStore(args.state_database) as state:
        tailer = AuditFileTailer(
            args.audit_file,
            state_store=state,
            backup_count=args.backup_count,
            start_at=args.start_at,
            max_bytes_per_poll=args.max_bytes_per_poll,
        )
        client = CollectorClient(
            args.collector_url,
            token=token,
            timeout_seconds=args.collector_timeout,
        )
        shipper = AuditShipper(
            tailer,
            client,
            tenant_id=args.tenant_id,
            source_id=args.source_id,
            asset_id=args.asset_id,
            include_client_ip=not args.exclude_client_ip,
            path_mode=args.path_mode,
        )
        if args.once:
            result = shipper.run_once(args.batch_size)
            print(
                json.dumps(
                    {
                        "records": result.records,
                        "bytes_read": result.bytes_read,
                        "accepted": result.accepted,
                        "duplicates": result.duplicates,
                    },
                    separators=(",", ":"),
                )
            )
            return 0

        backoff = args.poll_interval
        try:
            while True:
                try:
                    result = shipper.run_once(args.batch_size)
                except CollectorDeliveryError as exc:
                    _LOG.warning("collector delivery failed; retrying in %.1fs: %s", backoff, exc)
                    time.sleep(backoff)
                    backoff = min(30.0, max(args.poll_interval, backoff * 2))
                    continue
                backoff = args.poll_interval
                if result.records:
                    _LOG.info(
                        "shipped %d record(s), accepted=%d duplicates=%d",
                        result.records,
                        result.accepted,
                        result.duplicates,
                    )
                time.sleep(args.poll_interval)
        except KeyboardInterrupt:
            return 0


def _detect(args: argparse.Namespace) -> int:
    if not 1 <= args.limit <= 10000:
        raise ValueError("detect limit must be between 1 and 10000")
    if args.watch:
        with SQLiteEventQueryService(args.database) as source, DetectionStore(args.detection_database) as store:
            runner = DetectionRunner(
                source,
                store,
                tenant_id=args.tenant_id,
                batch_size=args.batch_size,
                lookback_seconds=args.lookback_seconds,
                poll_interval_seconds=args.poll_interval,
            )

            def report(result: DetectionRunnerResult) -> None:
                if args.json:
                    print(
                        json.dumps(
                            {
                                "tenant_id": result.tenant_id,
                                "evaluated_events": result.evaluated_events,
                                "new_events": result.new_events,
                                "findings": len(result.run.findings) if result.run else 0,
                                "case_drafts": len(result.run.case_drafts) if result.run else 0,
                                "has_more": result.has_more,
                            },
                            sort_keys=True,
                            separators=(",", ":"),
                        ),
                        flush=True,
                    )
                else:
                    print(
                        f"tenant={result.tenant_id} evaluated={result.evaluated_events} "
                        f"new={result.new_events} findings={len(result.run.findings) if result.run else 0}",
                        flush=True,
                    )

            try:
                runner.run_forever(on_result=report)
            except KeyboardInterrupt:
                return 0
        return 0
    with SQLiteEventQueryService(args.database) as source:
        events = source.query_events(
            EventFilter(
                tenant_id=args.tenant_id,
                start_time=args.start_time,
                end_time=args.end_time,
                limit=args.limit,
            )
        )
    run = DetectionEngine().evaluate(
        events,
        tenant_id=args.tenant_id,
        window_start=args.start_time,
        window_end=args.end_time,
    )
    with DetectionStore(args.detection_database) as store:
        store.put_run(run)
        health = store.health()
    summary = {
        "tenant_id": args.tenant_id,
        "evaluated_events": run.evaluated_events,
        "findings": len(run.findings),
        "case_drafts": len(run.case_drafts),
        "detection_store": health,
    }
    if args.json:
        print(json.dumps({**summary, "run": run.to_mapping()}, sort_keys=True, separators=(",", ":")))
    else:
        print(
            f"evaluated={summary['evaluated_events']} findings={summary['findings']} "
            f"case_drafts={summary['case_drafts']} store={health['backend']}"
        )
    return 0


def _load_audit_events(args: argparse.Namespace) -> list[EventEnvelope]:
    path = Path(args.input)
    events: list[EventEnvelope] = []
    with path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                record = loads_strict(line)
                if not isinstance(record, dict):
                    raise JsonValidationError("record must be a JSON object")
                events.append(
                    normalize_highwall_audit(
                        record,
                        tenant_id=args.tenant_id,
                        source_id=args.source_id,
                        asset_id=args.asset_id,
                        include_client_ip=not args.exclude_client_ip,
                        path_mode=args.path_mode,
                    )
                )
            except (JsonValidationError, EventValidationError) as exc:
                raise ValueError(f"{path}:{line_number}: {exc}") from exc
    return events


def _load_event_jsonl(path: Path) -> list[EventEnvelope]:
    events: list[EventEnvelope] = []
    with path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                value = loads_strict(line)
                if not isinstance(value, dict):
                    raise EventValidationError("event must be a JSON object")
                events.append(EventEnvelope.from_mapping(value, require_integrity=True))
            except (JsonValidationError, EventValidationError) as exc:
                raise ValueError(f"{path}:{line_number}: {exc}") from exc
    return events


def _write_event_jsonl(path: Path, events: Sequence[EventEnvelope]) -> None:
    output = path.expanduser().resolve()
    output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        info = output.lstat()
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise ValueError("output path cannot be inspected") from exc
    else:
        attributes = getattr(info, "st_file_attributes", 0)
        if stat.S_ISLNK(info.st_mode) or attributes & _FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError("output path must not be a symbolic link or reparse point")
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("output path must be a regular file")
    temporary = output.with_name(f".{output.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp")
    try:
        with temporary.open("x", encoding="utf-8", newline="\n") as handle:
            for event in events:
                handle.write(event.to_json())
                handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, output)
    except Exception:
        try:
            temporary.unlink()
        except OSError:
            pass
        raise


def _load_token(environment_name: str) -> str:
    if not environment_name or not environment_name.isidentifier():
        raise CollectorConfigError("token environment variable name is invalid")
    token = os.environ.get(environment_name, "")
    if not token:
        raise CollectorConfigError(f"token environment variable {environment_name} is empty")
    return token


def _load_optional_secret(environment_name: str) -> str:
    if not environment_name:
        return ""
    if not environment_name.isidentifier():
        raise ValueError("secret environment variable name is invalid")
    return os.environ.get(environment_name, "")


def _load_kafka_extra_config(environment_name: str) -> dict[str, str]:
    if not environment_name or not environment_name.isidentifier():
        raise ValueError("Kafka config environment variable name is invalid")
    raw = os.environ.get(environment_name, "")
    if not raw:
        return {}
    value = loads_strict(raw)
    if not isinstance(value, dict):
        raise ValueError("Kafka config environment variable must contain a JSON object")
    result: dict[str, str] = {}
    for key, item in value.items():
        if not isinstance(key, str) or not isinstance(item, str):
            raise ValueError("Kafka config JSON keys and values must be strings")
        result[key] = item
    return result


def _validate_listen_address(host: str, *, allow_remote: bool) -> None:
    if host == "localhost":
        return
    try:
        address = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ValueError("listen host must be localhost or an IP literal") from exc
    if not address.is_loopback and not allow_remote:
        raise ValueError("non-loopback listen requires --allow-remote-listen and a TLS terminator")
