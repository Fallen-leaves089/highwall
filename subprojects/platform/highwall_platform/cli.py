"""Command-line entry points for the HighWall platform foundation."""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import logging
import os
import secrets
import stat
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Sequence

from . import __version__
from .bus import EventBus, EventBusError
from .campaign import CampaignCorrelator, CampaignError
from .canonical_connector import CanonicalConnectorError, CanonicalJsonlConnector, ConnectorResult
from .clickhouse import ClickHouseConfig, ClickHouseEventSink, ClickHouseStoreError
from .collector import CollectorConfig, CollectorConfigError, CollectorServer
from .connector_health import (
    HEALTH_KEY_PREFIX,
    ConnectorHealthError,
    connector_health_report,
    utc_now,
)
from .connector_runtime import (
    ConnectorManifestError,
    ConnectorRunReport,
    ConnectorRuntimeLease,
    ConnectorSupervisor,
    load_connector_manifest,
)
from .detection import DetectionEngine, DetectionError
from .detection_runner import DetectionRunner, DetectionRunnerError, DetectionRunnerResult
from .detection_store import DetectionStore, DetectionStoreError
from .event import EventEnvelope, EventValidationError
from .http_pull import HttpJsonPullConnector, HttpPullError, HttpPullResult
from .intel_store import IntelIndicator, IntelStore, IntelStoreError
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
    normalize_agent_event,
    normalize_cloud_event,
    normalize_edr_event,
    normalize_idp_event,
    normalize_network_event,
)
from .state import SQLiteStateStore, StateStoreError
from .storage import EventSink, StorageError
from .store import EventStore
from .vulnerability_store import VulnerabilityRecord, VulnerabilityStore, VulnerabilityStoreError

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
        if args.command == "campaign":
            return _campaign(args)
        if args.command == "campaigns":
            return _list_campaigns(args)
        if args.command == "connect-source":
            return _connect_source(args)
        if args.command == "source-status":
            return _source_status(args)
        if args.command == "run-connectors":
            return _run_connectors(args)
        if args.command == "pull-http":
            return _pull_http(args)
        if args.command == "intel-import":
            return _intel_import(args)
        if args.command == "vulnerability-import":
            return _vulnerability_import(args)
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
        CanonicalConnectorError,
        ConnectorHealthError,
        ConnectorManifestError,
        CampaignError,
        HttpPullError,
        IntelStoreError,
        VulnerabilityStoreError,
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
    serve.add_argument("--connector-state-database", default="")
    serve.add_argument("--connector-stale-after", type=int, default=300)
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
    normalize_source.add_argument(
        "--source-type",
        choices=("agent", "idp", "edr", "network", "cloud"),
        required=True,
    )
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
    detect.add_argument("--campaign-window-days", type=int, default=7)
    detect.add_argument("--campaign-max-gap-hours", type=int, default=72)
    detect.add_argument("--json", action="store_true")

    campaign = subparsers.add_parser("campaign", help="correlate long-window detection findings")
    campaign.add_argument("--detection-database", default=".runtime-platform/detections.sqlite3")
    campaign.add_argument("--tenant-id", required=True)
    campaign.add_argument("--window-days", type=int, default=7)
    campaign.add_argument("--max-gap-hours", type=int, default=72)
    campaign.add_argument("--limit", type=int, default=5000)
    campaign.add_argument("--json", action="store_true")

    campaigns = subparsers.add_parser("campaigns", help="list persisted campaigns")
    campaigns.add_argument("--detection-database", default=".runtime-platform/detections.sqlite3")
    campaigns.add_argument("--tenant-id", required=True)
    campaigns.add_argument("--status", choices=("open", "closed", "suppressed"), default="")
    campaigns.add_argument("--limit", type=int, default=500)
    campaigns.add_argument("--json", action="store_true")

    connect = subparsers.add_parser("connect-source", help="ingest a canonical source JSONL file")
    connect.add_argument(
        "--source-type",
        choices=("agent", "idp", "edr", "network", "cloud"),
        required=True,
    )
    connect.add_argument("--input", required=True)
    connect.add_argument("--tenant-id", required=True)
    connect.add_argument("--source-id", required=True)
    connect.add_argument("--database", default=".runtime-platform/events.sqlite3")
    connect.add_argument("--state-database", default=".runtime-platform/canonical-source-state.sqlite3")
    connect.add_argument("--dead-letter")
    connect.add_argument("--start-at", choices=("end", "beginning"), default="end")
    connect.add_argument("--batch-size", type=int, default=1000)
    connect.add_argument("--max-bytes-per-poll", type=int, default=1024 * 1024)
    connect.add_argument("--max-line-bytes", type=int, default=256 * 1024)
    connect.add_argument("--poll-interval", type=float, default=5.0)
    _add_connector_sink_arguments(connect)
    connect.add_argument("--once", action="store_true")

    source_status = subparsers.add_parser(
        "source-status",
        help="report persisted canonical source connector health",
    )
    source_status.add_argument(
        "--state-database",
        default=".runtime-platform/canonical-source-state.sqlite3",
    )
    source_status.add_argument(
        "--source-type", choices=("agent", "idp", "edr", "network", "cloud")
    )
    source_status.add_argument("--tenant-id")
    source_status.add_argument("--source-id")
    source_status.add_argument("--stale-after", type=int, default=300)
    source_status.add_argument("--fail-on-unhealthy", action="store_true")
    source_status.add_argument("--summary-only", action="store_true")
    source_status.add_argument("--json", action="store_true")

    run_connectors = subparsers.add_parser(
        "run-connectors",
        help="run all connectors declared in a strict JSON manifest",
    )
    run_connectors.add_argument("--manifest", required=True)
    run_connectors.add_argument("--database", default=".runtime-platform/events.sqlite3")
    run_connectors.add_argument(
        "--state-database",
        default=".runtime-platform/canonical-source-state.sqlite3",
    )
    run_connectors.add_argument("--once", action="store_true")
    run_connectors.add_argument("--fail-on-degraded", action="store_true")
    run_connectors.add_argument("--lease-ttl", type=int, default=120)
    run_connectors.add_argument("--json", action="store_true")
    run_connectors.add_argument("--summary-only", action="store_true")
    _add_connector_sink_arguments(run_connectors)

    pull_http = subparsers.add_parser(
        "pull-http",
        help="pull canonical records from one allowlisted HTTP JSON endpoint",
    )
    pull_http.add_argument("--endpoint", required=True)
    pull_http.add_argument("--allowed-host", action="append", required=True)
    pull_http.add_argument(
        "--source-type",
        choices=("agent", "idp", "edr", "network", "cloud"),
        required=True,
    )
    pull_http.add_argument("--tenant-id", required=True)
    pull_http.add_argument("--source-id", required=True)
    pull_http.add_argument("--credential-env", default="")
    pull_http.add_argument("--cursor-parameter", default="cursor")
    pull_http.add_argument("--page-size-parameter", default="limit")
    pull_http.add_argument("--page-size", type=int, default=500)
    pull_http.add_argument("--max-pages", type=int, default=10)
    pull_http.add_argument("--request-timeout", type=float, default=10.0)
    pull_http.add_argument("--max-response-bytes", type=int, default=2 * 1024 * 1024)
    pull_http.add_argument("--database", default=".runtime-platform/events.sqlite3")
    pull_http.add_argument(
        "--state-database",
        default=".runtime-platform/canonical-source-state.sqlite3",
    )
    pull_http.add_argument("--dead-letter")
    pull_http.add_argument("--poll-interval", type=float, default=30.0)
    pull_http.add_argument("--max-backoff", type=float, default=300.0)
    pull_http.add_argument("--lease-ttl", type=int, default=120)
    pull_http.add_argument("--once", action="store_true")
    pull_http.add_argument("--json", action="store_true")
    pull_http.add_argument("--summary-only", action="store_true")
    pull_http.add_argument("--fail-on-degraded", action="store_true")

    intel_import = subparsers.add_parser(
        "intel-import",
        help="import tenant-scoped threat intelligence indicators",
    )
    intel_import.add_argument("--database", required=True)
    intel_import.add_argument("--tenant-id", required=True)
    intel_import.add_argument("--input", required=True)
    intel_import.add_argument("--json", action="store_true")

    vulnerability_import = subparsers.add_parser(
        "vulnerability-import",
        help="import tenant-scoped asset vulnerability snapshots",
    )
    vulnerability_import.add_argument("--database", required=True)
    vulnerability_import.add_argument("--tenant-id", required=True)
    vulnerability_import.add_argument("--input", required=True)
    vulnerability_import.add_argument("--json", action="store_true")
    return parser


def _add_identity_arguments(parser: argparse.ArgumentParser, *, include_asset: bool = True) -> None:
    parser.add_argument("--tenant-id", required=True)
    parser.add_argument("--source-id", required=True)
    if include_asset:
        parser.add_argument("--asset-id", default="asset_unknown")


def _add_connector_sink_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--event-store", choices=("sqlite", "clickhouse"), default="sqlite")
    parser.add_argument("--clickhouse-url", default="http://127.0.0.1:8123")
    parser.add_argument("--clickhouse-database", default="highwall")
    parser.add_argument("--clickhouse-table", default="events")
    parser.add_argument("--clickhouse-user", default="default")
    parser.add_argument("--clickhouse-password-env", default="CLICKHOUSE_PASSWORD")
    parser.add_argument("--clickhouse-ttl-days", type=int, default=90)
    parser.add_argument("--clickhouse-allow-insecure-http", action="store_true")
    parser.add_argument("--no-clickhouse-schema", action="store_true")


@contextmanager
def _open_connector_event_store(args: argparse.Namespace) -> Iterator[EventSink]:
    if args.event_store == "clickhouse":
        password = _load_optional_secret(args.clickhouse_password_env)
        clickhouse_store = ClickHouseEventSink(
            ClickHouseConfig(
                endpoint=args.clickhouse_url,
                database=args.clickhouse_database,
                table=args.clickhouse_table,
                user=args.clickhouse_user,
                password=password,
                ttl_days=args.clickhouse_ttl_days,
                ensure_schema=not args.no_clickhouse_schema,
                allow_insecure_http=args.clickhouse_allow_insecure_http,
            )
        )
        try:
            yield clickhouse_store
        finally:
            clickhouse_store.close()
        return
    with EventStore(args.database) as sqlite_store:
        yield sqlite_store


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
        connector_stale_after_seconds=args.connector_stale_after,
    )
    store: EventSink | None = None
    server: CollectorServer | None = None
    connector_state_store: SQLiteStateStore | None = None
    try:
        if args.connector_state_database:
            connector_state_store = SQLiteStateStore(args.connector_state_database, read_only=True)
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
        server = CollectorServer(
            (args.listen, args.port),
            config=config,
            store=store,
            bus=event_bus,
            connector_state_store=connector_state_store,
        )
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
        if connector_state_store is not None:
            connector_state_store.close()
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
        "agent": normalize_agent_event,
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
                campaign_window_days=args.campaign_window_days,
                campaign_max_gap_hours=args.campaign_max_gap_hours,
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
                                "campaigns": result.campaigns,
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
                        f"new={result.new_events} findings={len(result.run.findings) if result.run else 0} "
                        f"campaigns={result.campaigns}",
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
        campaigns = CampaignCorrelator(
            window_days=args.campaign_window_days,
            max_gap_hours=args.campaign_max_gap_hours,
        ).correlate(
            store.list_findings(tenant_id=args.tenant_id, limit=5000)
        )
        store.put_campaigns(campaigns)
        health = store.health()
    summary = {
        "tenant_id": args.tenant_id,
        "evaluated_events": run.evaluated_events,
        "findings": len(run.findings),
        "case_drafts": len(run.case_drafts),
        "campaigns": len(campaigns),
        "detection_store": health,
    }
    if args.json:
        print(json.dumps({**summary, "run": run.to_mapping()}, sort_keys=True, separators=(",", ":")))
    else:
        print(
            f"evaluated={summary['evaluated_events']} findings={summary['findings']} "
            f"case_drafts={summary['case_drafts']} campaigns={summary['campaigns']} "
            f"store={health['backend']}"
        )
    return 0


def _campaign(args: argparse.Namespace) -> int:
    if not 1 <= args.limit <= 5000:
        raise ValueError("limit must be between 1 and 5000")
    with DetectionStore(args.detection_database) as store:
        findings = store.list_findings(tenant_id=args.tenant_id, limit=args.limit)
        campaigns = CampaignCorrelator(
            window_days=args.window_days,
            max_gap_hours=args.max_gap_hours,
        ).correlate(findings)
        store.put_campaigns(campaigns)
    payload = {
        "tenant_id": args.tenant_id,
        "findings": len(findings),
        "campaigns": [campaign.to_mapping() for campaign in campaigns],
    }
    if args.json:
        print(json.dumps(payload, sort_keys=True, separators=(",", ":")))
    else:
        print(f"tenant={args.tenant_id} findings={len(findings)} campaigns={len(campaigns)}")
        for item in campaigns:
            print(
                f"{item.campaign_id} severity={item.severity} findings={len(item.finding_ids)} "
                f"techniques={','.join(item.techniques)}"
            )
    return 0


def _list_campaigns(args: argparse.Namespace) -> int:
    if not 1 <= args.limit <= 5000:
        raise ValueError("limit must be between 1 and 5000")
    with DetectionStore(args.detection_database) as store:
        campaigns = store.list_campaigns(
            tenant_id=args.tenant_id,
            status=args.status,
            limit=args.limit,
        )
    payload = {
        "tenant_id": args.tenant_id,
        "campaigns": [campaign.to_mapping() for campaign in campaigns],
    }
    if args.json:
        print(json.dumps(payload, sort_keys=True, separators=(",", ":")))
    else:
        print(f"tenant={args.tenant_id} campaigns={len(campaigns)}")
        for item in campaigns:
            print(
                f"{item.campaign_id} {item.first_seen}..{item.last_seen} "
                f"severity={item.severity} findings={len(item.finding_ids)}"
            )
    return 0


def _connect_source(args: argparse.Namespace) -> int:
    with SQLiteStateStore(args.state_database) as state, _open_connector_event_store(args) as event_store:
        connector = CanonicalJsonlConnector(
            args.input,
            source_type=args.source_type,
            tenant_id=args.tenant_id,
            source_id=args.source_id,
            state_store=state,
            event_store=event_store,
            dead_letter_path=args.dead_letter,
            start_at=args.start_at,
            max_bytes_per_poll=args.max_bytes_per_poll,
            max_line_bytes=args.max_line_bytes,
        )
        if args.once:
            result = connector.run_once(args.batch_size)
            print(
                json.dumps(
                    {
                        "records": result.records,
                        "accepted": result.accepted,
                        "duplicates": result.duplicates,
                        "dead_letters": result.dead_letters,
                        "bytes_read": result.bytes_read,
                        "source_present": result.source_present,
                        "backlog_bytes": result.backlog_bytes,
                    },
                    separators=(",", ":"),
                )
            )
            return 0

        def report(result: ConnectorResult) -> None:
            print(
                json.dumps(
                    {
                        "records": result.records,
                        "accepted": result.accepted,
                        "duplicates": result.duplicates,
                        "dead_letters": result.dead_letters,
                        "source_present": result.source_present,
                        "backlog_bytes": result.backlog_bytes,
                    },
                    separators=(",", ":"),
                ),
                flush=True,
            )

        try:
            connector.run_forever(
                max_records=args.batch_size,
                poll_interval_seconds=args.poll_interval,
                on_result=report,
            )
        except KeyboardInterrupt:
            return 0
    return 0


def _source_status(args: argparse.Namespace) -> int:
    if not 1 <= args.stale_after <= 86400 * 30:
        raise ValueError("stale-after must be between 1 and 2592000 seconds")
    statuses: list[dict[str, object]] = []
    state_path = Path(args.state_database).expanduser().resolve()
    if not state_path.exists():
        statuses.append(
            {
                "connector_state": "broken",
                "connector_reasons": ["state_store_missing"],
                "connector_last_error_code": "state_store_missing",
                "connector_last_error_message": "connector state database does not exist",
                "source_type": "",
                "tenant_id": "",
                "source_id": "",
                "source_path": "",
            }
        )
        payload: dict[str, object] = {
            "status": "broken",
            "counts": {"healthy": 0, "degraded": 0, "stale": 0, "broken": 1},
            "connectors": statuses,
        }
    else:
        with SQLiteStateStore(state_path, read_only=True) as state_store:
            records = state_store.list_prefix(HEALTH_KEY_PREFIX)
        if not records:
            statuses.append(
                {
                    "connector_state": "broken",
                    "connector_reasons": ["no_connectors_registered"],
                    "connector_last_error_code": "no_connectors_registered",
                    "connector_last_error_message": "no connector health records were found",
                    "source_type": "",
                    "tenant_id": "",
                    "source_id": "",
                    "source_path": "",
                }
            )
            payload = {
                "status": "broken",
                "counts": {"healthy": 0, "degraded": 0, "stale": 0, "broken": 1},
                "connectors": statuses,
            }
        else:
            payload = connector_health_report(
                records,
                stale_after_seconds=args.stale_after,
                now=utc_now(),
                source_type=args.source_type,
                tenant_id=args.tenant_id,
                source_id=args.source_id,
            )
    reported_statuses = payload["connectors"]
    if not isinstance(reported_statuses, list):
        raise ConnectorHealthError("connector health report is invalid")
    statuses = reported_statuses
    overall = str(payload["status"])
    if args.summary_only:
        sanitized_statuses = [
            {
                key: value
                for key, value in status.items()
                if key not in {"source_path", "dead_letter_path"}
            }
            for status in statuses
        ]
        payload = {
            **payload,
            "connectors": sanitized_statuses,
        }
        statuses = sanitized_statuses
    if args.json:
        print(json.dumps(payload, sort_keys=True, separators=(",", ":")))
    elif not statuses:
        print("No connector status matched the requested filters.")
    else:
        print(f"Connector health: {overall} ({len(statuses)} source(s))")
        for status in statuses:
            reason_items = status.get("connector_reasons", [])
            if not isinstance(reason_items, list):
                reason_items = []
            reasons = ",".join(str(item) for item in reason_items) or "-"
            print(
                f"{status.get('source_type') or 'unknown'}/"
                f"{status.get('source_id') or 'unknown'} "
                f"tenant={status.get('tenant_id') or '-'} "
                f"state={status.get('connector_state', 'broken')} "
                f"backlog={status.get('source_backlog_bytes', 0)} "
                f"lag={status.get('source_lag_seconds', '-')}s "
                f"reasons={reasons}"
            )
    if args.fail_on_unhealthy and overall != "healthy":
        return 1
    return 0


def _run_connectors(args: argparse.Namespace) -> int:
    if args.fail_on_degraded and not args.once:
        raise ValueError("--fail-on-degraded requires --once")
    manifest = load_connector_manifest(args.manifest)
    with SQLiteStateStore(args.state_database) as state, _open_connector_event_store(args) as event_store:
        lease = ConnectorRuntimeLease(
            state,
            manifest,
            owner=secrets.token_hex(16),
            ttl_seconds=args.lease_ttl,
        )
        if not lease.acquire():
            raise ConnectorManifestError("another connector runtime owns this manifest")
        try:
            supervisor = ConnectorSupervisor(
                manifest,
                state_store=state,
                event_store=event_store,
            )
            if args.once:
                report = supervisor.run_all_once()
                _print_connector_report(
                    report,
                    json_output=args.json,
                    summary_only=args.summary_only,
                )
                if report.status in {"failed", "broken"}:
                    return 1
                if args.fail_on_degraded and report.status not in {"healthy", "disabled"}:
                    return 1
                return 0

            def report_cycle(report: ConnectorRunReport) -> None:
                _print_connector_report(
                    report,
                    json_output=args.json,
                    summary_only=args.summary_only,
                )

            try:
                supervisor.run_forever(on_report=report_cycle, on_tick=lease.renew)
            except KeyboardInterrupt:
                return 0
        finally:
            lease.release()
    return 0


def _print_connector_report(
    report: ConnectorRunReport,
    *,
    json_output: bool,
    summary_only: bool = False,
) -> None:
    if json_output:
        payload = report.to_mapping(include_health=not summary_only)
        print(json.dumps(payload, sort_keys=True, separators=(",", ":")), flush=True)
        return
    counts: dict[str, int] = {}
    for entry in report.entries:
        counts[entry.health_state] = counts.get(entry.health_state, 0) + 1
    summary = " ".join(f"{state}={count}" for state, count in sorted(counts.items()))
    print(f"Connector run: {report.status} {summary}".rstrip(), flush=True)
    for entry in report.entries:
        result = entry.result
        accepted = result.accepted if result is not None else 0
        duplicates = result.duplicates if result is not None else 0
        rejected = result.dead_letters if result is not None else 0
        error = f" error={entry.error_code}" if entry.error_code else ""
        print(
            f"{entry.spec.connector_id} state={entry.health_state} "
            f"accepted={accepted} duplicates={duplicates} rejected={rejected}{error}",
            flush=True,
        )


def _pull_http(args: argparse.Namespace) -> int:
    if args.fail_on_degraded and not args.once:
        raise ValueError("--fail-on-degraded requires --once")
    if not 1 <= args.poll_interval <= 3600:
        raise ValueError("poll-interval must be between 1 and 3600 seconds")
    if not 1 <= args.max_backoff <= 3600:
        raise ValueError("max-backoff must be between 1 and 3600 seconds")
    dead_letter = args.dead_letter
    if not dead_letter:
        dead_letter = str(
            Path(".runtime-platform/http-dlq") / f"{args.source_id}.dlq"
        )
    with SQLiteStateStore(args.state_database) as state, EventStore(args.database) as event_store:
        connector = HttpJsonPullConnector(
            args.endpoint,
            source_type=args.source_type,
            tenant_id=args.tenant_id,
            source_id=args.source_id,
            allowed_hosts=set(args.allowed_host),
            state_store=state,
            event_store=event_store,
            dead_letter_path=dead_letter,
            credential_env=args.credential_env,
            cursor_parameter=args.cursor_parameter,
            page_size_parameter=args.page_size_parameter,
            page_size=args.page_size,
            timeout_seconds=args.request_timeout,
            max_response_bytes=args.max_response_bytes,
            max_pages_per_run=args.max_pages,
        )
        owner = secrets.token_hex(16)
        lease_name = "http-pull:" + hashlib.sha256(args.endpoint.encode("utf-8")).hexdigest()[:24]
        if not state.acquire_lease(lease_name, owner, ttl_seconds=args.lease_ttl):
            raise HttpPullError("another HTTP pull runtime owns this endpoint", code="runtime_lease_held")
        try:
            if args.once:
                result = connector.run_once()
                health = connector.health()
                _print_http_pull(
                    result,
                    health,
                    json_output=args.json,
                    summary_only=args.summary_only,
                )
                if args.fail_on_degraded and health.get("connector_state") != "healthy":
                    return 1
                return 0

            backoff = args.poll_interval
            while True:
                if not state.renew_lease(lease_name, owner, ttl_seconds=args.lease_ttl):
                    raise HttpPullError("HTTP pull runtime lease was lost", code="runtime_lease_lost")
                try:
                    result = connector.run_once()
                    health = connector.health()
                    _print_http_pull(
                        result,
                        health,
                        json_output=args.json,
                        summary_only=args.summary_only,
                    )
                    backoff = args.poll_interval
                    time.sleep(0.2 if result.has_more else args.poll_interval)
                except HttpPullError as exc:
                    _print_http_pull_error(exc, json_output=args.json)
                    suggested = exc.retry_after_seconds
                    delay = suggested if suggested is not None else backoff
                    time.sleep(min(args.max_backoff, max(1.0, delay)))
                    backoff = min(args.max_backoff, max(args.poll_interval, backoff * 2))
        except KeyboardInterrupt:
            return 0
        finally:
            state.release_lease(lease_name, owner)


def _print_http_pull(
    result: HttpPullResult,
    health: dict[str, object],
    *,
    json_output: bool,
    summary_only: bool = False,
) -> None:
    payload = {
        "status": health.get("connector_state", "broken"),
        "pages": result.pages,
        "records": result.records,
        "accepted": result.accepted,
        "duplicates": result.duplicates,
        "dead_letters": result.dead_letters,
        "bytes_read": result.bytes_read,
        "checkpoint_sha256": "sha256:" + hashlib.sha256(result.checkpoint.encode("utf-8")).hexdigest(),
        "has_more": result.has_more,
    }
    if not summary_only:
        payload["health"] = health
    if json_output:
        print(json.dumps(payload, sort_keys=True, separators=(",", ":")), flush=True)
    else:
        print(
            f"HTTP pull: state={payload['status']} pages={result.pages} "
            f"accepted={result.accepted} duplicates={result.duplicates} "
            f"rejected={result.dead_letters} has_more={str(result.has_more).lower()}",
            flush=True,
        )


def _print_http_pull_error(error: HttpPullError, *, json_output: bool) -> None:
    payload = {
        "status": "failed",
        "error_code": error.code,
        "retryable": error.retryable,
        "status_code": error.status,
        "retry_after_seconds": error.retry_after_seconds,
        "message": str(error)[:512],
    }
    if json_output:
        print(json.dumps(payload, sort_keys=True, separators=(",", ":")), flush=True)
    else:
        print(
            f"HTTP pull failed: code={error.code} retryable={str(error.retryable).lower()} "
            f"status={error.status or '-'}",
            flush=True,
        )


def _intel_import(args: argparse.Namespace) -> int:
    path = Path(args.input)
    indicators: list[IntelIndicator] = []
    with path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                value = loads_strict(line)
                if not isinstance(value, dict):
                    raise IntelStoreError("indicator record must be an object")
                indicators.append(
                    IntelIndicator(
                        tenant_id=args.tenant_id,
                        indicator_type=str(value.get("indicator_type", "")),
                        value=str(value.get("value", "")),
                        severity=str(value.get("severity", "")),
                        confidence=float(value.get("confidence", 0.0)),
                        source=str(value.get("source", "")),
                        first_seen=str(value.get("first_seen", "")),
                        last_seen=str(value.get("last_seen", "")),
                        expires_at=str(value.get("expires_at", "")),
                        description=str(value.get("description", "")),
                        tags=tuple(str(item) for item in value.get("tags", [])),
                    )
                )
            except (JsonValidationError, IntelStoreError, TypeError, ValueError) as exc:
                raise ValueError(f"{path}:{line_number}: {exc}") from exc
    with IntelStore(args.database) as store:
        inserted = store.put_many(indicators)
        health = store.health()
    payload = {"imported": inserted, "store": health}
    if args.json:
        print(json.dumps(payload, sort_keys=True, separators=(",", ":")))
    else:
        print(f"imported={inserted} indicators={health['indicators']}")
    return 0


def _vulnerability_import(args: argparse.Namespace) -> int:
    path = Path(args.input)
    records: list[VulnerabilityRecord] = []
    with path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                value = loads_strict(line)
                if not isinstance(value, dict):
                    raise VulnerabilityStoreError("vulnerability record must be an object")
                records.append(
                    VulnerabilityRecord(
                        tenant_id=args.tenant_id,
                        asset_id=str(value.get("asset_id", "")),
                        vulnerability_id=str(value.get("vulnerability_id", "")),
                        title=str(value.get("title", "")),
                        severity=str(value.get("severity", "")),
                        cvss_score=float(value.get("cvss_score", 0.0)),
                        status=str(value.get("status", "open")),
                        source=str(value.get("source", "")),
                        first_seen=str(value.get("first_seen", "")),
                        last_seen=str(value.get("last_seen", "")),
                        description=str(value.get("description", "")),
                        exploit_available=bool(value.get("exploit_available", False)),
                        patch_available=bool(value.get("patch_available", False)),
                    )
                )
            except (JsonValidationError, VulnerabilityStoreError, TypeError, ValueError) as exc:
                raise ValueError(f"{path}:{line_number}: {exc}") from exc
    with VulnerabilityStore(args.database) as store:
        inserted = store.put_many(records)
        health = store.health()
    payload = {"imported": inserted, "store": health}
    if args.json:
        print(json.dumps(payload, sort_keys=True, separators=(",", ":")))
    else:
        print(f"imported={inserted} vulnerabilities={health['vulnerabilities']}")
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
