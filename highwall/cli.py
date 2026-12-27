"""Command-line entry point for HighWall."""

from __future__ import annotations

import argparse
import json
import logging
import signal
import sys
import threading
import time
from pathlib import Path
from typing import Any, cast

from . import __version__
from .admin import build_admin_server
from .capabilities import capability_manifest
from .config import Config, ConfigError, load_config, load_config_data
from .config_audit import audit_config
from .config_diff import build_config_diff
from .config_report import build_config_report
from .control import ServerController
from .init_config import (
    build_initial_config,
    ensure_stable_relative_paths,
    parse_upstream_url,
    update_config_data,
    write_initial_config,
)
from .proxy import GatewayServer, build_tls_context
from .runtime import Runtime, load_admin_token, validate_admin_token
from .safe_ops import SafeOpsError, SafeOpsPolicy, load_ops_plan

_LOG = logging.getLogger("highwall")


def _configure_logging(verbose: bool = False) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )


def _endpoint(scheme: str, host: str, port: int) -> str:
    display_host = f"[{host}]" if ":" in host else host
    return f"{scheme}://{display_host}:{port}"


def _check_config(config: Config) -> str:
    token = load_admin_token(config)
    if token is not None:
        validate_admin_token(token)
    build_tls_context(config)
    return "configuration OK"


def _display_value(value: object) -> str:
    text = json.dumps(value, ensure_ascii=True, sort_keys=True)
    return text if len(text) <= 160 else text[:157] + "..."


def _print_config_diff(report: dict[str, Any]) -> None:
    print(f"current: {report['current']}")
    print(f"candidate: {report['candidate']}")
    if not report["changed"]:
        print("result: no effective configuration changes")
        return

    changes = report["changes"]
    assert isinstance(changes, list)
    print(f"result: {len(changes)} effective change(s)")
    print("changes:")
    for change in changes:
        assert isinstance(change, dict)
        change_class = "restart" if change["requires_restart"] else "reload"
        print(
            f"  [{change_class}] {change['path']}: "
            f"{_display_value(change['current'])} -> {_display_value(change['candidate'])}"
        )

    regressions = report["security_regressions"]
    assert isinstance(regressions, list)
    if regressions:
        print("security regressions:")
        for finding in regressions:
            assert isinstance(finding, dict)
            print(f"  [{finding['severity']}] {finding['path']}: {finding['message']}")
            print(
                f"    {_display_value(finding['current'])} -> "
                f"{_display_value(finding['candidate'])}"
            )

    review = report["security_review"]
    assert isinstance(review, list)
    if review:
        print("security review:")
        for finding in review:
            assert isinstance(finding, dict)
            print(f"  [{finding['severity']}] {finding['path']}: {finding['message']}")
            print(
                f"    {_display_value(finding['current'])} -> "
                f"{_display_value(finding['candidate'])}"
            )

    if report["restart_required"]:
        print("restart required for: " + ", ".join(str(path) for path in report["restart_required"]))
    if regressions:
        print("promotion blocked: candidate weakens an existing security control")


def _capabilities(args: argparse.Namespace) -> int:
    manifest = capability_manifest()
    if args.json:
        print(json.dumps(manifest, indent=2, ensure_ascii=True))
        return 0
    print(f"schema: {manifest['schema']}")
    for surface in manifest["surfaces"]:
        status = "complete" if surface["complete"] else "incomplete"
        print(
            f"{surface['layer']} {surface['name']}: {surface['level']} ({status}) - "
            f"{surface['declared']}"
        )
    return 0


def _ops_preview(args: argparse.Namespace) -> int:
    try:
        request = load_ops_plan(args.plan)
        policy = SafeOpsPolicy(tuple(args.allow_root or ()))
        decision = policy.evaluate(request)
    except (SafeOpsError, OSError, ValueError) as exc:
        print(f"safe ops plan error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(decision.as_dict(), indent=2, ensure_ascii=True))
    else:
        print(f"allowed: {str(decision.allowed).lower()}")
        print(f"risk: {decision.risk}")
        print(f"plan: {decision.plan_sha256}")
        for reason in decision.reasons:
            print(f"reason: {reason}")
        for control in decision.requires_approval:
            print(f"required: {control}")
    return 0 if decision.allowed else 4


def _serve(config: Config, config_path: Path) -> int:
    runtime = Runtime.build(config)
    tls_context = build_tls_context(config)
    gateway: GatewayServer | None = None
    honeypot_gateways: list[GatewayServer] = []
    admin = None
    try:
        gateway = GatewayServer((config.server.listen_host, config.server.listen_port), runtime, tls_context)
        for listener in config.policy.honeypot.listeners:
            honeypot_gateways.append(
                GatewayServer(
                    (listener.listen_host, listener.listen_port),
                    runtime,
                    tls_context,
                    honeypot_only=True,
                    honeypot_backend=listener.backend,
                    owns_runtime=False,
                )
            )
        controller = ServerController(config_path, gateway, honeypot_gateways)
        admin = build_admin_server(runtime, reload_callback=controller.reload)
        if admin is not None:
            controller.attach_admin(admin)
    except OSError as exc:
        for server in ([gateway] if gateway is not None else []) + honeypot_gateways:
            server.server_close()
        runtime.close()
        _LOG.error("listener bind failed (%s)", type(exc).__name__)
        return 1
    except Exception as exc:
        for server in ([gateway] if gateway is not None else []) + honeypot_gateways:
            server.server_close()
        runtime.close()
        _LOG.error("startup failed (%s)", type(exc).__name__)
        return 1

    assert gateway is not None
    all_gateways = [gateway, *honeypot_gateways]
    stop = threading.Event()
    reload_event = threading.Event()
    gateway_thread = threading.Thread(target=gateway.serve_forever, name="highwall-proxy", kwargs={"poll_interval": 0.2})
    honeypot_threads = [
        threading.Thread(
            target=server.serve_forever,
            name=f"highwall-honeypot-{listener.name}",
            kwargs={"poll_interval": 0.2},
        )
        for listener, server in zip(config.policy.honeypot.listeners, honeypot_gateways)
    ]
    admin_thread = None
    if admin is not None:
        admin_thread = threading.Thread(target=admin.serve_forever, name="highwall-admin", kwargs={"poll_interval": 0.2})

    def request_stop(signum: int, frame: object) -> None:
        _LOG.info("shutdown requested")
        stop.set()

    def request_reload(signum: int, frame: object) -> None:
        reload_event.set()

    previous_handlers: dict[int, Any] = {}
    for signal_name, handler in (
        ("SIGINT", request_stop),
        ("SIGTERM", request_stop),
        ("SIGBREAK", request_stop),
        ("SIGHUP", request_reload),
    ):
        signal_value = getattr(signal, signal_name, None)
        if signal_value is None:
            continue
        try:
            previous_handlers[signal_value] = signal.getsignal(signal_value)
            signal.signal(signal_value, handler)
        except (ValueError, OSError):
            pass

    proxy_scheme = "https" if tls_context is not None else "http"
    _LOG.info(
        "HighWall %s listening on %s -> %s://%s:%d",
        __version__,
        _endpoint(proxy_scheme, config.server.listen_host, gateway.server_address[1]),
        config.upstream.scheme,
        config.upstream.host,
        config.upstream.port,
    )
    for listener, server in zip(config.policy.honeypot.listeners, honeypot_gateways):
        if listener.backend is None:
            backend_target = "static decoys only"
        else:
            backend_target = f"live backend http://{listener.backend.host}:{listener.backend.port}"
        _LOG.info(
            "honeypot-only listener %s on %s (%s)",
            listener.name,
            _endpoint(proxy_scheme, listener.listen_host, server.server_address[1]),
            backend_target,
        )
    if admin is not None:
        _LOG.info(
            "management endpoint on %s (loopback only)",
            _endpoint(
                "http",
                cast(str, admin.server_address[0]),
                admin.server_address[1],
            ),
        )
    gateway_thread.start()
    for thread in honeypot_threads:
        thread.start()
    if admin_thread is not None:
        admin_thread.start()

    try:
        while not stop.wait(0.5):
            if reload_event.is_set():
                reload_event.clear()
                result = controller.reload()
                if result.status != "reloaded":
                    _LOG.error("configuration reload rejected: %s", result.error)
            server_threads = [gateway_thread, *honeypot_threads]
            if any(not thread.is_alive() for thread in server_threads) or (
                admin_thread is not None and not admin_thread.is_alive()
            ):
                _LOG.error("a server thread stopped unexpectedly")
                break
    except KeyboardInterrupt:
        stop.set()
    finally:
        for server in all_gateways:
            server.begin_drain()
        if admin is not None:
            try:
                admin.shutdown()
            except Exception:
                pass
            admin.server_close()
        for server in all_gateways:
            try:
                server.shutdown()
            except Exception:
                pass
            server.server_close()
        drain_timeout = config.server.shutdown_timeout
        deadline = time.monotonic() + drain_timeout
        drained = True
        for server in all_gateways:
            remaining = max(0.0, deadline - time.monotonic())
            if not server.wait_for_drain(remaining):
                drained = False
        if not drained:
            _LOG.warning("shutdown drain timed out; closing active connections")
            for server in all_gateways:
                server.abort_connections()
                server.wait_for_drain(1.0)
        gateway_thread.join(timeout=5.0)
        for thread in honeypot_threads:
            thread.join(timeout=5.0)
        if admin_thread is not None:
            admin_thread.join(timeout=5.0)
        gateway.close_all_runtimes()
        for signal_value, handler in previous_handlers.items():
            try:
                signal.signal(signal_value, handler)
            except (ValueError, OSError):
                pass
    return 0


def _diff(args: argparse.Namespace) -> int:
    try:
        current = load_config(Path(args.config))
        candidate = load_config(Path(args.candidate))
        _check_config(candidate)
    except ConfigError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2
    except (OSError, ValueError) as exc:
        print(f"configuration error ({type(exc).__name__})", file=sys.stderr)
        return 2

    report = build_config_diff(current, candidate)
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=True))
    else:
        _print_config_diff(report)
    return int(report["exit_code"])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="highwall", description="Fail-closed HTTP application firewall and reverse proxy.")
    parser.add_argument("--version", action="version", version=f"highwall {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)
    serve = subparsers.add_parser("serve", help="start the proxy")
    serve.add_argument("-c", "--config", required=True, help="path to the JSON configuration")
    serve.add_argument("-v", "--verbose", action="store_true", help="enable debug logging")
    check = subparsers.add_parser("check", help="validate configuration without listening")
    check.add_argument("-c", "--config", required=True, help="path to the JSON configuration")
    check.add_argument("-v", "--verbose", action="store_true", help="enable debug logging")
    check.add_argument(
        "--strict",
        action="store_true",
        help="exit 4 when the configuration has high-risk warnings",
    )
    inspect = subparsers.add_parser("inspect", help="print the effective configuration as JSON")
    inspect.add_argument("-c", "--config", required=True, help="path to the JSON configuration")
    diff = subparsers.add_parser(
        "diff",
        help="compare current and candidate configurations, including reload and security impact",
    )
    diff.add_argument("-c", "--config", required=True, help="path to the current JSON configuration")
    diff.add_argument("--candidate", required=True, help="path to the candidate JSON configuration")
    diff.add_argument("--json", action="store_true", help="emit a machine-readable JSON report")
    capabilities = subparsers.add_parser(
        "capabilities",
        help="print the declared L5/L7 protocol coverage manifest",
    )
    capabilities.add_argument("--json", action="store_true", help="emit a machine-readable JSON report")
    ops = subparsers.add_parser("ops", help="read-only Safe Ops planning and deny-by-default policy")
    ops_subparsers = ops.add_subparsers(dest="ops_command", required=True)
    ops_preview = ops_subparsers.add_parser("preview", help="evaluate a typed operation plan without executing it")
    ops_preview.add_argument("--plan", required=True, help="path to the JSON operation plan")
    ops_preview.add_argument(
        "--allow-root",
        action="append",
        help="absolute directory that path operations may reference; repeat for multiple roots",
    )
    ops_preview.add_argument("--json", action="store_true", help="emit a machine-readable JSON decision")
    init = subparsers.add_parser("init", help="write a compact deployment configuration")
    init.add_argument(
        "--base",
        help="merge explicitly provided fields into an existing configuration",
    )
    init.add_argument(
        "--upstream",
        help="upstream HTTP(S) URL without path (default without --base: http://127.0.0.1:8080)",
    )
    init.add_argument("--listen-host", help="proxy bind address (default without --base: 127.0.0.1)")
    init.add_argument("--listen-port", type=int, help="proxy bind port (default without --base: 18090)")
    init.add_argument(
        "--allowed-host",
        action="append",
        dest="allowed_hosts",
        help="allowed HTTP Host authority; repeat for multiple values",
    )
    init.add_argument(
        "--method",
        action="append",
        dest="methods",
        help="allowed HTTP method; repeat for multiple values",
    )
    init.add_argument(
        "--honeypot-preset",
        action="append",
        dest="honeypot_presets",
        help="built-in honeypot preset or template; repeat for multiple values",
    )
    init.add_argument("--no-honeypot", action="store_true", help="disable built-in honeypot templates")
    init.add_argument("--audit-path", help="audit path relative to the config")
    init.add_argument(
        "--mode",
        choices=("strict", "business-compatible", "business_compatible"),
        help="deployment baseline: strict (default) or business-compatible for legacy traffic",
    )
    init.add_argument("-o", "--output", help="output path (default: config.json, or the --base path)")
    init.add_argument("--force", action="store_true", help="replace an existing output file")
    init.add_argument("--print-config", action="store_true", help="also print the generated JSON")
    return parser


def _init(args: argparse.Namespace) -> int:
    try:
        if args.no_honeypot and args.honeypot_presets:
            raise ConfigError("--no-honeypot and --honeypot-preset are mutually exclusive")

        base_data = None
        if args.base:
            base_data, base_path = load_config_data(Path(args.base))
            load_config(base_path)
            output = Path(args.output).expanduser() if args.output else base_path
        else:
            output = Path(args.output).expanduser() if args.output else Path("config.json")
        if not output.is_absolute():
            output = Path.cwd() / output

        if base_data is None:
            scheme, host, port = parse_upstream_url(args.upstream or "http://127.0.0.1:8080")
            allowed_hosts = tuple(args.allowed_hosts or ("app.internal",))
            methods = tuple(method.upper() for method in (args.methods or ("GET", "HEAD", "POST")))
            if args.no_honeypot:
                initial_presets: tuple[str, ...] = ()
            else:
                initial_presets = tuple(args.honeypot_presets or ("common",))
            data = build_initial_config(
                upstream_scheme=scheme,
                upstream_host=host,
                upstream_port=port,
                listen_host=args.listen_host or "127.0.0.1",
                listen_port=args.listen_port if args.listen_port is not None else 18090,
                allowed_hosts=allowed_hosts,
                allowed_methods=methods,
                honeypot_presets=initial_presets,
                mode=args.mode or "strict",
                audit_path=args.audit_path or "audit.jsonl",
                base_dir=output.parent,
            )
        else:
            if args.upstream is None:
                upstream_scheme = upstream_host = None
                upstream_port = None
            else:
                upstream_scheme, upstream_host, upstream_port = parse_upstream_url(args.upstream)
            presets = tuple(args.honeypot_presets) if args.honeypot_presets is not None else None
            data = update_config_data(
                base_data,
                upstream_scheme=upstream_scheme,
                upstream_host=upstream_host,
                upstream_port=upstream_port,
                listen_host=args.listen_host,
                listen_port=args.listen_port,
                allowed_hosts=tuple(args.allowed_hosts) if args.allowed_hosts is not None else None,
                allowed_methods=(
                    tuple(method.upper() for method in args.methods)
                    if args.methods is not None
                    else None
                ),
                honeypot_presets=presets,
                disable_honeypot=args.no_honeypot,
                audit_path=args.audit_path,
                mode=args.mode,
                base_dir=output.parent,
            )
            ensure_stable_relative_paths(
                data,
                base_path=base_path,
                output_path=output,
            )
        written = write_initial_config(output, data, force=args.force)
        config = load_config(written)
    except ConfigError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"configuration error ({type(exc).__name__})", file=sys.stderr)
        return 2

    print(f"configuration written: {written}")
    print(f"  mode: {config.mode}")
    print(f"  upstream: {config.upstream.scheme}://{config.upstream.host}:{config.upstream.port}")
    print(f"  listen: {config.server.listen_host}:{config.server.listen_port}")
    print(f"  allowed hosts: {', '.join(config.policy.allowed_hosts)}")
    print(f"  methods: {', '.join(config.policy.allowed_methods)}")
    honeypot = config.policy.honeypot
    if honeypot.enabled:
        print(f"  honeypot: {len(honeypot.routes)} routes, ban_seconds={honeypot.ban_seconds:g}")
    else:
        print("  honeypot: disabled")
    print(f"next: python -m highwall check -c \"{written}\"")
    if args.print_config:
        print(json.dumps(data, indent=2, ensure_ascii=True))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    _configure_logging(getattr(args, "verbose", False))
    if args.command == "init":
        return _init(args)
    if args.command == "diff":
        return _diff(args)
    if args.command == "capabilities":
        return _capabilities(args)
    if args.command == "ops":
        if args.ops_command == "preview":
            return _ops_preview(args)
        parser.error("unknown ops command")
    try:
        config = load_config(Path(args.config))
    except ConfigError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2
    if args.command == "inspect":
        # The report omits secret values and environment references by construction.
        print(json.dumps(build_config_report(config), indent=2, ensure_ascii=True))  # codeql[py/clear-text-logging-sensitive-data]
        return 0
    if args.command == "check":
        try:
            print(_check_config(config))
        except ConfigError as exc:
            print(f"configuration error: {exc}", file=sys.stderr)
            return 2
        except (OSError, ValueError) as exc:
            print(f"configuration error ({type(exc).__name__})", file=sys.stderr)
            return 2
        warnings = audit_config(config)
        for warning in warnings:
            print(
                f"warning [{warning.severity}] {warning.path}: {warning.message}",
                file=sys.stderr,
            )
        high_risk = [warning for warning in warnings if warning.severity == "high"]
        if args.strict and high_risk:
            print(
                f"strict configuration check failed: {len(high_risk)} high-risk warning(s)",
                file=sys.stderr,
            )
            return 4
        return 0
    if args.command == "serve":
        try:
            return _serve(config, Path(args.config))
        except ConfigError as exc:
            print(f"configuration error: {exc}", file=sys.stderr)
            return 2
        except OSError as exc:
            print(f"startup error ({type(exc).__name__})", file=sys.stderr)
            return 1
    parser.error("unknown command")
    return 2
