"""Command line entry point for the console API.

Usage::

    python -m highwall_console_api
    python -m highwall_console_api --port 18093
"""

from __future__ import annotations

import argparse
import sys

from .config import Settings, SettingsError


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="highwall-console-api", description="Run the HighWall APT Workbench console API.")
    parser.add_argument("--host", default=None, help="Interface to bind. Demo mode only allows loopback addresses.")
    parser.add_argument("--port", type=int, default=None, help="TCP port to bind.")
    parser.add_argument("--mode", default=None, choices=["demo", "live"], help="Override WORKBENCH_MODE.")
    parser.add_argument("--fixture-dir", default=None, help="Override WORKBENCH_FIXTURE_DIR.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    import os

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


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
