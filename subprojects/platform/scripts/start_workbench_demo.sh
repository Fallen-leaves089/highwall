#!/usr/bin/env bash
# Start the HighWall APT Workbench in demo mode.
#
# The demo mode needs no database, no message bus and no container. The script
# builds the console when the bundle is missing and then serves the console and
# the API from one loopback process.
#
# Usage:
#   bash subprojects/platform/scripts/start_workbench_demo.sh
#   bash subprojects/platform/scripts/start_workbench_demo.sh --skip-build

set -euo pipefail

SKIP_BUILD=0
for argument in "$@"; do
    case "$argument" in
        --skip-build) SKIP_BUILD=1 ;;
        *) echo "unknown argument: $argument" >&2; exit 2 ;;
    esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PLATFORM_ROOT="$(dirname "$SCRIPT_DIR")"
CONSOLE_ROOT="$PLATFORM_ROOT/console"
API_ROOT="$PLATFORM_ROOT/console-api"
DIST_ROOT="$CONSOLE_ROOT/dist"

if [ ! -d "$API_ROOT/highwall_console_api" ]; then
    echo "the console API package was not found in $API_ROOT" >&2
    exit 2
fi

if [ "$SKIP_BUILD" -eq 0 ] && [ ! -f "$DIST_ROOT/index.html" ]; then
    echo "building the workbench console..."
    (cd "$CONSOLE_ROOT" && npm ci && npm run build)
fi

export WORKBENCH_MODE=demo
export WORKBENCH_API_LISTEN=127.0.0.1
export WORKBENCH_API_PORT=18093
export WORKBENCH_RESPONSE_EXECUTOR=simulated
if [ -f "$DIST_ROOT/index.html" ]; then
    export WORKBENCH_CONSOLE_DIST="$DIST_ROOT"
fi

echo "workbench demo: http://127.0.0.1:18093/ (API under /api/v1)"
cd "$API_ROOT"
exec python -m highwall_console_api
