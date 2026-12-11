#!/usr/bin/env bash
# Stop the HighWall APT Workbench demo server.
#
# Usage:
#   bash subprojects/platform/scripts/stop_workbench_demo.sh
#   bash subprojects/platform/scripts/stop_workbench_demo.sh 18094

set -euo pipefail

PORT="${1:-18093}"

PIDS="$(lsof -ti tcp:"$PORT" 2>/dev/null || true)"
if [ -z "$PIDS" ]; then
    echo "nothing is listening on port $PORT"
    exit 0
fi

for pid in $PIDS; do
    kill "$pid" 2>/dev/null || true
    echo "stopped process $pid on port $PORT"
done
