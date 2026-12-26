#!/data/data/com.termux/files/usr/bin/sh
set -u

PREFIX="${PREFIX:-/data/data/com.termux/files/usr}"
export PATH="$PREFIX/bin:$PATH"

CONFIG="${HIGHWALL_PROBE_CONFIG:-$HOME/.highwall/probe.conf}"
if [ ! -r "$CONFIG" ]; then
    echo "HighWall probe config is missing or unreadable: $CONFIG" >&2
    exit 1
fi

. "$CONFIG"

: "${ENDPOINT:?ENDPOINT is required}"
: "${INTERVAL_SECONDS:=30}"
: "${TIMEOUT_SECONDS:=5}"
: "${FAILURE_THRESHOLD:=3}"
: "${TRUSTED_SUBNET_PREFIX:=}"
: "${LOG_FILE:=$HOME/.highwall/probe.log}"
: "${STATUS_FILE:=$HOME/.highwall/status}"

mkdir -p "$(dirname "$LOG_FILE")" "$(dirname "$STATUS_FILE")"

PROBE_LOCK="${HIGHWALL_PROBE_LOCK:-$HOME/.highwall/probe.lock}"
PROBE_PID_FILE="${HIGHWALL_PROBE_PID_FILE:-$HOME/.highwall/probe.pid}"
exec 8>"$PROBE_LOCK"
if ! flock -n 8; then
    exit 0
fi
echo "$$" > "$PROBE_PID_FILE"

log() {
    printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ 8>&-)" "$*" >> "$LOG_FILE"
}

notify() {
    title="$1"
    content="$2"
    priority="$3"
    if command -v termux-notification >/dev/null 2>&1; then
        termux-notification \
            --id highwall-probe \
            --title "$title" \
            --content "$content" \
            --priority "$priority" \
            --sound \
            --vibrate "800,300,800" >/dev/null 2>&1 8>&- || log "notification failed"
    else
        log "termux-notification is unavailable"
    fi
}

write_status() {
    temporary="${STATUS_FILE}.tmp.$$"
    printf 'checked_at=%s state=%s http_status=%s failures=%s endpoint=%s\n' \
        "$checked_at" "$state" "$http_status" "$failures" "$ENDPOINT" > "$temporary"
    mv "$temporary" "$STATUS_FILE"
}

network_is_trusted() {
    if [ -z "$TRUSTED_SUBNET_PREFIX" ]; then
        return 0
    fi
    /system/bin/ip -4 addr show wlan0 2>/dev/null |
        grep -F "inet $TRUSTED_SUBNET_PREFIX" >/dev/null 2>&1
}

if [ -f "$LOG_FILE" ]; then
    log_bytes="$(wc -c < "$LOG_FILE" 8>&- | tr -d ' ' 8>&-)"
    if [ "$log_bytes" -gt 262144 ]; then
        tail -n 200 "$LOG_FILE" 8>&- > "${LOG_FILE}.tmp" &&
            mv "${LOG_FILE}.tmp" "$LOG_FILE" 8>&-
    fi
fi

failures=0
state=unknown
down_since=0
log "probe started endpoint=$ENDPOINT interval=${INTERVAL_SECONDS}s"

while :; do
    epoch="$(date +%s 8>&-)"
    checked_at="$(date -u +%Y-%m-%dT%H:%M:%SZ 8>&-)"
    if ! network_is_trusted; then
        if [ "$state" != "paused" ]; then
            log "probe paused outside trusted wireless network"
            state=paused
            failures=0
            down_since=0
        fi
        http_status="paused"
        write_status
        sleep "$INTERVAL_SECONDS" 8>&-
        continue
    fi
    http_status="$(curl -sS --max-time "$TIMEOUT_SECONDS" -o /dev/null \
        -w '%{http_code}' "$ENDPOINT" 2>/dev/null 8>&-)" || http_status="000"
    [ -n "$http_status" ] || http_status="000"

    if [ "$http_status" = "200" ]; then
        if [ "$state" = "down" ]; then
            outage_seconds=$((epoch - down_since))
            log "recovered status=200 outage_seconds=$outage_seconds"
            notify "HighWall recovered" \
                "Readiness recovered after ${outage_seconds}s. Endpoint: $ENDPOINT. Checked: $checked_at." \
                default
        elif [ "$state" = "degraded" ]; then
            log "recovered before threshold status=200"
        elif [ "$state" = "paused" ]; then
            log "probe resumed on trusted wireless network"
        elif [ "$state" = "unknown" ]; then
            log "healthy status=200"
        fi
        failures=0
        state=healthy
    else
        failures=$((failures + 1))
        if [ "$failures" -ge "$FAILURE_THRESHOLD" ] && [ "$state" != "down" ]; then
            state=down
            down_since="$epoch"
            log "outage status=$http_status consecutive_failures=$failures"
            notify "HighWall unavailable" \
                "${failures} consecutive probes failed with HTTP ${http_status}. Endpoint: $ENDPOINT. Since: $checked_at." \
                max
        elif [ "$state" != "down" ]; then
            state=degraded
            log "probe failure status=$http_status consecutive_failures=$failures"
        fi
    fi

    write_status
    sleep "$INTERVAL_SECONDS" 8>&-
done
