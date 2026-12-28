#!/data/data/com.termux/files/usr/bin/sh
set -u

PREFIX="${PREFIX:-/data/data/com.termux/files/usr}"
HOME="${HOME:-/data/data/com.termux/files/home}"
export PATH="$PREFIX/bin:$PATH"
export LD_LIBRARY_PATH="$PREFIX/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

STATE_DIR="$HOME/.highwall"
PROBE_SCRIPT="$STATE_DIR/highwall-probe.sh"
PID_FILE="$STATE_DIR/probe.pid"
LOCK_FILE="$STATE_DIR/probe-start.lock"
SSHD_PID_FILE="$PREFIX/var/run/sshd.pid"
mkdir -p "$STATE_DIR"

if [ ! -x "$PROBE_SCRIPT" ]; then
    exit 1
fi

exec 9>"$LOCK_FILE"
if ! flock -n 9; then
    exit 0
fi

if [ -f "$STATE_DIR/enable-ssh" ] && [ -x "$PREFIX/bin/sshd" ]; then
    sshd_pid="$(cat "$SSHD_PID_FILE" 2>/dev/null || true)"
    case "$sshd_pid" in
        ''|*[!0-9]*) sshd_pid="" ;;
    esac
    if [ -z "$sshd_pid" ] || ! kill -0 "$sshd_pid" 2>/dev/null; then
        "$PREFIX/bin/sshd" >> "$STATE_DIR/boot.log" 2>&1 9>&- || true
    fi
fi

ALERT_RECEIVER_SCRIPT="$STATE_DIR/alert-receiver.py"
ALERT_RECEIVER_LOCK="$STATE_DIR/alert-receiver.lock"
if [ -f "$STATE_DIR/enable-alerts" ] &&
    [ -x "$PREFIX/bin/python" ] &&
    [ -f "$ALERT_RECEIVER_SCRIPT" ] &&
    flock -n "$ALERT_RECEIVER_LOCK" true 9>&-; then
    nohup "$PREFIX/bin/python" "$ALERT_RECEIVER_SCRIPT" \
        >> "$STATE_DIR/alert-receiver.log" 2>&1 9>&- &
fi

if [ -r "$PID_FILE" ]; then
    probe_pid="$(cat "$PID_FILE" 2>/dev/null || true)"
    case "$probe_pid" in
        ''|*[!0-9]*) ;;
        *)
            if kill -0 "$probe_pid" 2>/dev/null; then
                exit 0
            fi
            ;;
    esac
fi

"$PREFIX/bin/termux-wake-lock" >> "$STATE_DIR/boot.log" 2>&1 || true

nohup "$PROBE_SCRIPT" >> "$STATE_DIR/probe.log" 2>&1 9>&- &
exit 0
