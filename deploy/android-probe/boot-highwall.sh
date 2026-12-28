#!/data/data/com.termux/files/usr/bin/sh
set -u

PREFIX="${PREFIX:-/data/data/com.termux/files/usr}"
export PATH="$PREFIX/bin:$PATH"
export LD_LIBRARY_PATH="$PREFIX/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

STATE_DIR="$HOME/.highwall"
exec "$STATE_DIR/job-start-highwall.sh"
