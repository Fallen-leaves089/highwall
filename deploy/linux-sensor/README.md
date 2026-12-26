# HighWall Linux Process Sensor

This standalone Linux vendor-host sensor reads `/proc` and writes canonical EDR JSONL
records. It requires only Bash, coreutils and awk available in a base Ubuntu/Debian image.
It does not require Python, Docker, ClickHouse, PostgreSQL, PowerShell or the platform core.

```bash
./poll-processes.sh \
  --output /var/tmp/highwall/linux-edr.jsonl \
  --state-file /var/tmp/highwall/linux-process-state.keys

# Include recent processes for a one-shot validation
./poll-processes.sh --include-existing --max-events 20
```

The first normal run records the current process keys without emitting old processes.
Subsequent runs emit newly observed process identities. Device, user and command-line data
are hashed or sanitized; raw command lines are never written. The default output cap is
50 MiB. Reaching it fails closed without advancing the process state.

For the minimal compatibility test, copy only this script into a clean Linux VM/WSL
distribution, run it as a non-root user, and send the resulting JSONL to the platform later.
The vendor host does not need the platform runtime.
