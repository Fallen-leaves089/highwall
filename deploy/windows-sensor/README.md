# HighWall Windows Process Sensor

This optional lab sensor polls `Win32_Process` snapshots and writes canonical
`highwall.apt.source.edr.v1` JSONL records. It requires no administrator rights and does not
persist raw command lines or executable paths.

```powershell
# Establish a baseline without emitting existing processes
powershell -NoProfile -ExecutionPolicy Bypass -File .\deploy\windows-sensor\poll-processes.ps1

# On a one-shot lab run, include recent processes
powershell -NoProfile -ExecutionPolicy Bypass -File .\deploy\windows-sensor\poll-processes.ps1 `
  -IncludeExisting -MaxEvents 20
```

The output is `D:\highwall-runtime\platform-lab\sources\windows-edr.jsonl`; the state file is
`windows-process-state.json`. Each process event contains hashed device and user identifiers,
process and parent names, and a SHA-256 command-line digest.
The source file has a default 50 MiB hard cap. Reaching it fails closed without advancing the
process state or silently dropping events; consume and rotate the file before continuing.

To send canonical records directly to the lab ClickHouse store, place
`connectors.example.json` beside the source file as `connectors.json`, then run:

```powershell
$env:CLICKHOUSE_PASSWORD = "<lab ClickHouse password>"
python -m highwall_platform run-connectors `
  --manifest D:\highwall-runtime\platform-lab\sources\connectors.json `
  --state-database D:\highwall-runtime\platform-lab\sources\windows-state.sqlite3 `
  --event-store clickhouse `
  --clickhouse-url http://127.0.0.1:18124 `
  --clickhouse-database highwall `
  --clickhouse-user highwall `
  --clickhouse-password-env CLICKHOUSE_PASSWORD `
  --clickhouse-allow-insecure-http `
  --once --json
```

The direct ClickHouse sink uses the same durable cursor, dead-letter and connector-health
semantics as the SQLite connector. This sensor is process-snapshot polling, not an EDR driver
and not a substitute for Defender/EDR telemetry.
