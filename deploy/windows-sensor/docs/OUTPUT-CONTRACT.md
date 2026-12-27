# Output Contract

The sensor appends UTF-8 LF-terminated JSON objects to a local JSONL file. Each line conforms
to `schema/process-event.schema.json` and contains exactly these fields:

| Field | Meaning |
|---|---|
| `source_event_id` | Stable per device, process ID, and process creation time |
| `observed_at` | Process creation time in UTC, not collection wall time |
| `event_type` | Always `process_activity` |
| `asset_id` | `asset-windows-` plus 12 lowercase SHA-256 hex characters of the lowercase computer name |
| `device_id` | `win-` plus 16 lowercase SHA-256 hex characters of the lowercase computer name |
| `user_id` | Empty, or `user-` plus 16 lowercase SHA-256 hex characters of `DOMAIN\User` |
| `parent_name` | Canonical lowercase parent process name when the parent is still present |
| `process_name` | Canonical lowercase process name, limited to 256 characters |
| `command_line_hash` | Empty, or lowercase SHA-256 of the complete command line |
| `technique_candidates` | Reserved array; v0.1.0 emits an empty array |

## Privacy Properties

- Raw command lines, executable paths, owner names, and computer names are not written.
- Identifier hashes are deterministic and not keyed. They are pseudonymous indicators, not
  anonymization against a party that can guess the original value.
- A deployment that requires stronger non-linkability must add an approved keyed identifier
  service or transform records before egress. Do not silently change hash semantics inside
  the v1 record contract.

## Collection State

- Without a state file, a normal run records the current process keys and emits no old events.
- `-IncludeExisting` emits recent current processes for validation only.
- New process identity is `ProcessId` plus UTC creation time.
- At most `MaxEvents` records are appended per run.
- State is replaced through `StateFile.tmp.<pid>` and an atomic move only after output succeeds.

## Failure Semantics

- Invalid limits fail before collection.
- If appending would exceed `MaxOutputBytes`, the process exits non-zero, appends nothing, and
  does not advance state.
- A failed run must be treated as a collector failure and alerted. Do not automatically delete
  state or output to make the next run pass.
- The consumer owns rotation. Rotate only after confirming every committed line was accepted
  by the downstream system.

## Optional Platform Envelope

HighWall Platform may wrap these source records in `highwall.apt.event.v1` for storage,
correlation, and query. That platform envelope is not required on the vendor host.
