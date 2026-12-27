# Reference Validation

## Environment

- Microsoft Windows 11 Enterprise Evaluation 26H2 en-US, version 10.0.26300.
- Clean VMware Workstation guest, 4 vCPU, 4 GiB RAM.
- Built-in Windows PowerShell 5.1.26100.9444.
- Standard user `HIGHWALLVENDOR\vendor`, `is_admin=false`.
- No HighWall Platform, Python, Node, Docker, ClickHouse, PostgreSQL, Git, or database
  clients installed. The Windows built-in `curl.exe` and `wsl.exe` launcher entry were
  present but no platform component used them.

## Results

| Check | Result |
|---|---|
| Release deployment unit | One reproducible self-contained PowerShell file |
| Baseline exit | 0 |
| Baseline duration / peak working set | 7.75 s / 111.62 MiB |
| Incremental exit | 0 |
| Incremental duration / peak working set | 4.25 s / 115.34 MiB |
| Created child process | `cmd.exe` PID 6916 observed |
| Output | 10 events, 3,939 bytes |
| Reproducible single-file release build | 0.43 s; 7,962-byte artifact |
| Platform connector | accepted 10, duplicates 0, DLQ 0, backlog 0 |
| ClickHouse | 10 records for `windows-process-vm` |
| Workbench | 10 matched, including the created `cmd.exe` event |

## Known Gap

The reference poller starts a full Windows PowerShell process for each snapshot. Its measured
111.62-115.34 MiB peak exceeds the project's 100 MiB default resource target. It is suitable
as a dependency-free compatibility baseline, but vendors requiring low steady-state resource
use should replace the adapter with an approved event-subscription or native telemetry source
and repeat resource/security validation.

This single-VM result does not prove physical-device, domain-policy, EDR-coexistence, high
process-churn, long-duration, or cross-host HA behavior.

The dependency-free verification suite separately checks the current source project and its
single-file release artifact on the development Windows host: parser success, adapter
contract, baseline, child-process observation, public fields, raw command-line
non-disclosure, `MaxEvents=1`, output-cap fail-closed behavior, and unchanged state after a
refused append.

An ATT&CK-aligned, non-destructive adversary simulation additionally found:

- a long-running discovery process was observed;
- a short-lived discovery process that exited before polling was missed;
- a benign registry mutation was not visible beyond the process that made it;
- a 12-process burst was bounded to 3 records by `MaxEvents`, and a later poll recovered
  23 pending records;
- output-cap exhaustion and corrupt state failed closed;
- external SHA-256 comparison detected release tampering, while runtime code did not
  self-authenticate.

These findings confirm that snapshot polling is partial visibility. ETW/EDR telemetry,
registered code integrity, protected ACLs, and prompt central collection are required for
stronger coverage.
