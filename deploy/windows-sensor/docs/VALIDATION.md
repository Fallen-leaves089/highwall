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
| Baseline duration / peak working set | 7.62 s / 112.49 MiB |
| Incremental exit | 0 |
| Incremental duration / peak working set | 4.59 s / 123.68 MiB |
| Created child process | `cmd.exe` PID 9608 observed |
| Output | 11 events, 4,270 bytes |
| Release artifacts | Snapshot 8,504 bytes; event mode 7,456 bytes |
| Privileged event mode | passed; unique short-lived executable observed; cap failed closed |
| Platform connector | accepted 10, duplicates 0, DLQ 0, backlog 0 |
| ClickHouse | 10 records for `windows-process-vm` |
| Workbench | 10 matched, including the created `cmd.exe` event |

## Known Gap

The snapshot poller starts a full Windows PowerShell process for each snapshot. Its measured
112.49-123.68 MiB peak exceeds the project's 100 MiB default resource target. It is suitable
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

Version 0.1.1 moved per-process owner resolution to selected records only. On the
high-process-count development host this reduced a baseline/incremental run from roughly
40-60 seconds to 0.6-1.4 seconds, while peak working set measured 145-155 MiB there. The
clean VM is dominated by PowerShell and CIM startup, so its 7.5-second baseline was not
materially faster.

The optional privileged event mode was verified separately in the clean VM. It subscribed
to `Win32_ProcessStartTrace`, captured a uniquely named executable that exited immediately,
emitted five contract-conforming events in that run, and failed closed when the output cap
was already exhausted. Event mode is not available to a default standard user and does not
attempt to elevate. The verified event artifact was 7,456 bytes with SHA-256
`0615c57f5359ee970631047db27e96c2e33c93839371b5025d74686413845ab9`.
