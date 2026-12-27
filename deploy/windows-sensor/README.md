# HighWall Windows Process Sensor

This directory is a standalone, public-repository-ready vendor sensor project. It polls a
bounded Windows process snapshot and writes `highwall.apt.source.edr.v1` JSONL records.
It requires only built-in Windows PowerShell 5.1 and the CIM `Win32_Process` provider.

Snapshot mode does not require HighWall Platform, Python, Docker, Node, ClickHouse,
PostgreSQL, network access, an administrator account, or a kernel driver. The optional
event mode requires an explicitly assigned privileged WMI-event identity.

> This module provides process visibility. It is not an antivirus engine, an EDR driver,
> or a blocking control. See [docs/DEPLOYMENT-HARDENING.md](docs/DEPLOYMENT-HARDENING.md)
> for the minimum defensive controls that must accompany deployment.

## Project Layout

```text
deploy/windows-sensor/
  sensor.json                         machine-readable project and resource manifest
  poll-processes.ps1                  backward-compatible entrypoint
  src/
    HighWall.ProcessSensor.ps1        fixed normalization and emission core
    HighWall.ProcessEventSensor.ps1   optional privileged process-start adapter
    adapters/Win32Process.psm1        replaceable vendor collection adapter
  schema/process-event.schema.json    public event contract
  scripts/build-release.ps1           reproducible single-file release builder
  examples/                           sample event and optional platform manifest
  docs/                               contract, adaptation, hardening, validation
  tests/verify-sensor.ps1             dependency-free contract and security checks
```

## Quick Start

The default data directory is user-local:
`%LOCALAPPDATA%\HighWall\WindowsProcessSensor`.

```powershell
# Establish a baseline without emitting existing processes
powershell -NoProfile -ExecutionPolicy Bypass -File .\poll-processes.ps1

# One-shot validation with explicit bounded paths
powershell -NoProfile -ExecutionPolicy Bypass -File .\poll-processes.ps1 `
  -Output .\runtime\windows-edr.jsonl `
  -StateFile .\runtime\windows-process-state.json `
  -IncludeExisting -MaxEvents 20
```

For short-lived process coverage, deploy the optional event mode under a controlled
administrator or specifically delegated WMI-event identity:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\dist\HighWall.ProcessEventSensor.ps1 `
  -Output D:\highwall-data\windows-events.jsonl `
  -MaxWaitSeconds 300
```

Event mode uses `Win32_ProcessStartTrace`, runs continuously, and records process starts
even when the process exits immediately. It never self-elevates; Windows denies subscription
registration to a default standard user. If a process already exited, user and command-line
hash remain empty rather than being fabricated.

New integrations may call `src/HighWall.ProcessSensor.ps1` directly. The root
`poll-processes.ps1` wrapper preserves the path used by earlier HighWall releases.

Build the self-contained deployment artifact after changes:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-release.ps1
```

The output contains `dist\HighWall.ProcessSensor.ps1`,
`dist\HighWall.ProcessEventSensor.ps1`, and `dist\SHA256SUMS`. The snapshot sensor combines
the reviewed core and selected adapter into one file; `dist` is never committed. Deploy only
a signed artifact and pinned checksum, not a writable source checkout.

## Vendor Adaptation

Fork the project and replace the collection adapter at
`src/adapters/Win32Process.psm1`. Keep the core's public data contract, privacy projection,
output bounds, and state transition rules unchanged unless a reviewed protocol version is
published.

Read [docs/VENDOR-ADAPTATION.md](docs/VENDOR-ADAPTATION.md) before changing the adapter.
The deployable build must pass:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\verify-sensor.ps1
```

On a controlled privileged test host, also validate short-lived event coverage:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\verify-event-sensor.ps1
```

The check covers PowerShell parsing, adapter fields, baseline behavior, a real child process,
the event schema, `MaxEvents`, raw command-line non-disclosure, output-cap fail-closed
behavior, and state non-advancement.

The non-destructive adversary simulation covers live/short-lived discovery, benign registry
mutation visibility, process bursts, output exhaustion, corrupt state, and release tampering:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\adversary-simulation.ps1 `
  -ReleasePath .\dist\HighWall.ProcessSensor.ps1
```

It is an authorized local behavioral test. It does not dump credentials, create real
persistence, contact external targets, or perform lateral movement.

## Security Baseline

- Default collection is local-only and creates no listener or outbound connection.
- Default limits are `MaxEvents=100` and `MaxOutputBytes=50 MiB`.
- Raw command lines, executable paths, and owner names are not emitted.
- Approaching the output cap fails closed without advancing state.
- State is written through a temporary file and replaces the prior state atomically.
- Snapshot mode runs as a standard user and never requests elevation.
- Event mode requires an explicitly assigned privileged WMI identity and never self-elevates.

A production deployment must additionally use a signed immutable build, an administrator
owned read-only installation directory, a dedicated low-privilege account, ACL-protected
output/state, code-integrity policy, immediate log collection, and monitoring for failures.
These controls are mandatory; see [docs/DEPLOYMENT-HARDENING.md](docs/DEPLOYMENT-HARDENING.md).

## Reference Validation

Version 0.1.1 was tested in a clean Windows 11 Enterprise Evaluation VMware guest as
non-admin `vendor`. Snapshot mode observed a created child process and produced 11 records;
baseline and incremental runs used 112.49 MiB and 123.68 MiB peak working set. Privileged
event mode captured a unique short-lived executable and passed output-cap failure testing.

Those values are above the 100 MiB modular design target. The project therefore documents
the resource gap instead of claiming that the reference poller is the final low-resource
production sensor. See [docs/VALIDATION.md](docs/VALIDATION.md).

## Platform Integration

Platform ingestion is optional and belongs on the platform side. The sensor never installs
a collector, database, console, or message bus on a vendor host.
[examples/platform-connector.example.json](examples/platform-connector.example.json)
illustrates one HighWall Platform manifest; vendors may instead forward JSONL through their
approved log pipeline.

Licensed under Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
