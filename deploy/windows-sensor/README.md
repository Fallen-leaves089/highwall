# HighWall Windows Process Sensor

This directory is a standalone, public-repository-ready vendor sensor project. It polls a
bounded Windows process snapshot and writes `highwall.apt.source.edr.v1` JSONL records.
It requires only built-in Windows PowerShell 5.1 and the CIM `Win32_Process` provider.

The project does not require HighWall Platform, Python, Docker, Node, ClickHouse,
PostgreSQL, network access, an administrator account, or a kernel driver.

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

New integrations may call `src/HighWall.ProcessSensor.ps1` directly. The root
`poll-processes.ps1` wrapper preserves the path used by earlier HighWall releases.

Build the self-contained deployment artifact after changes:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-release.ps1
```

The output is `dist\HighWall.ProcessSensor.ps1`. It combines the reviewed core and selected
adapter into one file; `dist` is never committed. Deploy only that signed file, not a
writable source checkout.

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
- The reference code runs as a standard user and never requests elevation.

A production deployment must additionally use a signed immutable build, an administrator
owned read-only installation directory, a dedicated low-privilege account, ACL-protected
output/state, code-integrity policy, immediate log collection, and monitoring for failures.
These controls are mandatory; see [docs/DEPLOYMENT-HARDENING.md](docs/DEPLOYMENT-HARDENING.md).

## Reference Validation

The v0.1.0 reference was tested in a clean Windows 11 Enterprise Evaluation VMware guest as
non-admin `vendor`. It observed a created child process and produced 10 canonical records.
Baseline and incremental runs used 111.62 MiB and 115.34 MiB peak working set.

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
