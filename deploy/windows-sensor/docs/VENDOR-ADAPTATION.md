# Vendor Adaptation Guide

This project is intentionally forkable. The vendor owns the collection adapter; HighWall
owns the public record contract.

## Supported Extension Point

Replace `src/adapters/Win32Process.psm1`, specifically
`Get-HighWallWindowsProcessSnapshot`. It must return one object per process with:

```text
ProcessId
CreationDate
Name
ParentProcessId
ParentName
UserIdentity
CommandLine
NativeProcess       optional vendor-owned opaque handle
```

The adapter may call WMI/CIM, an approved EDR API, or a vendor event source. It must not add
network egress, require elevation, persist raw command lines, or modify the sensor core.
If the backend can resolve process ownership cheaply, expose
`Get-HighWallWindowsProcessOwner -Process <snapshot object>` and set `UserIdentity` during
snapshot creation only when the source already includes it. The core calls the resolver only
for records selected for emission; do not perform expensive per-owner lookups for every
process in the snapshot.

For short-lived process coverage, use or adapt `src/HighWall.ProcessEventSensor.ps1`. It is a
separate runtime mode because Windows requires administrator or delegated WMI-event privilege
for `Win32_ProcessStartTrace`. Keep that privilege explicit in the vendor threat model; never
add automatic UAC elevation or credential discovery to an adapter.

The core at `src/HighWall.ProcessSensor.ps1` owns:

- canonical name normalization;
- pseudonymous device, asset, user, and command-line hashes;
- exact output-field projection;
- event ordering and `MaxEvents`;
- output byte cap and fail-closed behavior;
- atomic state advancement.

Do not change these invariants in a vendor fork. If a new field or meaning is required,
publish a new schema identifier and coordinate a platform-side adapter change first.

## Adaptation Steps

1. Fork or copy this directory as an independent repository.
2. Replace only the collection adapter and declare any new sensitive inputs in review.
3. Keep the default local-only execution path and standard-user requirement.
4. Run `tests/verify-sensor.ps1` with Windows PowerShell 5.1.
5. Build `dist/HighWall.ProcessSensor.ps1` with `scripts/build-release.ps1` and publish its
   SHA-256 with the signed tag.
6. Add vendor-specific negative tests for denied permissions, service restart, source
   disconnection, and sensitive-field leakage.
7. Obtain security review, sign the release commit/tag, publish checksums, and pin the
   approved version in deployment automation.
8. Deploy only the self-contained release artifact using the controls in
   `DEPLOYMENT-HARDENING.md`.

## Non-Negotiable Release Checks

- No raw command line, executable path, secret, token, or owner identity in output or logs.
- No listener or outbound network call in the default sensor process.
- No automatic elevation or credential retrieval.
- Bounded event count and output bytes.
- Output-cap failure must not advance state.
- State replacement must remain atomic.
- A known created child process must appear, while a unique command-line marker must not.
- The compatibility wrapper and canonical source entrypoint must both parse and execute.
- A changed adapter that cannot satisfy these checks is not deployable.

## Defensive Deployment Requirement

Public source and forkability do not mean the deployed artifact may be weak or mutable.
Release engineering must ensure that the running account cannot edit the code it executes.
Install approved code in an administrator-owned read-only directory, enforce script signing
or WDAC/AppLocker, run under a dedicated low-privilege identity, restrict telemetry ACLs,
collect output promptly, and alert on failures. See `DEPLOYMENT-HARDENING.md`.
