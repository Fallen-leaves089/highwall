# Deployment Hardening

The reference sensor is a visibility component, not a standalone prevention boundary.
Strong defense requires the sensor plus operating-system controls, an EDR/allowlisting
control, a protected collection identity, and a monitored delivery path.

## Fast Deployment Path

The approved release is one self-contained PowerShell file. Deployment does not run an
installer, register a service or driver, create a listener, fetch packages, or edit Windows
security settings.

1. Verify the approved release checksum and signature.
2. Copy `HighWall.ProcessSensor.ps1` to an administrator-owned read-only directory.
3. Create the data directory and apply the sensor/transport ACLs.
4. Add one command to the existing enterprise scheduler using explicit `-Output` and
   `-StateFile` paths.
5. Collect the JSONL through the approved log pipeline and alert on failure, staleness, and
   cap exhaustion.
6. Roll back by switching the pinned release path; preserve state and committed output.

Reference build time on the development host was 0.43 seconds. Runtime deployment is a file
copy plus one scheduled command. Do not add bespoke installers unless the target platform
requires them.

## Environment Adaptation

| Environment | Recommended placement | Required adaptation |
|---|---|---|
| Interactive workstation | Default per-user `%LOCALAPPDATA%` data | Keep standard-user execution and local collection |
| Shared/domain server | Explicit administrator-protected `ProgramData` data path | Dedicated low-privilege service identity and ACL |
| Air-gapped network | Explicit local data path | Approved offline transfer and destruction/retention policy |
| High process churn | Same event contract | Replace the polling adapter with an approved event source; do not raise limits blindly |
| Lower resource budget | Same event contract | Use native/event-subscription adapter and repeat resource validation |

The fixed core, JSON schema, and offline test suite make these deployments compatible without
installing platform components on the server.

Event mode is the supported privileged path for short-lived process coverage. Grant it only
to a dedicated WMI-event identity, or use an approved EDR source, never an interactive
administrator account. It does not self-elevate. Standard-user hosts should keep snapshot
mode and treat its sampling interval as a declared visibility limitation.

## Failure and Attack Resilience

- Platform outage cannot block collection because the reference sensor makes no network call.
- New-process spikes remain bounded by `MaxEvents`; unselected new identities remain pending
  for later runs instead of being marked complete.
- Reaching the output cap fails closed, leaves the protected output unchanged, and does not
  advance state.
- Corrupt or unreadable state fails the run rather than silently creating a new baseline.
- Missing privilege or CIM failure cannot turn into fabricated events.
- Raw command lines containing secrets or adversarial input are reduced to a SHA-256 digest.
- Tampering by the same user is not prevented locally. Use an immutable directory, a dedicated
  account, protected ACLs, signed releases, prompt central collection, and EDR tamper
  protection.

These properties keep the sensor from amplifying an attack into resource exhaustion or false
success. They do not prove that a server remains protected without the host-security controls
below.

## Mandatory Controls

1. **Immutable approved build**
   - Deploy a signed commit/tag and record its SHA-256.
   - Build `dist\HighWall.ProcessSensor.ps1` from that reviewed tag and deploy only the
     resulting self-contained file.
   - Install under an administrator-owned directory that the sensor account cannot modify.
   - Enforce AllSigned PowerShell policy, WDAC, AppLocker, or an equivalent allowlist.
   - The sensor and adapter modules must come from the same approved release.

2. **Least privilege**
   - Use a dedicated low-privilege account.
   - Do not grant administrator rights, debug privilege, SeLoadDriver, or domain credentials.
   - Block interactive logon unless explicitly required by the collection platform.
   - The default sensor needs no inbound listener and no outbound network access.

3. **Protected data at rest**
   - Put output and state in a dedicated directory.
   - Grant modify access only to the sensor identity and the approved local transport process.
   - Deny broad Users/Everyone write access and inherited ACL leakage.
   - Do not place output in a web root, shared writable directory, or user profile that a
     lower-assurance process can replace.
   - Treat event files and state as sensitive security telemetry.

4. **Tamper-resistant delivery**
   - Collect or forward committed JSONL promptly to a host the vendor account cannot alter.
   - Rotate only after downstream acceptance of the previous file.
   - Keep state owned by the sensor and protect it from other local identities.
   - Monitor connector lag and detect deletion/replacement of the output or state.

5. **Operational detection**
   - Alert on non-zero exit, missing scheduled runs, stale state, repeated baseline resets,
     output approaching 50 MiB, and rejected downstream records.
   - Record script hash, sensor version, account, host, task result, and completion time in
     enterprise telemetry. Do not record raw process command lines in that wrapper metadata.
   - Test restore/rollback and key rotation before production rollout.

6. **Host defense remains required**
   - Apply OS patching, Credential Guard/device encryption where supported, Defender or an
     approved EDR, application control, logging, backup, and network restrictions.
   - This process poller does not block execution. Blocking and response belong to the
     selected EDR/platform control plane.
   - Treat the sensor as one telemetry control in a defense-in-depth architecture. It cannot
     promise protection against every environment, exploit, identity attack, or privileged
     adversary on its own.

## Required Deployment Review

Before rollout, record:

- exact sensor version and hash;
- adapter owner and data source;
- executable/install path and ACL;
- service/scheduled-task identity and privileges;
- output/state paths and ACL;
- network rule proving no required egress;
- collection destination and maximum undelivered interval;
- alert thresholds and rollback version;
- proof that `tests/verify-sensor.ps1` passed in Windows PowerShell 5.1.

Any fork that requires elevation, a kernel component, network credentials, or a loosening of
the event contract must go through a new security review and must not reuse the reference
release's approved hash.
