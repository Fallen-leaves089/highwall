# Security Policy

## Security Model

- The reference sensor runs with standard-user rights and exposes no network endpoint.
- It emits pseudonymous process metadata and hashes command lines; it does not emit raw
  command lines or executable paths.
- Deterministic hashes are pseudonymous, not encryption or anonymization.
- A local administrator or a compromised account with write access to code, state, or output
  can tamper with the reference sensor. Production deployments must apply immutable code,
  least privilege, protected data ACLs, code integrity, prompt collection, and monitoring.
- The sensor does not block malicious execution and is not a replacement for EDR,
  antivirus, application control, or operating-system hardening.

## Reporting

When this directory is published as an independent repository, report vulnerabilities
through that repository's private security-advisory channel. Include the sensor version,
adapter revision, Windows version, reproduction steps, and whether sensitive data or
tamper bypass is involved. Do not attach real command lines, credentials, or production
telemetry.
