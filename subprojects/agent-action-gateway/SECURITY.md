# Security Policy

The policy kernel is designed to fail closed. Denying a legitimate action is preferable to
allowing when policy hashes, schemas, audit state, or writer locks are invalid.

Do not weaken the default-deny invariant or place the decision call after a tool has already
executed. Report suspected bypasses through the
[independent repository's private security advisory channel](https://github.com/Fallen-leaves089/highwall-agent-action-gateway/security/advisories/new).
Include the binary version, policy hash, request shape, exit code, audit sequence, and
reproduction using synthetic data only.
