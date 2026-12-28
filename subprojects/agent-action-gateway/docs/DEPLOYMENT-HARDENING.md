# Deployment Hardening

## Enforced Call Path

1. The agent requests a tool action.
2. A tool broker, MCP proxy, or API gateway converts it to the versioned request schema.
3. For local commands, invoke `agent-action-gateway execute ... -- <absolute-program>` so the
   gateway owns the spawn. For remote tools, use `evaluate` only inside a broker that cannot
   call the tool by any other path.
   For MCP stdio servers, invoke `mcp-proxy` with an administrator-owned tool map and make
   the direct downstream server unavailable to the agent.
4. Only exit `0` may continue/execute. Exit `2` is denied, exit `3` enters approval, exit `1`
   fails closed as a gateway error.
5. Preserve stdout decision evidence and ship the audit record outside the agent trust
   boundary.

The process must not be advisory logging placed after execution.

## Production Controls

- Store the binary and policies in an administrator-owned read-only directory.
- Pin the release binary hash and policy SHA-256 in the trusted broker configuration.
- Run as a dedicated low-privilege identity with write access only to the audit directory.
- Keep one audit writer per file; a stale `.lock` requires explicit operator verification.
- Block agent identities from modifying policy, binary, pinned hashes, and gateway arguments.
- Ship audit JSONL continuously to an append-only store the agent cannot edit.
- Use Windows AppLocker/WDAC, Linux application control, systemd hardening, containers, or
  equivalent controls around the broker.
- Deny the broker from exposing a listener unless a separately reviewed authenticated gateway
  is deployed.
- Pin `executable_sha256` only for narrow-purpose binaries and store them in a read-only
  administrator-owned directory; never allow general interpreters.
- Alert on exit 1, audit verification failure, lock contention, policy hash drift, repeated
  approval requests, and missing gateway records.

This component provides deterministic authorization and evidence. It does not replace EDR,
identity controls, least privilege, application sandboxing, or network egress filtering.
