# HighWall Agent Action Gateway

`agent-action-gateway` is a standalone, deterministic policy kernel for agent tool
actions. It evaluates a structured action request before a tool executes and returns:

- exit `0`: **allow** the tool call;
- exit `2`: **deny** the tool call;
- exit `3`: **require approval** before proceeding;
- exit `1`: invalid input, policy mismatch, unavailable audit, or operational failure.

Only exit `0` may execute the requested tool action. A policy failure, lock contention,
hash mismatch, or audit failure is never permission to continue.

This v0.1.0 project is the policy and evidence kernel, not yet an HTTP proxy or OS sandbox.
The agent host, MCP gateway, or tool broker must route every high-impact action through this
binary or its library before execution.

## Security Invariants

- `default_decision` must be `deny`; an allow-by-default policy is rejected.
- Any matching deny rule overrides matching allow and approval rules.
- Tenant mismatch and risk above the policy ceiling are denied before allow rules.
- Policy bytes must match a caller-pinned SHA-256.
- Unknown request/policy fields are rejected.
- Resource values are stored as SHA-256 in the audit record, not as raw paths.
- Audit records are sequential and hash-chained; writers use an exclusive lock file.
- If audit cannot be written, the command exits `1` and the action must not execute.

## Build and Test

```powershell
cargo test --locked
cargo build --release --locked
```

The binary is `target\release\agent-action-gateway.exe` on Windows.

## Evaluate an Action

```powershell
$policy = ".\config\policy.example.json"
$hash = (& .\target\release\agent-action-gateway.exe hash-policy --policy $policy).Trim()

& .\target\release\agent-action-gateway.exe evaluate `
  --policy $policy `
  --request .\examples\request-require-approval.json `
  --policy-sha256 $hash `
  --audit .\audit\agent-decisions.jsonl

# Verify the complete audit chain
& .\target\release\agent-action-gateway.exe verify-audit `
  --audit .\audit\agent-decisions.jsonl
```

The evaluation writes structured JSON to stdout containing the decision, matched rule,
approval ID when applicable, audit sequence, and audit record hash.

## Policy Examples

- `examples/request-read.json`: internal documentation read -> `allow`.
- `examples/request-require-approval.json`: confidential external post -> `require_approval`.
- `examples/request-deny.json`: destructive shell operation -> `deny`.

Policy matching and precedence are specified in
[docs/POLICY-LANGUAGE.md](docs/POLICY-LANGUAGE.md). Security boundaries are documented in
[docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) and
[docs/DEPLOYMENT-HARDENING.md](docs/DEPLOYMENT-HARDENING.md).

## Current Limitations

- No listener, model call, tool execution, or credential storage is implemented here.
- Approval ID generation is deterministic; an approval store and responder identity binding
  are separate required components.
- The hash chain detects local record modification but cannot prevent complete truncation by
  a caller with write access. Ship audit records promptly to an independent append-only store.
- Session-wide call, cost, and egress budgets require a stateful gateway around this kernel.
- Policy signature verification and key distribution are deployment controls not included in
  this MVP; pinning the policy SHA-256 is mandatory.

Licensed under Apache-2.0. See `LICENSE` and `NOTICE`.
