# HighWall Agent Action Gateway

`agent-action-gateway` is a standalone, deterministic policy kernel and local command
execution broker for agent tool actions. It evaluates a structured action request before a
tool executes and returns:

- exit `0`: **allow** the tool call;
- exit `2`: **deny** the tool call;
- exit `3`: **require approval** before proceeding;
- exit `1`: invalid input, policy mismatch, unavailable audit, or operational failure.

Only exit `0` may execute the requested tool action. A policy failure, lock contention,
hash mismatch, or audit failure is never permission to continue.

The `execute` command evaluates and audits the request, and only then starts the supplied
local program when the decision is `allow`. The matched allow rule must pin the executable's
SHA-256 and the program path must be absolute. Deny, approval-required, policy errors, and
unbound allow rules never start the child process.

The `mcp-proxy` command wraps a downstream MCP stdio server. It forwards only JSON-RPC
`tools/call` requests that pass the trusted tool map, policy, and audit path; other valid
JSON-RPC messages pass through unchanged.

This is not yet an HTTP proxy or OS sandbox. High-impact tool actions must be changed to
route through this binary; tools that remain directly callable by the agent can bypass it.

## Standalone Repository And HighWall Relationship

This project is independently published at
[Fallen-leaves089/highwall-agent-action-gateway](https://github.com/Fallen-leaves089/highwall-agent-action-gateway)
and is developed under `subprojects/agent-action-gateway` in
[HighWall](https://github.com/Fallen-leaves089/highwall). It has its own Rust build, tests,
license, schemas and release boundary; it does not import the HighWall runtime or platform
packages.

The relationship is the versioned `highwall.agent-decision-audit.v1` contract. A deployment
may run this gateway alone, or route its append-only audit records to HighWall Platform with
`source_type=agent` for detection, investigation and Campaign correlation. Installing or
stopping the standalone gateway does not install or stop the HighWall Platform stack.

## Security Invariants

- `default_decision` must be `deny`; an allow-by-default policy is rejected.
- Any matching deny rule overrides matching allow and approval rules.
- Tenant mismatch and risk above the policy ceiling are denied before allow rules.
- Policy bytes must match a caller-pinned SHA-256.
- Unknown request/policy fields are rejected.
- Resource values are stored as SHA-256 in the audit record, not as raw paths.
- Audit records are sequential and hash-chained; writers use an exclusive lock file.
- If audit cannot be written, the command exits `1` and the action must not execute.
- Local execution requires an allow rule with a matching absolute `executable_sha256`.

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

Local command execution uses the same policy and audit gates:

```powershell
& .\target\release\agent-action-gateway.exe execute `
  --policy $policy `
  --request .\examples\request-read.json `
  --policy-sha256 $hash `
  --audit .\audit\agent-decisions.jsonl `
  -- C:\ApprovedTools\narrow-read-helper.exe --resource C:\Srv\Docs\report.txt
```

The matched allow rule must contain the approved executable's `executable_sha256`.
Do not bind general-purpose shells, script interpreters, or tools whose arguments can change
the operation to a broad allow rule.

MCP stdio proxy:

```powershell
& .\target\release\agent-action-gateway.exe mcp-proxy `
  --policy $policy `
  --policy-sha256 $hash `
  --audit .\audit\mcp-decisions.jsonl `
  --tool-map .\config\mcp-tool-map.example.json `
  --tenant-id tenant-demo `
  --agent-id research-agent `
  --agent-version 1.0.0 `
  --session-id session-001 `
  --principal-id user:alice `
  -- C:\ApprovedMcpServers\tools-server.exe --stdio
```

See [docs/MCP-PROXY.md](docs/MCP-PROXY.md) for trusted tool mapping, JSON-RPC errors, and
transport limits.

## Policy Examples

- `examples/request-read.json`: internal documentation read -> `allow`.
- `examples/request-require-approval.json`: confidential external post -> `require_approval`.
- `examples/request-deny.json`: destructive shell operation -> `deny`.

Policy matching and precedence are specified in
[docs/POLICY-LANGUAGE.md](docs/POLICY-LANGUAGE.md). Security boundaries are documented in
[docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) and
[docs/DEPLOYMENT-HARDENING.md](docs/DEPLOYMENT-HARDENING.md).

## Current Limitations

- No listener, model call, HTTP proxy, or credential storage is implemented here.
- MCP stdio `tools/call` mediation is implemented; Streamable HTTP/SSE transport is not.
- Local command arguments are not policy-matched yet; bind only narrow-purpose executables
  whose invocation cannot escape the reviewed operation.
- Approval ID generation is deterministic; an approval store and responder identity binding
  are separate required components.
- The hash chain detects local record modification but cannot prevent complete truncation by
  a caller with write access. Ship audit records promptly to an independent append-only store.
- Session-wide call, cost, and egress budgets require a stateful gateway around this kernel.
- Policy signature verification and key distribution are deployment controls not included in
  this MVP; pinning the policy SHA-256 is mandatory.

Licensed under Apache-2.0. See `LICENSE` and `NOTICE`.
