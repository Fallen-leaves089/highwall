# MCP stdio Proxy

`mcp-proxy` places deterministic HighWall policy between an MCP client and a downstream MCP
server using newline-delimited JSON-RPC over stdio.

## Invocation

```powershell
& .\agent-action-gateway.exe mcp-proxy `
  --policy .\config\policy.example.json `
  --policy-sha256 <pinned-policy-sha256> `
  --audit .\audit\mcp-decisions.jsonl `
  --tool-map .\config\mcp-tool-map.example.json `
  --tenant-id tenant-demo `
  --agent-id research-agent `
  --agent-version 1.0.0 `
  --session-id session-001 `
  --principal-id user:alice `
  -- C:\ApprovedMcpServers\tools-server.exe --stdio
```

The identity flags, policy path/hash, audit path, tool map, and downstream server are
trusted launcher input. The agent may control only MCP messages passing through stdin.

## Tool Mapping

The administrator-owned map fixes `operation`, `risk`, `destination`,
`data_classification`, and either `resource_argument` or `fixed_resource` for every exact
MCP tool name. An optional `destination_argument` may override the fixed destination.
Tool names not present in the map are denied.

```json
{
  "schema_version": "highwall.mcp-action-map.v1",
  "tools": {
    "filesystem": {
      "operation": "read",
      "risk": "low",
      "destination": "local",
      "data_classification": "internal",
      "resource_argument": "path"
    }
  }
}
```

Prefer fixed, coarse destination/classification values. If `destination_argument` is used,
the destination value is recorded in the local decision audit.

## Message Handling

- Valid non-`tools/call` JSON-RPC messages are forwarded unchanged.
- For `tools/call`, the trusted map constructs an ActionRequest and the complete policy,
  audit, and decision path runs before forwarding.
- Only `allow` forwards the original JSON-RPC line to the downstream server.
- `deny`, `require_approval`, malformed JSON-RPC, unmapped tools, and missing required
  arguments never reach the downstream server.
- Invalid JSON is rejected rather than forwarded.
- One JSON-RPC message is bounded to 16 MiB.
- Server responses are forwarded unchanged; the proxy does not log tool results.
- Every `tools/call` attempt, including mapping failures, is hash-chain audited. Raw
  resource arguments and tool results are not written to the audit.

## JSON-RPC Errors

| Code | Meaning |
|---:|---|
| `-32700` | Invalid JSON |
| `-32600` | Invalid request shape |
| `-32602` | Unmapped tool or invalid trusted mapping arguments |
| `-32002` | Policy denied the call |
| `-32003` | Policy requires approval; data contains `approval_id` |

The downstream process exit code becomes proxy exit code after normal client EOF.
Operational or audit failure is fail-closed and terminates the proxy.

## Current Limits

- Stdio transport only; Streamable HTTP/SSE MCP transport is not implemented.
- `tools/list` is not filtered; denied tools may be advertised but cannot be called through
  this proxy.
- `approval_id` identifies a pending decision; one-time approved consumption is not implemented.
- MCP resource/prompt methods other than `tools/call` are not policy-mediated.
- The downstream server must be reachable only through this proxy. A direct MCP endpoint
  bypasses enforcement.
- Do not map broad shell/browser tools or mislabel a high-impact tool as low risk.
