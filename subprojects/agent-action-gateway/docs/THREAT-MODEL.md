# Threat Model

## Threats Addressed

- Indirect prompt injection causing an agent to choose an unapproved tool or destination.
- Tool-call confusion that redirects a low-risk read into a write, shell, upload, or egress.
- Privilege and tenant mistakes before a tool is invoked.
- Drift in the reviewed policy because the caller must pin its SHA-256.
- Missing or locally edited decision history through a sequential hash-chained audit.
- Silent audit failure by making audit persistence mandatory and failing closed.

## Trust Boundaries

- The agent, model output, retrieved content, tool result, and memory are untrusted inputs.
- This binary treats the policy file as trusted only after its pinned SHA-256 matches.
- The caller must prevent the agent from changing policy paths, pinned hashes, or executable
  arguments.
- `execute` directly spawns a local child only after policy, audit, absolute path, and
  executable SHA-256 binding succeed. It still does not sandbox the child or mediate sockets
  and files; those remain host and outer-gateway controls.
- A local administrator or compromised audit-writer identity can still suppress locally
  stored evidence. Export promptly to a host the agent identity cannot modify.

## Not Yet Covered

- Local command execution and MCP stdio `tools/call` mediation are included; HTTP/SSE MCP
  and other protocol transports are not yet implemented.
- No model/prompt content classifier is used; such signals are advisory and not a substitute
  for this deterministic policy check.
- No stateful per-session call, token, cost, or egress budget yet.
- No signed policy bundle or key rotation in this package.
- Command arguments are not policy-matched; executable binding alone is unsafe for shell or
  interpreter allow rules.
- No approval-store verification; `approval_id` identifies a decision, not an approved grant.
- No behavioral detection of sequences that are individually allowed but harmful together.

Those controls belong in the next gateway phase and HighWall correlation layer.
