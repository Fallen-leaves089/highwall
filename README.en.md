# HighWall

English | [简体中文](README.md)

[![CI](https://github.com/Fallen-leaves089/highwall/actions/workflows/ci.yml/badge.svg)](https://github.com/Fallen-leaves089/highwall/actions/workflows/ci.yml) [![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE) [![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)

HighWall is a **fail-closed application-layer reverse proxy and security gateway**. It keeps a zero-dependency Python HTTP/1.1 baseline and also provides a Rust native B+D-4 data plane for TLS/QUIC and HTTP/1.1, HTTP/2, and HTTP/3. The goal is to make parsing, policy, resource limits, and audit decisions at the application entry point verifiable and regression-tested.

## Project Mainline

HighWall is not intended to be only a WAF, an Agent review tool, or an audit-log collector. Its main project objective is an ATP defense system that simultaneously defends against:

1. **AI-orchestrated ATP attacks**: multi-Agent coordination, machine-speed reconnaissance and exploitation, credential abuse, tool/plugin/MCP misuse, automated lateral movement, and adaptive evasion.
2. **Human-team ATP attacks**: low-and-slow intrusion, identity and privilege abuse, multi-stage lateral movement, persistence, evasion, insider misuse, and controlled data exfiltration.
3. **Botnet DDoS**: a mandatory product requirement, not an optional feature. On-host software cannot absorb volumetric attacks by itself; the complete defense must combine L4/L7 controls, connection and request budgets, capacity planning, and Anycast/CDN or carrier scrubbing.

Agent Action Gateway, L4Wall, the native core, sensors, and the platform are modules implementing this mainline; no single module defines the product. The complete ATP platform and production admission remain incomplete, and implemented capabilities must stay separate from missing work.

Current source: `0.13.0.dev0` (development build); latest pre-release: `0.12.0` Alpha; latest stable version: `0.11.0`. v0.3 expanded the protection goal from response leakage prevention to **confidentiality, integrity, and availability** together; v0.4 added configurable exact-path honeypots, first-hit bans, and bounded delays; v0.5 added built-in honeypot templates and preset groups; v0.6 added configuration generation, effective-value inspection, and local quick deployment; v0.7 tightened path normalization, request-body encoding, response DLP, and audit redaction, and added route-level rate limits and TLS HSTS; v0.8 added multi-signal attacker fingerprints, persistent marks, two-stage containment, L7 DDoS alerts, and asynchronous webhooks; v0.9 added atomic configuration reload, TLS certificate rotation, graceful drain, and reload-generation metrics; v0.10 added `highwall diff` preflight, CI lint/type/coverage gates, CodeQL, Dependabot, and signed/attested release images; v0.11 added the standalone L4Wall connection-level protection subproject, a standard composite deployment skeleton, a reproducible live attack range, and tighter in-flight 503 auditing and release redaction checks; v0.12 adds exact-IP enforcement keys, read-only Safe Ops planning, a runtime capability manifest, the standalone L5Wall subproject, the L4Wall PROXY v2 source chain, and the Rust native B+D-4 data plane. The native core covers TLS/QUIC, H1/H2/H3, H1 WebSocket, H2/H3 gRPC, bounded-body WAF/DLP, and a QUIC client-network ACL; H1/H2/H3 are declared C3 and C4 still has uncovered items. DSH completed the first independent acceptance pass, an r5 directed retest, and an r6 narrow HWA-11 retest: 0 Critical, 0 High; seven of eight r5 scoped items closed, and HWA-11 subsequently closed in r6. A maintainer r7 regression repeated HWA-04/05/06. Full production admission is not complete, so this is still not a product that has completed third-party audit or production admission.

> **v0.12 focus**: L4Wall continues to handle TCP connection admission, rate limits, byte caps, and bans; the Python HighWall process remains the H1 baseline and policy toolkit; the Rust native B+D-4 data plane handles TLS/QUIC, H1/H2/H3, and bounded-body inspection. Before go-live, verify ingress ownership, direct-access blocking, trusted client IPs, and the TCP/UDP split using [docs/STACK.md](docs/STACK.md).

## Contents

- [30-second overview](#30-second-overview)
- [30-second demo](#30-second-demo)
- [What it solves](#what-it-solves)
- [Attacker fingerprints, marks, and slowdown](#attacker-fingerprints-marks-and-slowdown)
- [Active L7 DDoS shedding and the 5-minute response window](#active-l7-ddos-shedding-and-the-5-minute-response-window)
- [Enabling threat protection](#enabling-threat-protection)
- [L4Wall subproject and composite deployment](#l4wall-subproject-and-composite-deployment)
- [L5/H2/H3 architecture](#l5h2h3-architecture)
- [Quick start](#quick-start)
- [Configuration highlights](#configuration-highlights)
- [Configuration comparison](#configuration-comparison)
- [Troubleshooting](#troubleshooting)
- [Deployment principles](#deployment-principles)
- [Tests and smoke checks](#tests-and-smoke-checks)

## 30-second overview

HighWall puts strict request parsing, default-deny policy, resource limits, audit logging, and response inspection into a small process that uses only the Python standard library. It is designed to sit in front of an application as an auditable L7 layer.

- **Fail-closed**: ambiguous input, invalid configuration, or upstream failure returns an error instead of being silently allowed.
- **No third-party runtime dependencies**: the core proxy uses only the Python standard library, which keeps it easy to audit and deploy.
- **Verifiable**: built-in tests, `highwall check` / `inspect` / `diff`, a local quickstart, and structured JSONL audit output.

- Good fit: internal services, static sites, admin surfaces, and small APIs that need an extra ingress layer.
- Single-process boundary: the Python HTTP/1.1 baseline does not scrub volumetric DDoS by itself, does not proxy WebSocket or HTTP/2, and does not replace application authentication or authorization. Complete DDoS defense must layer the capabilities in the project mainline.
- Composite deployment: this repository includes the independent [L4Wall](subprojects/l4wall/README.md) subproject and the Rust [native core](subprojects/native-core/README.md). See [docs/STACK.md](docs/STACK.md) for the standard topology, bypass rules, TCP/UDP split, and verification.

> HighWall's current release is the `0.12.0` Alpha pre-release; `0.11.0` remains the latest stable version. It has not received an independent security audit. Read [What it does not solve](#what-it-does-not-solve) and [Deployment principles](#deployment-principles) before production use.

> **Protection boundary**: WAF signatures, DLP, behavior scoring, and honeypots are heuristics that reduce exposure. They are not an authentication or security boundary; they cannot distinguish a compromised same-host or same-namespace client, and DLP must not be sold as a leak-prevention guarantee.

## 30-second demo

Windows single-machine demo (no second computer, no administrator rights):

```powershell
git clone https://github.com/Fallen-leaves089/highwall.git
cd highwall
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\demo.ps1
```

The script starts a temporary upstream and HighWall on loopback, sends a normal request plus a bad Host, SQL injection, path traversal, honeypot probe, and invalid method, prints the resulting audit events, then stops and cleans up. Output is similar to:

```text
HighWall single-machine demo
  listen:   127.0.0.1:<port>
  upstream: 127.0.0.1:<port>

[PASS] normal       status=200 expected=200
[PASS] bad host     status=403 expected=403
[PASS] sqli         status=403 expected=403
[PASS] traversal    status=400 expected=400
[PASS] honeypot     status=200 expected=200
[PASS] trace        status=405 expected=405

[audit] request_blocked status=403 rule=HW-HOST-1003
[audit] honeypot_hit    status=200 rule=HW-HONEY-env_probe
```

The script exits non-zero if any assertion fails. Add `-KeepRuntime` to retain the temporary runtime directory.

For a persistent local instance, use quickstart (it also starts a demo upstream):

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\quickstart.ps1 -WithDemoUpstream
```

Or generate a configuration and check it:

```bash
python -m highwall init --upstream http://127.0.0.1:8080 --allowed-host app.internal --output config.json
python -m highwall check -c config.json
python -m highwall serve -c config.json
```

See [Quick start](#quick-start) for all options.

## What it solves

- Strict HTTP/1.x parsing: requests must use origin-form. The Python proxy path requires an explicit `Content-Length`; the native H1 core additionally accepts a single valid `Transfer-Encoding: chunked` and re-frames it with an explicit length. Both paths reject duplicate or combined TE, TE+CL, `TE`, trailers, folded headers, duplicate sensitive headers, protocol upgrades, and encoded request bodies. This removes the usual CL.TE / TE.CL request-smuggling surface.
- Three independent default-deny layers: Host, method, and path prefix. Host must exactly match a configured authority.
- After path decoding, checks dot segments, encoded separators, backslashes, control characters, and NFKC normalization. Path parameters, trailing dots, and trailing spaces are rejected by default. Route ACL, method, and read-only decisions all use the same case-insensitive normalized path.
- Conservative application signatures for SQL injection, XSS, path traversal, command injection, JNDI, and SSRF heuristics, with `detect` and `block` modes.
- Every request has absolute header and body deadlines. Upstream connect, individual reads, and the complete upstream exchange each have independent limits.
- Hard limits on concurrent connections, request-line size, header count and size, request body, response body, and memory budget.
- Optional application-layer allow and deny rules by client CIDR. Deny rules take precedence, and an empty configuration preserves compatibility.
- Optional Origin allowlist: once configured, write methods must carry an allowed Origin, and cross-site write requests with `Sec-Fetch-Site: cross-site` are rejected.
- Per-client concurrent connection limits, plus temporary bans for clients that repeatedly trigger protocol or policy errors in a short window.
- Longest-prefix route policies: method subsets, read-only mode, route-level client CIDRs, body limits, dedicated concurrency slots, and per-client token-bucket rate limits.
- Best-effort multi-signal fingerprints from HTTP header shape, the TLS ClientHello when HighWall terminates TLS, and a `/24` or `/64` source prefix. Sensitive header values are reduced to redacted placeholders and never become part of the fingerprint.
- Two-stage containment: `suspected` traffic is first throttled for a 5-minute window; `confirmed` attackers are written to a bounded persistent mark store and slowed for 15 minutes. Tarpit slots are globally and per-actor bounded.
- Aggregates L7 request rate, rejection ratio, connection saturation, TLS handshake failures, and upstream error ratio into `ddos_suspected` / `ddos_escalated` alerts; sustained triggers can enter bounded active L7 shedding that admits only fixed-rate recovery probes and returns `503 + Retry-After`, with recovery events and asynchronous webhook delivery.
- Configurable exact-path honeypots: 34 built-in scanning-path templates return local static decoys by default. You can add independent honeypot ports and route requests that miss a static path to an isolated HTTP high-interaction backend. A hit creates a dedicated audit event and can immediately ban the source or add a bounded short delay.
- Global or route-level `read_only`: write methods are rejected before reaching the upstream, which is useful for static sites, backup browsing, and separating administrative reads from writes.
- Optional response-integrity pinning for exact `GET` paths: validates the status code and response-body SHA-256. `detect` records a hit; `block` returns 502 without forwarding the replaced content.
- Optional upstream circuit breaker: after repeated connection failures, timeouts, or 5xx responses, requests are rejected briefly; after cooldown, bounded half-open probes verify recovery to prevent failure amplification.
- Global in-flight request limits prevent established connections from occupying all processing threads at once. Route-level concurrency slots protect expensive endpoints.
- Response-side DLP: scans a bounded response-body prefix and response headers for private keys, common cloud, code-hosting, payment, and AI tokens, JWTs, database URI credentials, and common debug-stack leaks. Supports UTF-8, Latin-1, and UTF-16. `Set-Cookie` is excluded by default to avoid false positives on login sessions.
- Forces `Accept-Encoding: identity` toward the upstream and rejects compressed or encoding-ambiguous responses so DLP cannot be bypassed at the compression layer.
- Re-frames upstream responses: rejects duplicate or invalid `Content-Length`, conflicting `Content-Length` and `Transfer-Encoding`, and non-`chunked` upstream `Transfer-Encoding`, then generates a new `Content-Length`.
- Client bypass headers such as `X-Forwarded-*`, `Forwarded`, `X-Original-URL`, and `X-HTTP-Method-Override` do not reach the upstream unchanged.
- Structured JSONL audit records with fixed fields; query strings, cookies, Authorization headers, and request bodies are never logged. Sensitive path segments and path parameters are redacted by default, with hash and explicit exact modes available. Audit files are size-bounded and rotated.
- When TLS is enabled and HSTS is not configured explicitly, adds `Strict-Transport-Security: max-age=31536000` automatically.
- The admin plane listens only on loopback, uses a Bearer token supplied through an environment variable, and exposes health, metrics, and audit-tail endpoints read-only.
- Includes a read-only Windows host-audit script that checks firewall default policy, RPC/SMB/RDP listeners, port proxies, Defender/ASR, backup visibility, and HighWall file ACLs without changing system state.
- Includes `highwall init`, `highwall inspect`, and Windows `scripts/quickstart.ps1`: one command generates a configuration, starts the service, performs acceptance checks, and records state without silently overwriting existing configuration.

## CIA coverage boundaries

| Goal | L7 controls HighWall can provide | Still required elsewhere |
|---|---|---|
| Confidentiality | Host/path/source restrictions, WAF, response DLP, security headers, loopback admin plane | User authentication, key management, disk/memory/loopback protection, least-privilege egress |
| Integrity | Route method allowlists, read-only mode, request-body limits, response SHA-256 pinning, controlled response headers | Upstream authorization, database constraints, file integrity, EDR, immutable backups |
| Availability | Connection/in-flight/route concurrency limits, rate limits, temporary bans, attacker marks, bounded slow slots, L7 DDoS alerts and active shedding, upstream circuit breaker, timeouts | Bandwidth scrubbing, SYN-flood protection, host capacity, upstream high availability and disaster recovery |

## Attacker fingerprints, marks, and slowdown

The HighWall 0.8 fingerprint is a **multi-signal correlation**, not an identity and not a claim of “the world's most precise fingerprint”:

- HTTP header names, ordering, and stable fields such as User-Agent, Accept, and Sec-Fetch-*;
- the ClientHello observed when HighWall terminates TLS: version, ciphers, extensions, groups, signature algorithms, ALPN, and whether SNI is present;
- the source `/24` (IPv4) or `/64` (IPv6) prefix.

Cookies, Authorization, Proxy-Authorization, Set-Cookie, API keys, and similar secrets participate only as `<redacted>` shape markers. Raw paths, query strings, request bodies, cookie values, and tokens do not enter fingerprints, persistent marks, or alert payloads. TLS fingerprinting is available only when HighWall terminates TLS; if TLS terminates in front of HighWall, only HTTP shape and source-prefix correlation remain available.

Containment has two stages:

1. `suspected`: request rate, path breadth, and policy-violation signals reach the threshold and receive a delay first in `throttle` / `tarpit` mode. The default containment window is `containment_seconds=300` (5 minutes).
2. `confirmed`: reaching `confirm_score`, matching an existing confirmed mark, or remaining suspected for `confirm_after_seconds=300` promotes the actor. HighWall writes `offenders.json` and applies a default `confirmed_containment_seconds=900` (15 minutes) slow window. The mark TTL is `mark_ttl_seconds=86400`.

`mode` may be `monitor` (alert only, no slow path, but confirmed actors are still marked), `throttle` (delay), `tarpit` (slow response), or `block` (429). `tarpit` applies only to confirmed attackers; both per-actor and global slots are bounded, and a full slot returns 429 instead of continuing to occupy threads. Start with `monitor` to observe false positives before switching to `tarpit`.

A slowdown capacity estimate is `T ~= ceil(N / S) * H`. With the default `S=4` per-actor slots and `H=15` seconds, about 80 requests can form a 5-minute window and about 240 requests can form a 15-minute window. `H` comes from `tarpit_hold_seconds` and is capped by `max_tarpit_hold_seconds`; HighWall schedules the final response-body chunk at `H` seconds after the response headers are sent. This is a capacity estimate, not an SLA: rotating `/24` or `/64` sources, TLS/header fingerprints, botnets, or retries after slot exhaustion all change the result. Shared NAT can also cause collateral slowdown.

The mark file contains only derived fingerprints, scores, signals, and an optional client IP (disabled by default). It must live in an ACL-protected data directory. When the admin plane is enabled, inspect marks with:

```powershell
curl.exe -H "Authorization: Bearer $env:HIGHWALL_ADMIN_TOKEN" http://127.0.0.1:18091/offenders
```

## Active L7 DDoS shedding and the 5-minute response window

HighWall aggregates five L7 signals: request rate, rejection ratio, connection saturation, TLS handshake-failure count, and upstream error ratio. By default at least two signals must agree before it emits `ddos_suspected`; after 300 seconds it escalates to `ddos_escalated`, and after 30 seconds without signals it emits `ddos_recovered`. The `containment_window_seconds=300` field in the alert payload is a recommended 5-minute response window, not a bandwidth-scrubbing guarantee.

The example configuration and `standard` deployment enable `shed_when_triggered=true`: after overload persists for `shed_after_seconds`, the proxy enters bounded L7 shedding and admits one recovery probe per `probe_interval_seconds`. Shed requests are rejected before consuming rate-limiter or upstream capacity with `503 + Retry-After`, and audited as `ddos_shed` / `HW-DDOS-1002` with `ddos_shed_total`. This preserves process and upstream capacity but rejects normal new requests; it is a sustained-overload capacity control, not a botnet traffic scrubber.

Webhook alerts use a bounded asynchronous queue, retry once, and drop with a counter when the queue is full without blocking request threads. HTTPS is required by default; redirects and credentials embedded in the URL are rejected:

```powershell
$env:HIGHWALL_ALERT_WEBHOOK = "https://alerts.example.com/highwall"
$env:HIGHWALL_ALERT_TOKEN = "<16+ random characters>"
```

Route DDoS alerts to a NOC or on-call system. During the 5-minute window, confirm CDN/scrubbing status, check upstream capacity and errors, preserve audit evidence, and enable edge rate limiting according to the incident plan. **Bandwidth-based L3/L4 DDoS must be handled by the carrier or scrubbing provider**; HighWall may become unreachable before its alert is delivered, so configure an external heartbeat that is independent of this host. Never expose the admin plane to the public internet just to read alerts.

### Alert events and first actions

| Event | Meaning | First on-call action |
|---|---|---|
| `threat_suspected` | One attacker fingerprint crossed the suspicion threshold | Check the source prefix, shared NAT, normal automation, and audit events; watch for escalation |
| `threat_confirmed` | The actor crossed the confirmation threshold or matched a persisted mark | Preserve evidence, verify that slow lanes are not exhausting normal capacity, then decide whether an operator ban is needed |
| `ddos_suspected` | At least two L7 signals are abnormal at the same time | Notify on-call immediately and start the 5-minute response window; do not wait for automatic scrubbing |
| `ddos_escalated` | The anomaly has lasted for 300 seconds | Escalate to the NOC, network team, or scrubbing provider; check CDN, upstream capacity, and edge limits |
| `ddos_recovered` | L7 signals have returned below threshold | Exit automatic L7 shedding, observe, and preserve evidence; do not immediately undo every manual control |
| `ddos_shed` | A non-probe request is actively rejected after sustained overload | Return 503 with Retry-After while preserving upstream and local budgets; external scrubbing is still required for volumetric traffic |

### 5-minute response checklist

- **0-1 minutes**: Confirm the alert time, affected hostnames, and source; avoid restarting HighWall before collecting evidence and slow-lane state.
- **1-3 minutes**: Check CDN/scrubbing status, upstream 5xx and timeouts, connection saturation, TLS handshake failures, and audit events.
- **3-5 minutes**: Apply the incident plan for edge rate limiting or scrubbing, preserve audit and metrics, and notify the business owner.
- **Still `ddos_escalated` after 5 minutes**: Escalate to network, carrier, or scrubbing teams. HighWall is not a bandwidth scrubber or an upstream capacity expansion.

### Webhook payload example

The values below are illustrative, not fixed. By default the payload omits the client IP, raw paths, cookies, Authorization, and request bodies:

```json
{
  "schema": "highwall.alert.v1",
  "event": "ddos_escalated",
  "severity": "critical",
  "layer": "L7",
  "signals": {
    "request_rate": 812.4,
    "connection_saturation": 0.93
  },
  "action": "escalate_to_noc_and_check_edge_scrubbing",
  "containment_window_seconds": 300,
  "recommended_actions": [
    "notify_noc",
    "check_edge_scrubbing",
    "verify_upstream_capacity",
    "preserve_audit_logs"
  ]
}
```

## Enabling threat protection

`highwall init` and `scripts/quickstart.ps1` disable `threat_detection`, `ddos_detection`, and `alerting` by default so a new deployment does not throttle or alert before normal traffic has been reviewed. `config.example.json` sets threat and DDoS detection to `true` and enables sustained-overload L7 shedding to demonstrate the fields, but still leaves `alerting.enabled` as `false`; do not copy it directly as a production configuration.

Recommended rollout:

1. Start with `mode=monitor` and observe `threat_suspected` / `threat_confirmed` to verify shared NAT, probes, and normal automation.
2. Confirm `per_actor_tarpit_slots`, `global_tarpit_slots`, and `tarpit_hold_seconds` fit the connection and thread budget, then move to `mode=tarpit`.
3. Put `offender_path` in a service-account-writable directory that other accounts cannot read or replace. On Windows, `C:/ProgramData/HighWall/data/offenders.json` is an example; do not use a public static directory or the audit-log directory.
4. Set the Webhook environment variable and enable `alerting.enabled=true` in the same service environment. Monitor `alert_sent_total`, `alert_failed_total`, and `alert_dropped_total`.

`monitor` does not slow or block requests, but a `confirmed` actor is still written to `offenders.json` so the correlation survives a restart. If you do not want persistent marks yet, do not enable `threat_detection` or point `offender_path` at a separate temporary directory.

`threat_detection.agent_mode` defaults to `score`: requests that look like obvious scripts or agents (automation user agent, missing browser headers, no cookies, regular timing, single-path focus, or query scanning on one path) only add score. To contain them in an enterprise deployment, change only this line: `block` bans the source IP, and `throttle` rate-limits the current fingerprint/request shape. This switch does not depend on `rate_limit.auto_ban_threshold`. `throttle` is not an IP-level ban: rotating the user agent or request shape can obtain a fresh quota, so use `block` when obvious agents need hard containment. `agent_min_signals` defaults to 3 and `agent_score` to 30.

### Manual-first handling and automatic bans

The default profile is manual-first and does not use low-threshold automatic source bans:

- `policy.waf_mode=block` rejects the current malicious request only; a single hit does not ban the source IP;
- `threat_detection.agent_mode=score` only adds score and audit evidence; `highwall init` disables `threat_detection` by default;
- `rate_limit.auto_ban_threshold` defaults to `500`: only after 500 protocol or policy errors within `auto_ban_window=60` seconds is the source temporarily rejected, and it recovers after `auto_ban_seconds=300`; normal traffic, shared NAT, and monitoring probes should never approach this threshold;
- the native core defaults to `500/60` seconds for ordinary violations and `500/300` seconds for response violations before an automatic source ban.

How to change it:

1. **Keep manual handling**: no configuration change is required. Investigate audits and alerts manually, and use host firewall or upstream ACL/load-balancer policy when a source must be blocked. The application admin surface provides query and protected reload endpoints but no ban-write API.
2. **Disable error-count automatic bans**: set `rate_limit.auto_ban_threshold` to `0`. This does not disable targeted bans from `agent_mode=block` or per-request WAF blocking.
3. **Tune the threshold**: observe `auto_bans_total`, `parse_errors_total`, `waf_blocked_total`, and `client_ip` in the audit log before changing `auto_ban_threshold`, `auto_ban_window`, or `auto_ban_seconds` for your NAT/egress scale; do not lower it to single digits merely to ban faster.
4. **Enable automatic containment**: only after false-positive rates are acceptable, change `threat_detection.agent_mode` to `block` or `throttle` and verify the change with `highwall diff`.

Automatic ban state is in memory and is cleared on restart. Use host firewall or upstream access control for persistent blocking.

Merge these key fields into the existing configuration (this fragment is not a complete configuration):

```json
{
  "threat_detection": {
    "enabled": true,
    "mode": "monitor",
    "confirm_after_seconds": 300,
    "containment_seconds": 300,
    "confirmed_containment_seconds": 900,
    "tarpit_hold_seconds": 15,
    "per_actor_tarpit_slots": 4,
    "global_tarpit_slots": 16,
    "offender_path": "/var/lib/highwall/offenders.json"
  },
  "ddos_detection": {
    "enabled": true,
    "escalation_seconds": 300,
    "shed_when_triggered": true,
    "shed_after_seconds": 30,
    "probe_interval_seconds": 5,
    "shed_retry_after_seconds": 5
  },
  "alerting": {
    "enabled": true
  }
}
```

```powershell
$env:HIGHWALL_ALERT_WEBHOOK = "https://alerts.example.com/highwall"
$env:HIGHWALL_ALERT_TOKEN = "<16+ random characters>"
```

`HIGHWALL_ALERT_TOKEN` is an optional Bearer token, but production deployments should use one. Never write the token into the configuration file, README, command line, or audit logs. Webhooks require HTTPS by default and reject redirects and credentials embedded in the URL.

## Custom honeypots

A honeypot is an explicitly configured **exact-path decoy**. A request is matched against a normalized path only after it passes the client ACL and Host allowlist. By default, HighWall serves static content directly and never connects to the upstream. To avoid scanners receiving an early 403 from ordinary WAF or method rules, honeypot paths do not inherit the normal `allowed_methods`, Content-Type, Origin, read-only, or WAF constraints.

```json
{
  "enabled": true,
  "ban_seconds": 0,
  "presets": ["common"]
}
```

Use `listeners` to separate honeypots from the main application port. A listener
with `backend` still serves static decoys first; only unmatched requests go to
its dedicated HTTP backend. A failure returns 502/504 and never falls back to the
business upstream. The backend must be a loopback, RFC1918, or IPv6 ULA IP
literal and must not be the business upstream, proxy, admin endpoint, itself, or
another honeypot listener. See [`deploy/honeypot/README.md`](deploy/honeypot/README.md)
for the isolated deployment and the real cost of full emulation.

Security constraints:

- Matching is exact after path normalization. Prefix and wildcard matching are not supported, and the query string does not participate.
- `presets` can enable built-in groups directly: `common`, `secrets`, `wordpress`, `spring`, `admin`, `devops`, `cloud`, `build`, `infra`, `observability`, or `expanded`/`all`. Individual template names are also accepted. Explicit `routes` override presets by path.
- Response bodies must be embedded in the configuration and must not exceed 64 KiB. Only safe custom response headers are allowed; managed headers such as `Content-Type`, `Content-Length`, `Set-Cookie`, and `Server` are restricted.
- The URL, headers, and request body are never reflected. Request bodies, headers, cookies, Authorization, and query strings are not logged. Audit events contain only the method, path, source, status, and rule ID.
- When `ban_seconds` is greater than 0, the first hit bans the source immediately. Ban state is stored only in memory. Shared NAT egress may cause collateral bans; set it to `0` to disable.
- `delay_ms` is capped at 5000 for low-cost stalling, not as an anti-DDoS queue, and it still occupies a global in-flight slot.
- Never point a honeypot path at a real business endpoint, and never place real credentials, private keys, or lateral-movement information in a decoy.

For details, see [`docs/HONEYPOT.md`](docs/HONEYPOT.md). The template catalog and references are in [`docs/HONEYPOT-TEMPLATES.md`](docs/HONEYPOT-TEMPLATES.md). Hits appear as `honeypot_hit` audit events and update the `honeypot_hits_total`, `honeypot_bans_total`, `honeypot_ban_rejections_total`, and `honeypot_ban_entries` metrics.

## What it does not solve

HighWall is an L7 gateway, not an “absolute” defense:

- It **does not perform** traffic scrubbing or large-scale DDoS mitigation. Bandwidth, connection capacity, and upstream capacity still require network-layer protection.
- **Fingerprints are not identities.** HTTP/TLS shape can be spoofed or rotated, and `/24` or `/64` correlation can slow normal users behind a shared egress. Marks are risk correlation only, never authentication, attribution, or forensic proof.
- **Active shedding is not traffic scrubbing.** `ddos_shed` protects L7 process and upstream budgets only after traffic reaches HighWall. It does not identify botnet sources or keep the host reachable when the link or host is already saturated; volumetric traffic still requires edge capacity, Anycast/CDN, or carrier scrubbing.
- It **cannot fix** authentication, authorization, IDOR, default credentials, key leakage, or unpatched vulnerabilities in the upstream application.
- It **cannot protect against** an attacker who already has root on the same host, shares the same namespace, can read process memory, or can sniff loopback traffic. It must be combined with separate users, namespaces, file ACLs, and network isolation.
- It **cannot prevent ransomware or destructive attacks**. An L7 gateway cannot stop a process with host write access from deleting files. Use low-privilege accounts, controlled folders, EDR, offline or immutable backups, and recovery drills.
- It **cannot replace a host firewall or network segmentation**. Client CIDR ACLs only process HTTP requests that reach HighWall; they do not cover DNS tunnels, RPC, raw sockets, or other non-HTTP traffic.
- `read_only` blocks only `POST`, `PUT`, `PATCH`, and `DELETE` by HTTP method. It cannot detect a bad business design that causes side effects through `GET`.
- Integrity pinning covers only exact static `GET` paths and status codes in the configuration. Query strings are not part of the match and adding one does not bypass the check. It does not cover HEAD, dynamic pages, response headers, WebSocket, or streaming responses.
- Default honeypots cover only explicitly configured exact paths and cannot discover every scan. They may be fingerprinted and accidental bans can affect shared NAT sources. An optional high-interaction backend is a separately deployed, capturable asset, not a complete business replica, and provides no counterattack capability; the gateway itself does not execute untrusted content.
- The circuit breaker intentionally returns 503 while an upstream is failing repeatedly. It is failure isolation, not DDoS scrubbing or a capacity guarantee.
- The **Python baseline does not proxy** WebSocket, HTTP/2, or bidirectional streaming responses; an Upgrade request is rejected. Responses are buffered up to `max_response_bytes`. H1 WebSocket and H2/H3 are handled only by the native core when explicitly configured.
- WAF signatures are heuristic. They cannot guarantee coverage of every variant and may produce false positives. For an unknown application, start with `detect` before switching to `block`.
- Response DLP is also heuristic: it scans only the prefix limited by `response_scan_max_bytes` plus response headers, does not treat media type as an exemption, and makes heuristic attempts at UTF-8, Latin-1, and UTF-16. `Set-Cookie` is intentionally excluded to avoid false positives on login JWTs. Unknown encodings, fragmentation, binary formats, and custom business formats can still evade detection. Start unknown applications with `response_scan_mode=detect`.
- It does not add login, MFA, or authorization capabilities to the upstream. The upstream's own session security still matters.
- It does not manage certificates automatically. TLS certificates and private keys must be supplied and protected by the deployer.

## L4Wall subproject and composite deployment

This repository includes the independent [L4Wall](subprojects/l4wall/README.md) subproject. L4Wall handles connection-level admission, rate limits, timeouts, behavior scoring, bans, and audit; Python HighWall continues to handle HTTP/1.1 WAF, DLP, and L7 policy, while the native B+D-4 core handles H1/H2/H3. They are separate processes and do not replace each other.

Three profiles are supported:

- `lite`: `client -> L4Wall -> HighWall -> upstream` for single-host, small, and Windows deployments.
- `standard`: `client -> HAProxy/Envoy -> HighWall -> upstream`; the edge proxy handles TLS, HTTP/2, WebSocket, and trusted client-IP sanitization, while L4Wall acts as the connection-level control plane. See [`deploy/standard/`](deploy/standard/README.md).
- `native B+D-4`: TCP uses `client -> L4Wall -> PROXY v2 -> native TLS/H1/H2 -> upstream`; UDP uses `client -> native QUIC/H3 -> upstream`. H3 currently bypasses L4Wall, so UDP source ranges must be restricted separately at the network layer.

Read [docs/STACK.md](docs/STACK.md) before deployment. L4Wall now includes an optional fail-isolated Redis shared-ban reader; automatic publishing, the controller, and multi-node HA are later milestones, so the standard skeleton is not a complete control plane yet.

## L5/H2/H3 architecture

The Rust native B+D-4 data plane lives in [`subprojects/native-core`](subprojects/native-core/README.md) and is currently `0.13.0-dev0` (most recent release asset: `0.12.0`). It terminates TLS/QUIC and strictly parses H1/H2/H3 in one gateway, with H1 WebSocket, H2/H3 gRPC, compressed bodies and trailers, bounded-body WAF/DLP, exact-IP bans, TLS mTLS/CRL, QUIC Retry, 0-RTT and migration disabled by default, and a QUIC client-network ACL. L4Wall can send standard PROXY v2 for TCP H1/H2; UDP H3 currently reaches the native QUIC listener directly. This TCP/UDP split must be understood explicitly during deployment.

H1/H2/H3 are currently declared C3. C4 is not claimed: standardized JA3/JA4, real end-to-end WebSocket coverage, QPACK blocking, streaming backpressure saturation, and some slow-flow attacks remain uncovered. The standalone L5Wall `0.2.1` release remains C1 and provides TLS termination, session policy, a bounded loopback H1 bridge, transient accept backoff, and bounded graceful draining. Safe Ops has no executor and keeps R2/R3 denied by default.

`highwall capabilities --json` describes the **Python H1 baseline**; it is not the native-core capability manifest. C0/C1 are not complete protection, and forwarding an encrypted protocol is not protocol inspection. DSH completed its first independent acceptance pass with 0 Critical, 0 High, 3 Medium, 8 Low, and 3 informational findings, followed by r2/r3, r5, and r6 directed retests. In r5, seven of the eight scoped items closed (HWA-01/02/03/07/08/09/10). HWA-11 subsequently closed in the r6 narrow retest: HTTP 400 plus 270 termination, send-failure fallback, zero upstream hits, and no raw host-value leakage all passed. HWA-04/05/06 were not retested in the r5/r6 rounds. Independent attestation of the running process image is still missing, H3/UDP still bypasses L4Wall, and full production admission is not complete. See [docs/DSH-R6-RESULTS-20261101.md](docs/DSH-R6-RESULTS-20261101.md), [docs/DSH-R5-RESULTS-20261101.md](docs/DSH-R5-RESULTS-20261101.md), and [docs/DSH-REMEDIATION-20261101.md](docs/DSH-REMEDIATION-20261101.md) for evidence and boundaries, and [docs/DSH-SECURITY-ACCEPTANCE.md](docs/DSH-SECURITY-ACCEPTANCE.md) for the full acceptance scope. r5/r6 support manual release review but are not production admission, and DSH still recommends no push for production release. Public source and redacted test records have separate authorization for publication.

## Architecture

```text
client / browser
      |
      | HTTP/1.1 (TLS optional)
      v
+---------------------- HighWall process ----------------------+
| strict parser -> connection/rate/ban + in-flight limits        |
| -> fingerprint -> threat score -> throttle/tarpit/mark         |
| -> client ACL -> Host/path -> honeypot OR route/read-only -> WAF/body |
| -> bounded upstream client <-> circuit breaker                 |
| -> response framing/sanitizer -> integrity pins -> DLP         |
| -> L7 DDoS signals -> async webhook alerts                     |
| -> audit + metrics                                             |
+---------------------------------------------------------------+
      |
      | HTTP/HTTPS, connection: close
      v
upstream application (ideally loopback or private network)
```

The admin plane is a separate loopback HTTP listener and cannot be reached from an external network.

The native B+D-4 profile has a separate ingress path:

```text
TCP: client -> L4Wall -> PROXY v2 -> native TLS -> H1/H2 -> upstream
UDP: client -> native QUIC/H3 -> upstream
```

The native listener rejects unknown ALPN, validates SNI against Host where configured, bounds H2/H3 streams and frames, and records its own JSONL audit. The Python and native cores are independently tested; a local test pass in one does not prove the other.

## Quick start

Requirements: Windows PowerShell 5.1 or newer and Python 3.10 or newer. There are no third-party dependencies.

If you do not want a source checkout, download the wheel/sdist, native binaries, and `SHA256SUMS` from the [v0.12.0 release](https://github.com/Fallen-leaves089/highwall/releases/tag/v0.12.0), verify them, and install:

```bash
python -m pip install highwall-0.12.0-py3-none-any.whl
```

```powershell
Set-Location <HighWall checkout>
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\quickstart.ps1 `
  -UpstreamUrl http://127.0.0.1:8080 `
  -AllowedHost app.internal `
  -WithDemoUpstream
```

The script will:

- generate `.runtime\config.json` with a loopback listener, admin plane disabled, WAF/DLP blocking, in-flight backpressure, an upstream circuit breaker, and the `common` honeypot preset;
- validate the configuration and start HighWall;
- with `-WithDemoUpstream`, also start a local demo upstream and verify Host rejection, normal forwarding, honeypot hits, and audit output;
- write the PID, logs, configuration SHA-256, and audit file. Repeated runs do not start duplicate instances. If the configuration changes after startup, `-Status` reports an error and asks for a restart; this is conservative behavior in the experimental script, while production instances can use `/reload` as described below.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\quickstart.ps1 -Status
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\quickstart.ps1 -Stop
```

Omit `-WithDemoUpstream` for a real upstream. Existing configuration is reused directly. If command-line arguments conflict with the configuration, the script returns an error instead of pretending the change succeeded. To modify an existing configuration, stop the instance and explicitly use `-Reconfigure`. The script merges only fields passed explicitly on the command line; unspecified routes, TLS, rate limits, scan modes, and other fields keep their current values. The old configuration is backed up as `config.json.bak.<timestamp>`.

You can also generate a configuration and inspect the effective values directly:

```powershell
python -m highwall init --upstream http://127.0.0.1:8080 --allowed-host app.internal --output config.json
python -m highwall check -c config.json
python -m highwall inspect -c config.json
```

`init` refuses to overwrite an existing file by default. For a partial update, use `init --base config.json --output config.json --force --listen-port 18091`; fields not specified explicitly are preserved. `inspect` expands honeypot presets and prints the effective listener, TLS, timeout, upstream circuit-breaker, ACL, WAF, response-scan, security-header, rate-limit, audit, and admin settings.

`config.example.json` remains the complete field reference. The quick-deployment script is intended only for local experiments and acceptance checks. It does not create Windows services, scheduled tasks, or ACLs. Use the deployment baseline for production hosting.

To enable the admin plane, change:

```json
{
  "admin": { "enabled": true }
}
```

Then generate a token and inject it through the environment:

```powershell
$env:HIGHWALL_ADMIN_TOKEN = python -c "import secrets; print(secrets.token_urlsafe(32))"
python -m highwall serve -c .runtime\config.json
```

Access it with:

```powershell
curl.exe http://127.0.0.1:18091/healthz
curl.exe -H "Authorization: Bearer $env:HIGHWALL_ADMIN_TOKEN" http://127.0.0.1:18091/metrics
curl.exe -H "Authorization: Bearer $env:HIGHWALL_ADMIN_TOKEN" http://127.0.0.1:18091/offenders
curl.exe -H "Authorization: Bearer $env:HIGHWALL_ADMIN_TOKEN" "http://127.0.0.1:18091/audit/tail?lines=50"
```

The admin token is read only from the environment. Do not put it in `config.json`, a command line, or audit logs. Its length must be between 32 and 512 visible, non-space ASCII characters.

## Container image

Docker images and Compose are **optional delivery formats**, not prerequisites for running, testing, or DSH acceptance. The native Rust/Python executables can be used directly for local and isolated-lab validation. Docker is only needed for container isolation, standardized packaging, or multi-node orchestration. A broken Docker daemon must not block the native path, and factory reset is not an acceptable workaround.

Version tags build multi-architecture images and publish them to the GitHub Container Registry (GHCR). See the [HighWall GHCR package](https://github.com/Fallen-leaves089/highwall/pkgs/container/highwall) and the [v0.12.0 release](https://github.com/Fallen-leaves089/highwall/releases/tag/v0.12.0). The `0.12.0` Alpha pre-release image is published from the tag with a cosign signature and GitHub provenance attestation; `0.11.0` remains the latest stable version and `latest` is not moved by this pre-release. The earlier `0.9.0` image does not have these attestations and must not be described as signed.

```bash
docker pull ghcr.io/fallen-leaves089/highwall:0.12.0
```

The image runs as non-root UID `10001` and starts `python -m highwall serve -c /etc/highwall/config.json` by default. No configuration is baked into the image. Without a mounted configuration, startup fails closed instead of falling back to an open policy.

Generate a container-oriented configuration first. Inside the container, the listener must bind `0.0.0.0`, and the audit file should be written to a persistent volume:

```bash
python -m highwall init \
  --upstream http://host.docker.internal:8080 \
  --listen-host 0.0.0.0 \
  --allowed-host app.internal \
  --audit-path /var/lib/highwall/audit.jsonl \
  --output config.json
```

`host.docker.internal` works with Docker Desktop. On Linux Docker, use a reachable service name or private address instead.

```bash
docker run --rm --name highwall \
  -p 18090:18090 \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  --tmpfs /tmp:rw,noexec,nosuid,size=16m \
  -v "${PWD}/config.json:/etc/highwall/config.json:ro" \
  -v highwall-data:/var/lib/highwall \
  ghcr.io/fallen-leaves089/highwall:0.12.0
```

- For TLS in production, mount the certificate and private key read-only and reference their in-container paths from the configuration.
- Do not expose the admin plane. It is disabled by default; if enabled, keep it on a controlled network.
- `latest` still points to `0.11.0`; `v0.12.0` is an Alpha pre-release and does not move `latest` automatically. Pin an exact immutable version for production deployments.
- Images published from `v0.10.0` onward can be verified with the following commands; replace the version with the exact immutable tag you deploy:

```bash
gh attestation verify oci://ghcr.io/fallen-leaves089/highwall:0.12.0 \
  --repo Fallen-leaves089/highwall

cosign verify ghcr.io/fallen-leaves089/highwall:0.12.0 \
  --certificate-identity-regexp '^https://github.com/Fallen-leaves089/highwall/.github/workflows/container.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

### Native B+D-4 image

The Python image above contains only the Python H1 baseline. It does not contain the Rust native core or the vendored `h3` patch and must not be described as a complete B+D-4 image. The native core has a separate `Dockerfile.native`, runs as non-root UID `10001`, starts `highwall-native-core`, and does not start L4Wall:

```bash
docker build --file Dockerfile.native --tag highwall-native-core:dev .
docker run --rm highwall-native-core:dev --version
```

No native GHCR image is published in this snapshot, and the image was not built locally because the Docker daemon was unavailable. Docker is only an optional packaging layer; the native executable can still be run directly without it. For production, mount the configuration, certificate, and private key read-only, give the audit path a dedicated persistent volume, and make the private-key UID and mode satisfy `tls.require_private_key_permissions` or startup will fail closed. H3/UDP bypasses L4Wall, so the network layer must separately restrict authorised UDP sources.

## Configuration highlights

- `mode`: `strict` (default) or `business_compatible`. Compatibility mode applies legacy business defaults only to omitted policy fields: semicolon path parameters and trailing dots/spaces, `detect` for WAF/response scans/integrity policy, and `monitor` threat detection. Explicit fields always win; encoded-separator checks, Host/ACLs, resource bounds, and fail-closed audit are not relaxed automatically. See [ATP business compatibility mode](docs/ATP-BUSINESS-COMPATIBILITY-MODE.md).
- `policy.allowed_hosts`: exact authority allowlist. `example.com`, `example.com:443`, and `www.example.com` are three different values. Host casing is normalized and a trailing dot is removed.
- `policy.allowed_path_prefixes`: matches complete path segments. In production, narrow this to the actual business prefixes rather than leaving `/` indefinitely.
- `policy.deny_path_prefixes`: normalizes the path first, then rejects by prefix. The defaults cover `.git`, `.env`, `server-status`, and selected actuator endpoints.
- `policy.allow_path_parameters` / `allow_trailing_dot_or_space`: both default to `false`. Enable them explicitly only when legacy applications genuinely depend on `;jsessionid` or trailing dots/spaces. Compatibility mode affects route decisions only; the WAF still scans the complete path.
- `policy.waf_mode`: `detect` only records a hit; `block` rejects the request. Start an unknown application with `detect`.
- `policy.trusted_proxies`: populate this only when HighWall really sits behind a trusted reverse proxy. Never use `0.0.0.0/0`.
- `policy.allowed_client_networks` / `denied_client_networks`: optional CIDR ACLs with deny precedence. An empty list means no source-network filtering. This is an L7 decision and does not replace a host firewall.
- `policy.allowed_origins`: optional canonical Origin allowlist, for example `https://app.example.com`. Once configured, `POST`, `PUT`, `PATCH`, and `DELETE` must carry an allowed Origin, and cross-site writes are rejected. When empty, the original non-browser-compatible behavior is preserved. Browser cross-origin writes send an `OPTIONS` preflight first, so add `OPTIONS` to `allowed_methods` when enabling this allowlist and make sure the upstream answers the preflight.
- `policy.read_only`: global read-only switch; `routes[].read_only` applies only to the matching longest prefix. It cannot detect GET side effects.
- `policy.routes`: selected by longest path prefix. Supports `methods`, `read_only`, `max_body_bytes`, `max_concurrent`, `rate`, `rate_burst`, and `allowed_client_networks`. Route methods must be a subset of global `allowed_methods`; an empty route source list is rejected rather than silently allowed. `rate` is tokens per client per second; when `rate_burst` is omitted it defaults to the rate rounded up.
- `policy.honeypot`: disabled by default. Once enabled, exact normalized paths serve decoys, using 34 built-in templates, custom `routes`, or independent `listeners` with optional isolated high-interaction `backend` objects. Static hits never touch the upstream; backend failures return 502/504 without falling back to the business upstream. Honeypot paths bypass ordinary method/Content-Type/WAF/read-only restrictions to preserve the trap, while Host, client ACLs, and resource limits still take precedence.
- `policy.response_integrity_mode` / `integrity_pins`: validate the status and response-body SHA-256 for normalized `GET` routes, case-insensitively. Supports `off`, `detect`, and `block`. Pin values must be updated through a controlled release process.
- `upstream.circuit_breaker`: `failure_threshold`, `window`, `open_seconds`, and `half_open_max_requests` control upstream failure isolation. Only timeouts, connection/protocol failures, and 5xx responses count as failures; 4xx means the upstream was reachable.
- `server.max_inflight_requests`: global in-flight request limit; `0` disables it. It should be lower than `max_connections` to create independent backpressure.
- `server.shutdown_timeout`: seconds to wait for in-flight requests after `SIGINT`/`SIGTERM`/`SIGBREAK`; defaults to 30. `0` closes remaining connections immediately.
- `policy.allowed_body_content_types`: a request body with no Content-Type, or with a media type outside the list, is rejected.
- `policy.response_scan_mode` / `response_scan_max_bytes` / `response_scan_headers`: secret and debug-information scanning for upstream responses. Supports `off`, `detect`, and `block`; only a bounded prefix, 1 MiB by default, is scanned. Media types are not treated as an exemption, and decoding attempts cover UTF-8, Latin-1, and UTF-16. Response headers are scanned by default, with `Set-Cookie` always excluded.
- `server.max_connections_per_ip`: concurrent connection limit for a single source IP; `0` disables it, and trusted-proxy sources are not counted. It does not replace the total connection limit.
- `policy.routes[].max_concurrent`: route-level in-flight limit; `0` disables it, and it cannot exceed `server.max_connections`. Rejections return 503 with `Retry-After`.
- `rate_limit.auto_ban_threshold` / `auto_ban_window` / `auto_ban_seconds`: temporarily reject a source after protocol or policy errors accumulate within a time window; defaults are `500` errors per `60` seconds with a `300`-second ban. `threshold=0` disables this error-count path but does not disable targeted bans from `threat_detection.agent_mode=block`. Ban state is in memory only and is cleared on restart.
- `threat_detection`: multi-signal fingerprints, two-stage confirmation, bounded slow slots, and persistent marks. Disabled by default; start with `mode=monitor`, then move to `tarpit`. `agent_mode` defaults to `score` (score only); set it to `block` or `throttle` to contain obvious automation directly. `block` bans the source IP; `throttle` limits only the current fingerprint and can be evaded by changing the request shape. `containment_seconds=300` is the suspected window, while `confirmed_containment_seconds=900` is the confirmed slow window. `offender_path` must be a protected writable path.
- `ddos_detection`: aggregates L7 request rate, rejection ratio, connection saturation, TLS failures, and upstream errors. `escalation_seconds=300` controls NOC escalation, `shed_when_triggered` / `shed_after_seconds` control active shedding, `probe_interval_seconds` bounds recovery probes, `shed_retry_after_seconds` controls the 503 hint, and `recovery_seconds` controls exit. It does not scrub bandwidth-based DDoS.
- `alerting`: asynchronous webhook delivery. When `enabled=true`, `HIGHWALL_ALERT_WEBHOOK` is required and defaults to HTTPS only; `HIGHWALL_ALERT_TOKEN` is optional. `include_client_ip` and `allow_http` both default to `false`. A full queue drops alerts and increments `alert_dropped_total` without blocking requests.
- `upstream.total_timeout`: absolute limit for the complete upstream exchange (connect, response headers, and response body); `read_timeout` is the per-read limit.
- `server.tls`: server-side TLS only; it does not replace upstream TLS verification. Certificate and key paths are resolved relative to the configuration file. The handshake runs in a worker thread under `handshake_timeout`, so a slow handshake does not block new accepts. When TLS is enabled without explicit HSTS, a one-year HSTS header is added automatically. After replacing certificate files or paths, use `POST /reload` so new handshakes pick up the new certificate.
- `audit.path`: relative paths resolve from the configuration directory. The log directory must be protected from both the service account and the operations account. `audit.path_mode` supports `redact` (default), `hash`, and `exact`; the default mode cleans and decodes paths and redacts sensitive keys, following values, and obvious high-entropy segments. `audit.on_write_failure` defaults to `fail_closed`: once a runtime write fails, subsequent requests receive 503; set it to `continue` to count and continue. An unwritable path still refuses startup.
- `admin.enabled`: disabled by default; when enabled, loopback binding and a token are mandatory. The admin plane exposes `/healthz`, `/metrics`, `/offenders`, `/audit/tail`, and a protected `POST /reload`.

See [`config.example.json`](config.example.json) for the complete example. Honeypot configuration is documented in [`docs/HONEYPOT.md`](docs/HONEYPOT.md), threat boundaries in [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md), the deployment baseline in [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md), and vulnerability reporting in [`SECURITY.md`](SECURITY.md). These detailed documents are currently written in Chinese.

## Configuration comparison

`highwall check --strict` also checks high-risk configuration switches. Only `high` severity warnings make it exit `4`; `medium` warnings are still printed without failing. Use it in enterprise CI to keep these combinations out of production: non-empty `trusted_proxies`, enabling semicolon path parameters or trailing dots/spaces, disabling encoded-separator or duplicate-header rejection, disabling WAF, configuring integrity pins while enforcement is off, and changing audit write failures to `continue`.

`highwall check` only answers whether a candidate configuration can start. `highwall diff` compares the **effective values** after parsing, default expansion, and path normalization, then answers what changes, whether a restart is required, and whether an existing security control is weakened. It does not print admin tokens, webhook tokens, or other secrets; only environment variable names are retained.

```powershell
python -m highwall diff -c config.json --candidate config.next.json
python -m highwall diff -c config.json --candidate config.next.json --json
```

The candidate is fully loaded and checked, including TLS and the admin token. An invalid candidate returns `2` before comparison. Ordering-only differences in Host/method/CIDR allowlists do not produce false changes.

| Exit code | Meaning | Suggested action |
|---|---|---|
| `0` | No effective changes | Continue other checks |
| `1` | Reloadable changes only, with no detected security regression | Review `security_review`, then apply with `SIGHUP` or `POST /reload` |
| `2` | Invalid configuration or command line | Fix the configuration; do not start or reload |
| `3` | Restart-required fields changed, with no blocking security regression | Schedule a rolling restart and review the change |
| `4` | A security regression was detected | Block promotion by default; proceed only after confirming the weakening is intentional |

Security regressions include disabling WAF/DLP/rate limiting/read-only mode, disabling TLS or lowering the minimum TLS version, widening Host/method/path/CIDR/Origin allowlists, removing security headers or integrity pins, weakening threat containment, and relaxing route method/source/body/concurrency/rate limits. Upstream target, admin enablement, TLS certificate/key path, and audit-path changes are reported as non-blocking `security_review` items that still need human review. `diff` is a change-review tool, not proof that a configuration has no vulnerabilities.

## Configuration reload and graceful drain

HighWall supports atomic configuration reload and drained shutdown. A reload fully loads and validates the new configuration and builds a new runtime and TLS context. If any step fails, the old configuration and connections remain active and the process keeps serving.

Run `highwall diff` first: exit code `4` must be treated as a security regression, while exit code `3` means the change cannot be applied by reload alone and needs a rolling restart.

- Use `SIGHUP` on POSIX, or the protected admin `POST /reload` endpoint on Windows (the admin plane must be enabled and the request must carry the Bearer token).
- Reloadable settings include policy, routes, upstream, rate limits, audit, alerting, threat/DDoS detection, the admin token, TLS certificate contents and paths, and timeouts.
- Listener address/port, `max_connections`, `max_inflight_requests`, TLS enablement, and admin listener settings cannot be changed by reload. Such changes return `rejected` and require a restart.
- Unchanged rate-limit buckets, adaptive bans, honeypot bans, attacker marks, circuit breakers, and metrics are reused; changed components are rebuilt. The old runtime is released after its in-flight requests finish.
- `server.shutdown_timeout` controls the drain wait, 30 seconds by default; remaining connections are closed after the timeout. New connections receive 503 while draining (TLS connections are closed directly).
- Certificate rotation: replace the certificate/key files or change their paths and trigger a reload. New handshakes use the new certificate; established connections keep their old context until they finish.

```powershell
curl.exe -X POST -H "Authorization: Bearer $env:HIGHWALL_ADMIN_TOKEN" http://127.0.0.1:18091/reload
```

## Troubleshooting

**No Webhook alert arrived.** Confirm that `alerting.enabled=true` is in the configuration and that `HIGHWALL_ALERT_WEBHOOK` exists in the same process environment as HighWall. A shell variable with alerting disabled sends nothing. Check that the receiver returns 2xx, then inspect `alert_failed_total` and `alert_dropped_total`. Keep the admin plane off the public internet.

**No attacker mark was created.** Only a `confirmed` actor is written to `offenders.json`; `suspected` traffic only receives a throttle or alert. Check `score_threshold`, `confirm_score`, and `confirm_after_seconds`, and verify that the service account can write `offender_path`. A mark is risk correlation, not authentication or a permanent ban.

**Normal users are being throttled.** Fingerprints are correlated by `/24` or `/64` source prefix, so shared NAT, proxy pools, and monitoring probes can be affected. Start in `monitor` mode, then tune thresholds and slots; use route ACLs or source exceptions to separate normal traffic when necessary. In a local loopback stress test, all clients normally appear as `127.0.0.1`; if auto-ban or `agent_mode=block` is enabled, stress traffic and normal requests share one ban bucket. Bind test clients to distinct loopback sources such as `127.0.0.2`, or disable that containment path before comparing normal requests.

**Which DDoS layer can HighWall mitigate automatically?** It can shed sustained L7 overload after traffic reaches the proxy, preserving process and upstream capacity. It cannot absorb bandwidth-based L3/L4 DDoS, spoofed-source SYN floods, or carrier-side congestion; those still belong at the CDN, carrier, or scrubbing provider. HighWall may become unreachable before it can alert, so an external heartbeat and upstream scrubbing integration remain mandatory.

## Deployment principles

1. Bind to loopback for acceptance testing first, then bind the business interface. Do not expose it directly to the public internet.
2. Run under a dedicated low-privilege account and separate ACLs for configuration, audit, certificate directories, and the runtime account.
3. Do not start a production instance from a WSL-writable directory, a shared development workspace, or any directory writable by an attacker.
4. Keep the upstream on loopback or a private network and use a host firewall to restrict gateway-to-upstream and operations-to-admin traffic.
5. Enable TLS in production and grant private-key access only to the service account. Do not expose a self-signed certificate to external users.
6. Preserve existing network isolation and user/namespace separation. HighWall cannot replace operating-system boundaries.
7. Run `highwall check` and `highwall inspect` before starting the service, and run `highwall diff` before promoting a configuration. A bad configuration should make the process refuse to start rather than fail open.
8. Continuously ship audit logs off-host or write them to immutable storage. A locally writable log cannot resist an attacker with the same privileges. Run offline recovery drills regularly.
9. Prefer route-level read-only mode, method subsets, and source restrictions for high-risk write APIs. Do not let `GET` perform deletion, transfers, configuration changes, or other side effects.
10. Observe fingerprints and marks in `monitor` mode first, confirm shared NAT and normal automation are not harmed, then enable `tarpit`; protect the mark file and audit logs with the same ACL discipline.
11. Route DDoS alerts to an external NOC and configure an active heartbeat independent of the HighWall host. L3/L4 scrubbing, carrier coordination, and upstream capacity expansion remain outside this product.

## Tests and smoke checks

```powershell
Set-Location <HighWall checkout>
python -m pip install -e ".[dev]"
python -m ruff check highwall scripts tests
python -m mypy
python -m coverage run --branch -m unittest discover -s tests -v
python -m coverage report
```

Tests use temporary directories and temporary loopback ports only. They do not modify firewalls, port proxies, or external services. `coverage report` reads the 80% line/branch gate from `pyproject.toml` and exits non-zero below it.

To check only threat detection, attacker marks, slow slots, the DDoS state machine, and the Webhook queue:

```powershell
python -m unittest tests.test_threat -v
```

Before a release, also verify syntax and the example configuration:

```powershell
python -m compileall -q highwall scripts tests
python -m highwall check -c config.example.json
python -m highwall check -c config.example.json --strict
python -m highwall diff -c config.example.json --candidate config.example.json
```

The parser fuzzer uses a deterministic seed and treats only `HighWallError` as an expected rejection; any other exception, timeout, or crash fails the run:

```powershell
python -m scripts.fuzz_parser --iterations 20000 --seed 20261028
```

Fuzzing finds unhandled parser-boundary exceptions and performance regressions. It is not a formal proof and does not replace code review.

The local performance baseline uses a temporary loopback upstream and ephemeral ports:

```powershell
python -m scripts.benchmark_proxy
python -m scripts.benchmark_proxy --json
```

It measures direct-upstream, HighWall-allowed, and WAF-blocked requests and reports p50/p95/p99 plus throughput. Results depend on host load, audit writes, DLP/WAF rules, and the Python version. Treat them as a same-host regression baseline, not a capacity SLA or procurement commitment.

The current suite covers strict parsing, path-parameter and trailing-dot bypasses, case-variant route bypasses, request encoding, a WAF bypass matrix, DLP (binary, UTF-16, response headers, and `Set-Cookie` false positives), route rate limits, HSTS, audit redaction, route policies, read-only mode, response pinning, the circuit-breaker state machine, in-flight and route-concurrency backpressure, custom honeypots, first-hit bans, attacker fingerprints/marks/slow slots, the DDoS state machine, alert deduplication and queue backpressure, the admin plane, configuration generation and overwrite rules, diff restart/security-regression classification, and the host-audit script. Windows integration tests start a real loopback gateway and verify TLS fingerprint correlation, confirmed slow responses, zero upstream forwarding for tarpitted requests, audit persistence, drift detection, reconfiguration backups, and shutdown flow without modifying the firewall, port proxies, or external services.

The cross-layer loopback attack/defense acceptance suite lives in `tests/test_attack_defense.py`. It chains a real L4Wall, HighWall, and a stub upstream over TCP and covers L4 bans/rate limits/timeouts, shared-ban failure isolation, L7 Host/smuggling/traversal/WAF/DLP/CSRF/XFF, and the direct-to-HighWall/upstream bypass boundary. See [docs/ATTACK_TESTING.md](docs/ATTACK_TESTING.md) for the full matrix, measured results, and unverified items.

The native core has Rust unit, protocol, and live-listener tests. All 148 `cargo test --all-targets --locked` cases pass, covering real TCP/TLS/QUIC/H1/H2/H3 listeners, PROXY v2, Retry, unknown ALPN, 0-RTT, connection migration, WAF/DLP, gRPC/trailers, resource budgets, and TCP reconnection churn:

```powershell
cd subprojects/native-core
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --all-targets --locked
cargo build --release --locked
```

The real L4Wall-to-native chain test is skipped by default. After building the release binary, enable it explicitly:

```powershell
$env:HIGHWALL_RUN_NATIVE_CHAIN='1'
python -m unittest tests.test_native_chain -v
```

Without a Rust toolchain, download and verify a `highwall-native-core-*` binary from a Release, point `HIGHWALL_NATIVE_CORE_BIN` at it, and run the same chain test. This validates the real L4Wall-to-native H1 process path, but does not replace the H2/H3/gRPC Rust source tests, which still require `cargo test` or CI. Rebuild the binary for branch changes; an older Release asset is not evidence for new code.

GitHub Actions runs Ruff, mypy, coverage, and the full suite on Ubuntu/Windows with Python 3.10–3.15. CodeQL scans every pull request and weekly; Dependabot checks Actions, Python development dependencies, and the Docker base image weekly. All third-party Actions are pinned to commit SHAs, and release images carry an SBOM, provenance, a cosign signature, and a GitHub attestation.

## License

HighWall is released under the [Apache License 2.0](LICENSE). Copyright and attribution information is in [NOTICE](NOTICE). You may use, modify, distribute, and commercially deploy it within the terms of the license. The license includes an explicit patent grant and patent-retaliation terms, and the software is provided without warranty.

HighWall is not a “set it and forget it” magic wall. It provides a set of auditable, testable, default-deny L7 invariants. Real security still depends on defense in depth.
