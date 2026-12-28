# HighWall APT Workbench console API

`highwall-console-api` is the backend of the HighWall APT Workbench. It serves the case
queue, case timeline, entity graph, structured hunt, typed response plan approvals and the
platform health view.

The API is API-first and database-free by default: **demo mode** reads the synthetic
fixtures in [`../fixtures/workbench`](../fixtures/workbench) and starts without PostgreSQL,
ClickHouse, Kafka or Docker.

## Run the demo

```powershell
cd subprojects/platform/console-api
python -m pip install -e ".[dev]"
python -m highwall_console_api
```

The API listens on `http://127.0.0.1:14093` and only binds to loopback in demo mode.

To serve the built console from the same process:

```powershell
$env:WORKBENCH_CONSOLE_DIST = "$PWD/../console/dist"
python -m highwall_console_api
```

Client side routes such as `/cases` or `/cases/<id>` fall back to the application shell, so a
direct navigation or a reload keeps working. The fallback only applies to the known
console routes (`/cases`, `/hunt`, `/approvals`, `/system`). The `/api` namespace and every
other path keep the JSON error contract, so a mistyped endpoint never returns the console
homepage. A request for a missing static file still returns 404.

## Modes

| Variable | Demo mode (default) | Live mode |
|---|---|---|
| `WORKBENCH_MODE` | `demo` | `live` |
| `WORKBENCH_API_LISTEN` | `127.0.0.1` only, any other host is refused | deployment managed |
| `WORKBENCH_API_PORT` | `14093` | `14093` |
| `WORKBENCH_FIXTURE_DIR` | optional override | not read at all |
| `WORKBENCH_TRUSTED_IDENTITY_HEADER` | not used, the demo role header is used | required, the identity comes from the trusted proxy |
| `WORKBENCH_TRUSTED_TENANT_HEADER` | not used | optional, defaults to `x-forwarded-tenant`, defines the tenant scope |
| `WORKBENCH_CLICKHOUSE_URL` | not used | required, base HTTP(S) URL of the ClickHouse endpoint |
| `WORKBENCH_CLICKHOUSE_DATABASE` | not used | optional, defaults to `highwall` |
| `WORKBENCH_CLICKHOUSE_USER` | not used | optional, defaults to `default` |
| `WORKBENCH_CLICKHOUSE_PASSWORD` | not used | optional |
| `WORKBENCH_CLICKHOUSE_TIMEOUT_SECONDS` | not used | optional, defaults to `10` |
| `WORKBENCH_POSTGRES_DSN` | not used | required, PostgreSQL DSN |
| `WORKBENCH_AUDIT_DSN` | not used | optional, must match `WORKBENCH_POSTGRES_DSN`; defaults to it |
| `WORKBENCH_POSTGRES_STATEMENT_TIMEOUT_MS` | not used | optional, defaults to `10000` |
| `WORKBENCH_ALLOWED_ORIGINS` | optional comma separated allow list | optional comma separated allow list |
| `WORKBENCH_REPLAY_ENABLED` | `true` is rejected at startup | `true` is rejected at startup |
| `WORKBENCH_RESPONSE_EXECUTOR` | `disabled` or side-effect-free `simulated` | `disabled`; real adapters are injected by the deployment |
| `WORKBENCH_DETECTION_DATABASE` | optional detection SQLite path | optional platform detection SQLite path |
| `WORKBENCH_INTEL_DATABASE` | optional intel SQLite path | optional threat-intel SQLite path |
| `WORKBENCH_VULNERABILITY_DATABASE` | optional vulnerability SQLite path | optional asset-vulnerability SQLite path |
| `WORKBENCH_CONSOLE_DIST` | optional static console directory | optional |

Live mode fails fast when authentication or either storage configuration is incomplete and
**never loads the demo fixtures**. Install the platform package and its PostgreSQL extra before
starting the live API:

```powershell
python -m pip install -e ".[dev]"
python -m pip install -e "..[postgres]"
```

The 2A live path uses `ClickHouseEventSink` for bounded telemetry reads,
`PostgresEntityStore` for entity identity and one-hop relations, and the workbench
control-plane tables for cases, approvals and saved queries. The control-plane schema is
created by the PostgreSQL store during startup. Live case, approval and saved-query writes
insert their audit row into `workbench_audit_log` inside the same transaction. The business
row and audit row therefore commit together or roll back together; demo mode keeps the
in-memory audit log.

Approved response plans can be submitted through the typed action gateway. Demo deployments
may explicitly select the side-effect-free `simulated` executor. A real deployment must inject
a `ResponseExecutor` implementation whose `supported_actions` is limited to the server-side
allowlist. The durable execution ID is deterministic and must be used by the adapter as its
idempotency key.

The real ClickHouse/PostgreSQL smoke test requires both services. A local disposable
PostgreSQL/ClickHouse run has passed schema creation, telemetry/entity reads, case updates,
saved queries and approval decisions. If either the database driver or a backing service is
unavailable, live startup fails or the corresponding operations return
`live_store_unavailable`; no fixture fallback occurs.

Live timelines currently require events to carry `extensions.case_id` or
`extensions.workbench_case_id`. A separate event-to-case link table and ingestion workflow
remain future work.

The session cookie is owned by the BFF that sits in front of this service. This service
does not issue sessions, so `WORKBENCH_SESSION_SECRET` is not part of its configuration.

## Roles and tenant scope

| Role | Capabilities |
|---|---|
| `viewer` | read cases, entities, query results and health |
| `analyst` | viewer plus case status/owner changes, saved queries and exports |
| `responder` | analyst plus approval and rejection of response plans |
| `admin` | responder plus the audit trail |

Demo mode resolves the role from the `X-Workbench-Role` request header and shows a
`DEMO MODE` badge in the console. Live mode resolves the identity from the trusted proxy
header and never accepts a role from a request body or query string.

Every principal carries a tenant scope. In demo mode the scope is the demo tenant, in live
mode it comes from the trusted tenant header. A case, an entity, a response plan or a hunt
query outside that scope is refused with `tenant_not_allowed` (403).

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/healthz/live` | process liveness probe; requires no identity or storage |
| `GET` | `/healthz/ready` | dependency readiness probe; returns 503 until required live dependencies are available |
| `GET` | `/api/v1/session` | mode, active role and the resource budgets |
| `GET` | `/api/v1/health` | API state plus every monitored component |
| `GET` | `/api/v1/cases` | case queue, filter by severity, status, owner, text and time |
| `GET` | `/api/v1/cases/owners` | distinct owners of the cases in the tenant scope, for the owner filter |
| `GET` | `/api/v1/cases/{case_id}` | case summary, advisory and involved entities |
| `PATCH` | `/api/v1/cases/{case_id}` | change status and owner (analyst and above) |
| `GET` | `/api/v1/cases/{case_id}/timeline` | timeline and evidence list |
| `GET` | `/api/v1/entities/{entity_id}` | entity identity, aliases, attributes and source |
| `GET` | `/api/v1/entities/{entity_id}/neighbors` | one-hop relations with direction and confidence |
| `GET` | `/api/v1/entities/{entity_id}/cases` | cases that reference the entity |
| `POST` | `/api/v1/query` | bounded structured hunt, no raw SQL |
| `POST` | `/api/v1/query/export` | audited JSONL export (analyst and above) |
| `GET` | `/api/v1/queries` | saved hunt queries |
| `POST` | `/api/v1/queries` | save a named hunt query (analyst and above) |
| `POST` | `/api/v1/replays/preview` | read-only replay dry run |
| `POST` | `/api/v1/replays` | real replay, disabled by default, responder and above |
| `GET` | `/api/v1/approvals` | response plan approval queue |
| `POST` | `/api/v1/approvals` | idempotently create a pending typed response plan |
| `POST` | `/api/v1/approvals/plans/preview` | preview and policy-check a response plan |
| `GET` | `/api/v1/action-catalog` | typed response action catalog |
| `GET` | `/api/v1/approvals/{approval_id}` | one response plan with impact and risks |
| `GET` | `/api/v1/approvals/{approval_id}/policy` | response plan policy validation |
| `POST` | `/api/v1/approvals/{approval_id}/decision` | approve or reject with a plan hash |
| `POST` | `/api/v1/approvals/{approval_id}/execute` | execute one approved plan through a typed adapter |
| `GET` | `/api/v1/findings` | tenant-scoped detection findings |
| `GET` | `/api/v1/case-drafts` | tenant-scoped detection case drafts |
| `GET` | `/api/v1/campaigns` | tenant-scoped long-running campaigns |
| `GET` | `/api/v1/campaigns/{campaign_id}` | one tenant-scoped campaign |
| `GET` | `/api/v1/campaigns/{campaign_id}/investigation` | campaign findings, entities and bounded one-hop graph |
| `GET` | `/api/v1/campaigns/{campaign_id}/timeline` | de-duplicated campaign evidence timeline |
| `GET` | `/api/v1/campaigns/{campaign_id}/graph/paths` | bounded tenant-scoped entity path |
| `GET` | `/api/v1/campaigns/{campaign_id}/intel` | campaign entity alias threat-intel matches |
| `GET` | `/api/v1/campaigns/{campaign_id}/vulnerabilities` | vulnerability context for campaign assets |
| `GET` | `/api/v1/campaigns/{campaign_id}/compare/{other_campaign_id}` | read-only campaign similarity comparison |
| `PATCH` | `/api/v1/campaigns/{campaign_id}/status` | versioned campaign lifecycle transition |
| `GET` | `/api/v1/campaigns/{campaign_id}/transitions` | append-only campaign transition ledger |
| `POST` | `/api/v1/campaigns/{campaign_id}/promote` | idempotently promote an open campaign into a triage case |
| `POST` | `/api/v1/case-drafts/{draft_id}/promote` | idempotently promote a draft into a triage case |
| `GET` | `/api/v1/audit` | redacted audit trail (admin only) |

### Response contract

Success:

```json
{"data": {}, "meta": {"request_id": "req_...", "generated_at": "2026-12-09T05:20:00.000Z"}}
```

List:

```json
{"data": [], "meta": {"request_id": "req_...", "page": 1, "page_size": 25, "total": 0}}
```

Error:

```json
{"error": {"code": "validation_failed", "message": "...", "fields": {}, "request_id": "req_..."}}
```

Every response carries `X-Request-ID`. A valid client request id is reused, otherwise the
API generates one.

### ATP evidence contract

Every timeline and hunt event carries two additive evidence fields:

- `compatibility_mode`: `strict`, `business_compatible`, or `null`.
- `agent`: the typed Agent Action Gateway decision context, or `null`.

The `agent` object is a projection of
`highwall.agent-decision-audit.v1`. It contains `action_id`, `policy_id`,
`policy_sha256`, `agent_id`, `agent_version`, `session_id`, `principal_id`, `tool_id`,
`operation`, `resource_sha256`, `destination`, `data_classification`, `risk`,
`decision`, `reason_code`, `matched_rule_id`, `approval_id`, `audit_sequence`,
`previous_hash`, and `record_hash`. `risk` is `low|medium|high|critical`; the Agent
`decision` is `allow|deny|require_approval`. These fields are distinct from the
Workbench event's top-level `decision`. The API never returns the raw Agent resource,
prompt, tool arguments, or tool result.

`POST /api/v1/query`, `POST /api/v1/query/export`, replay requests, and saved query
parameters accept these optional hunt filters:

```json
{
  "compatibility_mode": "business_compatible",
  "agent_id": "analysis-agent",
  "tool_id": "http/send",
  "agent_decision": "require_approval"
}
```

The filters are applied by the telemetry store before result limiting on both SQLite and
ClickHouse paths. Omit a filter or send `null` for `compatibility_mode` /
`agent_decision` to leave it unset. Missing historical evidence remains `null`; it is not
reported as strict or allowed. Agent Gateway events project to event type `agent` and
event class `agent_activity`.

## Resource budgets

| Budget | Value |
|---|---|
| Default page size | 25 rows |
| Maximum page size | 100 rows |
| Maximum timeline page size | 200 rows |
| Default hunt limit | 100 rows |
| Maximum hunt limit | 1000 rows |
| Default hunt window | 7 days, wider windows need the admin role and a confirmation |
| Hunt timeout | 5 seconds, enforced with a real deadline |
| Hunt admission budget | 8 queries running plus queued, saturated requests get 503 `query_capacity` |
| Maximum request body | 64 KiB, counted while the body is read |

The request body budget is enforced on the declared `Content-Length` **and** on the bytes
that are actually received. The read stops as soon as the budget is exceeded, so a chunked
request never forces a large allocation.

The hunt budget is a real deadline: the query runs in a bounded worker and the request
returns `query_timeout` (503) once the budget is spent, even when a storage adapter
blocks. A running adapter cannot be cancelled by the runtime, so an admission budget
limits how many of them may be outstanding at the same time. When the budget is exhausted
the request is refused with `query_capacity` (503) instead of queueing more work. The
deadline is passed to the repository so a cooperative adapter can stop early.

The admission slot is released by the completion callback of the query future. The
callback runs exactly once for a finished, failed or cancelled future, so a query that is
cancelled while it is still queued never loses its slot. The current budget is reported
by `GET /api/v1/session` and by the health endpoint.

## Security boundaries

- No endpoint accepts raw SQL, shell commands, scripts, URL fetches or plugin code.
- Cookies, authorization headers, request bodies, response bodies, passwords, tokens, DSNs
  and private keys are redacted before a payload leaves the process.
- Errors never contain a stack trace, SQL, an absolute path or an internal host name.
- The response plan hash is recomputed on the server and compared with the client value.
- Case mutations, saved queries, exports, replays, approvals and authorization failures are
  written to the audit trail. Refused approval decisions are audited as well, and the
  operator comment is part of the audit summary.
- Live case, approval and saved-query changes write their audit rows in the same PostgreSQL
  transaction. An audit insert failure rolls back the business row instead of returning a
  partial success.
- Log records pass through a redaction filter that is installed on the package logger, the
  root logger and the server loggers.
- The console API never exposes a firewall, service, certificate or storage control.
- A real replay is refused unless a replay executor is wired in. The endpoint never reports
  a replay that did not happen, and the refusal is audited as `replay.refused`.

## PostgreSQL migrations

Live mode applies the versioned Workbench migration catalog during startup. An operator can
also run the same idempotent entry explicitly before a deployment:

```powershell
$env:WORKBENCH_POSTGRES_DSN = "postgresql://..."
python -m highwall_console_api --migrate-postgres
```

The `workbench_schema_migrations` ledger records each `component`, version and SQL checksum.
Transactions use a PostgreSQL advisory lock so concurrent instances apply each migration once.
An existing unversioned Workbench schema is adopted without deleting rows. A checksum mismatch
or failed migration rolls back the pending migration batch and fails startup instead of
continuing with divergent storage.

`/healthz/live` reports only whether the process can serve HTTP. `/healthz/ready` is always
ready in demo mode; in live mode it returns 503 when a required dependency is broken,
disabled or does not report health. The detailed business view at `/api/v1/health` is
unchanged.

### Control-plane backup and restore

The PostgreSQL control plane has a portable logical backup containing only the allowlisted
Workbench tables and migration ledger:

```powershell
python -m highwall_console_api --backup-postgres C:\protected-backups\workbench.json.gz

python -m highwall_console_api --restore-postgres C:\protected-backups\workbench.json.gz `
  --confirm-restore --replace-existing
```

Every backup has a companion `.sha256` file. Restore verifies the checksum, service migration
catalog and row shapes before changing the target. Locked table replacement runs in one
transaction; restore refuses non-empty target tables unless `--replace-existing` is supplied,
and a failed insert rolls back all changes.

Backups contain response plans and audit records. Store them in a protected location with
restricted access. The logical archive provides corruption detection, not encryption; backup
storage encryption and off-host replication remain deployment responsibilities.

SQLite state stores use the SQLite online backup API, so WAL snapshots include committed data
without stopping the writer:

```powershell
python -m highwall_console_api --backup-sqlite C:\state\detection.sqlite3 C:\protected\detection.sqlite3
python -m highwall_console_api --restore-sqlite C:\protected\detection.sqlite3 C:\state\detection.sqlite3 `
  --confirm-restore --replace-existing
```

Restore verifies the companion checksum and `PRAGMA integrity_check`, writes a temporary
database, and replaces the target only after verification. Active or stale `-wal`/`-shm`
files block replacement; stop writers and checkpoint before restore.

ClickHouse uses the server-side native backup engine. The server must define an allowed backup
disk; the example configuration is:

```xml
<clickhouse>
  <storage_configuration>
    <disks>
      <backups><type>local</type><path>/var/lib/clickhouse/backups/</path></backups>
    </disks>
  </storage_configuration>
  <backups><allowed_disk>backups</allowed_disk></backups>
</clickhouse>
```

With `WORKBENCH_CLICKHOUSE_URL`, database, user and password configured:

```powershell
python -m highwall_console_api --backup-clickhouse backups platform/2026-12-22
python -m highwall_console_api --restore-clickhouse backups platform/2026-12-22 `
  --confirm-restore --replace-existing
```

The real deployment should point the `backups` disk at encrypted object storage with
versioning or object lock. The native backup engine owns archive metadata and integrity.
Plain HTTP ClickHouse endpoints are rejected by default. Only a trusted local lab may set
`WORKBENCH_CLICKHOUSE_ALLOW_INSECURE_HTTP=true`; production endpoints must use HTTPS.

## Metrics and SLOs

`GET /metrics` exposes Prometheus text without authentication and is excluded from the API
OpenAPI contract. It provides:

- console HTTP request, error, in-flight and duration histogram metrics;
- query rejection counters by `capacity` and `timeout`;
- current query admission limit and available slots;
- process uptime.

The initial SLI/SLO and alert definitions are in
[`docs/APT-M5-PRODUCTION-SLO.md`](../../../docs/APT-M5-PRODUCTION-SLO.md). External metrics for
connector lag, detection latency, backup freshness and host/database HA remain deployment
integration work and must not be represented as already collected.

## Verification

```powershell
cd subprojects/platform/console-api
python -m unittest discover -s tests -v
python -m ruff check highwall_console_api tests
python -m mypy highwall_console_api

# Optional real PostgreSQL atomic-audit regression
$env:WORKBENCH_TEST_POSTGRES_DSN = "postgresql://..."
python -m unittest tests.test_migrations_postgres tests.test_postgres_backup tests.test_atomic_audit_postgres -v
```

The demo fixtures are generated and reproducible:

```powershell
cd subprojects/platform
python scripts/build_workbench_fixtures.py --check
```

## Known limitations

- Demo mode keeps the audit log, case mutations and saved queries in memory, so a restart
  resets the demo state. Live mode writes cases, approvals and saved queries to PostgreSQL
  and writes audit records to the append-only `workbench_audit_log` table.
- The entity store and the telemetry store are fixtures in demo mode. Live mode uses the
  configured ClickHouse and PostgreSQL adapters and never falls back to fixture data. The
  local live path has passed real PostgreSQL and ClickHouse smoke tests, but not production
  scale, failover or long-running fault-injection tests.
- The live audit table is application-level append-only. Database administrators can still
  rewrite rows; hash chaining, WORM storage and independent audit export are not implemented.
- Detection findings and case drafts can be read when `WORKBENCH_DETECTION_DATABASE` points
  to the platform SQLite detection store. Promotion creates an idempotent triage case and
  writes `case.created`; it never executes a response action.
- Campaigns are generated and persisted by the platform detection runner/CLI and exposed as
  read-only records. The console API never recomputes campaign correlation in the browser.
- Atomic management writes require the audit store to be the same PostgreSQL database as the
  control plane, so `WORKBENCH_AUDIT_DSN` must match `WORKBENCH_POSTGRES_DSN`. An independent
  audit sink will require a reviewed replication or export pipeline.
- The repository includes the typed response gateway and a side-effect-free simulator, but no
  production EDR, IdP, firewall or credential adapter. Those integrations must implement the
  idempotent `ResponseExecutor` contract before live execution is enabled.
- A process crash after the external side effect but before the final transaction leaves the
  execution at `queued`; an adapter exception whose outcome cannot be confirmed becomes
  `unknown`. Retries reuse the same execution ID, but automatic reconciliation and a full
  operator resolution workflow are not implemented yet.
- The replay feature flag cannot be switched on without an executor. The service refuses to
  start instead of pretending the feature is available.
