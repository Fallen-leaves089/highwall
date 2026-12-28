# HighWall Platform

`highwall-platform` 是完整 APT 平台的 M1 参考实现。当前只包含：

- 统一事件信封 `highwall.apt.event.v1` 与严格 JSON 校验。
- 跨语言 JSON Schema：`highwall_platform/schemas/highwall.apt.event.v1.schema.json`。
- HighWall JSONL 审计事件归一化。
- 可重启的 HighWall 审计文件跟随、轮转感知和批量投递。
- 基于 SQLite 的幂等本地事件存储和 JSONL 导出。
- 基于标准库 HTTP 的 ClickHouse 生产遥测适配器。
- 可选 Kafka/Redpanda 事件总线适配器。
- 可选 PostgreSQL 实体、别名和关系图谱。
- 有界事件查询与可预演回放服务。
- 带 Bearer token、请求大小、批次和来源限制的 JSON 采集入口。
- 同源/跨源事件 ID、完整性摘要和重复投递验收。
- M2.1 声明式检测引擎、稳定 Finding、案件草案关联和 SQLite 持久化。
- M2.2 可恢复持续检测运行器（checkpoint、lookback、批量有界）。
- M2.3 IdP/EDR/网络/云审计 canonical source adapters 与首条跨源攻击链。
- M2.4 canonical JSONL source connector：文件游标、轮转恢复、幂等写入和 DLQ。
- M2.5 source health：连接器最后成功时间、积压、重复、schema/JSON 错误和 DLQ 分类。
- M2.6 connector runtime：严格 JSON 清单、多源顺序监管、独立失败隔离和指数退避。
- M2.7 bounded HTTP pull：主机白名单、TLS、凭据环境变量、响应预算、checkpoint 和分页。
- M3.1 campaign correlation：跨天实体关联、ATT&CK 技术聚合、稳定 Campaign 与只读 API。
- M3.2 campaign investigation：Finding、实体属性、一跳关系图、共享实体战役和证据摘要。
- M3.3 campaign promotion：分析师将 open Campaign 幂等转为正式 Workbench 案件并写入审计。
- M3.4 campaign timeline：去重证据事件、阶段间隔和规则/技术序列。
- M3.5 bounded graph path：从 Campaign 实体出发的租户隔离、深度≤3最短路径。
- M3.6 threat intelligence：租户隔离 IOC 导入、过期过滤和 Campaign 实体别名命中。
- M3.7 vulnerability context：资产漏洞、CVSS、利用和补丁状态接入 Campaign 调查。
- M3.8 campaign comparison：共享实体/技术/时间相似度与只读合并建议。
- M3.9 campaign lifecycle：版本化状态机、append-only transition ledger 和人工推进。
- M4.1 response policy：固定动作目录、目标/TTL/风险约束和审批执行前策略校验。
- M4.2 response plans：服务端预览、严格校验、幂等创建待审批计划与创建审计。
- M7.1 Agent Gateway decision audit canonical adapter and typed Workbench evidence.
- M7.4 initial Agent tool-pivot rules：同一固定策略下的阻断后替代工具/操作尝试。
- APT 工作台控制台 API（`console-api/`）与 Web 控制台（`console/`）。

当前仍不是完整 M1，也不包含自动响应执行器；检测内置 7 条初始规则，其中两条只覆盖
Agent Gateway 审计可证明的工具绕路窄场景，其他 ATT&CK 技术和跨源战役关联仍在后续阶段。

## APT 工作台（v0.1）

工作台是案件与实体的调查界面，包含 Cases、Hunt、Approvals 和 System Health 四个模块：

- `console-api/`：FastAPI 后端，提供案件、实体、结构化查询、审批和健康接口。
- `console/`：React + TypeScript 前端。
- `fixtures/workbench/`：演示模式使用的合成数据。

演示模式不需要 PostgreSQL、ClickHouse、Kafka 或 Docker：

```powershell
pwsh subprojects/platform/scripts/start_workbench_demo.ps1
```

或者分开启动：

```powershell
cd subprojects/platform/console-api
python -m pip install -e ".[dev]"
python -m highwall_console_api          # http://127.0.0.1:14093

cd subprojects/platform/console
npm ci
npm run dev                              # http://127.0.0.1:5180
```

说明文档：

- [`console-api/README.md`](console-api/README.md)
- [`console/README.md`](console/README.md)

## 安装

```powershell
cd subprojects/platform
python -m pip install -e ".[dev]"
```

启用 Kafka/Redpanda：

```powershell
python -m pip install -e ".[bus]"
```

启用 PostgreSQL 实体图谱：

```powershell
python -m pip install -e ".[postgres]"
```

## 使用

采集入口默认只允许回环监听。远程部署必须放在受信任的 TLS/mTLS 反向代理后面，并显式传入 `--allow-remote-listen`：

```powershell
$env:HIGHWALL_COLLECTOR_TOKEN = "<32+ random characters>"
python -m highwall_platform serve `
  --source-id edge-main `
  --tenant-id tenant_demo `
  --database .runtime-platform/events.sqlite3
```

如需在采集器 `/healthz` 中汇总 canonical source connector 状态，可将只读状态库一并挂载：

```powershell
python -m highwall_platform serve `
  --source-id edge-main `
  --tenant-id tenant_demo `
  --database .runtime-platform/events.sqlite3 `
  --connector-state-database .runtime-platform/canonical-source-state.sqlite3 `
  --connector-stale-after 300
```

采集请求：

```http
POST /v1/events/json HTTP/1.1
Authorization: Bearer <token>
Content-Type: application/json

{"events":[{...EventEnvelope...}]}
```

使用 ClickHouse 作为采集器事件存储：

```powershell
$env:CLICKHOUSE_PASSWORD = "<password>"
python -m highwall_platform serve `
  --event-store clickhouse `
  --clickhouse-url https://clickhouse.example.internal:8443 `
  --clickhouse-database highwall `
  --clickhouse-table events `
  --clickhouse-user highwall_writer `
  --source-id edge-main `
  --tenant-id tenant_demo
```

ClickHouse 表默认使用 `ReplacingMergeTree(version)` 按 `(tenant_id, event_id)` 异步收敛重复事件。
因此采集器返回的是“本次写入成功”，不是同步去重结论；需要精确唯一计数时使用
`uniqExact(event_id)`，需要最新状态时按 ClickHouse 查询语义处理。

同时发布到 Kafka/Redpanda：

```powershell
python -m highwall_platform serve `
  --event-store clickhouse `
  --event-bus kafka `
  --kafka-bootstrap-servers 127.0.0.1:9092 `
  --kafka-topic highwall.events.v1 `
  --kafka-client-id highwall-collector `
  --tenant-id tenant_demo `
  --source-id edge-main
```

Kafka 事件键使用 `tenant_id`，消息头包含 schema、事件 ID、来源和完整性摘要。
Topic 必须预先存在；采集器不会依赖 broker 自动建 Topic。Kafka 写入成功后若 ClickHouse
写入失败，采集器返回 503，重试可能让同一事件进入 Kafka 多次，由下游按 `event_id` 去重。
如 broker 需要 TLS/SASL，可通过 `HIGHWALL_KAFKA_CONFIG` 环境变量提供 JSON 字符串配置；
受保护的 bootstrap、client id、幂等性和超时字段不能覆盖。

PostgreSQL 实体存储提供：

- `platform_entities`：资产、用户、设备、IP 等实体及 JSONB 属性。
- `platform_entity_aliases`：主机名、账号、外部 ID 等别名解析，冲突默认失败。
- `platform_entity_edges`：带关系类型、方向、置信度和证据事件 ID 的实体边。

查询与回放接口位于 `highwall_platform.query`：

```python
from highwall_platform.query import EventFilter, ReplayService, SQLiteEventQueryService

with SQLiteEventQueryService(".runtime-platform/events.sqlite3") as source:
    replay = ReplayService(source, kafka_bus)
    preview = replay.replay(EventFilter("tenant_demo", limit=100), dry_run=True)
    result = replay.replay(EventFilter("tenant_demo", limit=100), dry_run=False)
```

ClickHouse 的 `ClickHouseEventSink.query_events()` 使用同样的 `EventFilter` 和参数化查询。
回放默认 `dry_run=True`；真正回放仍依赖事件 ID 幂等，不会清除或修改已有事件。

归一化现有 HighWall 审计：

```powershell
python -m highwall_platform normalize `
  --input audit.jsonl `
  --output events.jsonl `
  --source-id edge-main `
  --tenant-id tenant_demo `
  --asset-id asset_public_web
```

导出本地事件：

```powershell
python -m highwall_platform export `
  --database .runtime-platform/events.sqlite3 `
  --output events.jsonl
```

持续跟随 HighWall 审计并投递到本地采集器：

```powershell
python -m highwall_platform ship `
  --audit-file C:\ProgramData\HighWall\audit.jsonl `
  --collector-url http://127.0.0.1:18092 `
  --state-database .runtime-platform/shipper-state.sqlite3 `
  --tenant-id tenant_demo `
  --source-id edge-main `
  --asset-id asset_public_web `
  --start-at end
```

`ship` 保持以下语义：

- 只消费完整换行记录；不完整尾部留到下一次读取。
- 审计文件轮转或文件身份变化后从头重读该文件，依赖事件 ID 幂等去重。
- 采集器完全接受后才提交游标；超时、部分拒绝或计数不一致不会推进游标。
- 默认从现有日志末尾开始；首次导入历史日志时显式使用 `--start-at beginning`。
- 单条日志超过 `max_line_bytes` 或 JSON 损坏时停止并等待人工处理，不能静默跳过。

## M2.1 Detection

检测引擎只接受固定 evaluator 和声明式元数据，不加载 YAML/Python/Shell 规则：

- `HW-APT-T1595-001`：低慢路径扫描。
- `HW-APT-T1110-001`：多来源认证喷洒。
- `HW-APT-T1078-001`：多来源失败后的有效账号活动。
- `HW-APT-T1059-001`：Web/邮件进程派生 shell。
- `HW-APT-T1071.001-001`：周期性外连节奏。

每条规则包含版本、ATT&CK 映射、数据源、时间窗口、分组键、正反例和误报说明。
Finding 保留证据事件 ID、观测时间、来源、规则版本和稳定的 `finding_id`；
同一实体上的多阶段 Finding 会生成 `draft` 状态案件草案，不自动确认案件或执行响应。

```powershell
python -m highwall_platform detect `
  --database .runtime-platform/events.sqlite3 `
  --tenant-id tenant_demo `
  --detection-database .runtime-platform/detections.sqlite3 `
  --start-time 2026-12-10T00:00:00Z `
  --end-time 2026-12-11T00:00:00Z `
  --json
```

持续模式使用同一 detection DB 保存水位，按最大规则窗口回看，批量有界：

```powershell
python -m highwall_platform detect `
  --database .runtime-platform/events.sqlite3 `
  --tenant-id tenant_demo `
  --detection-database .runtime-platform/detections.sqlite3 `
  --watch `
  --batch-size 5000 `
  --lookback-seconds 86400 `
  --poll-interval 30
```

运行器先 upsert Finding / 案件草案，最后推进 checkpoint；进程在两者之间中断时，重叠回看
会重复评估但不会产生重复记录。

### M3.1 Campaign Correlation

跨天/跨周战役关联以 Finding 的共享实体为边，默认允许最长 7 天活动窗口和 72 小时阶段间隔。
至少两个不同规则、且位于同一实体连通组内的 Finding 才会形成 Campaign：

```powershell
python -m highwall_platform campaign `
  --detection-database .runtime-platform/detections.sqlite3 `
  --tenant-id tenant_demo `
  --window-days 7 `
  --max-gap-hours 72 `
  --json
```

`detect` 和 `detect --watch` 会在 Finding 落盘后自动重算 Campaign。查询已持久化战役：

```powershell
python -m highwall_platform campaigns `
  --detection-database .runtime-platform/detections.sqlite3 `
  --tenant-id tenant_demo `
  --status open `
  --json
```

Campaign 保存稳定 ID、Finding、实体、ATT&CK 技术、数据源、证据事件、首末观测时间和置信度。
Console API 提供租户隔离的只读接口：

- `GET /api/v1/campaigns`
- `GET /api/v1/campaigns/{campaign_id}`
- `GET /api/v1/campaigns/{campaign_id}/investigation?neighbors_per_entity=25`
- `GET /api/v1/campaigns/{campaign_id}/timeline`
- `GET /api/v1/campaigns/{campaign_id}/graph/paths?source_entity_id=...&target_entity_id=...`
- `GET /api/v1/campaigns/{campaign_id}/intel`
- `GET /api/v1/campaigns/{campaign_id}/vulnerabilities`
- `GET /api/v1/campaigns/{campaign_id}/compare/{other_campaign_id}`
- `PATCH /api/v1/campaigns/{campaign_id}/status`
- `GET /api/v1/campaigns/{campaign_id}/transitions`
- `POST /api/v1/campaigns/{campaign_id}/promote`

调查接口返回 Campaign、按时间排序的 Finding、实体快照、最多 201 个图节点、去重关系和共享
实体战役。图节点和邻居数有硬上限，原始日志正文不会进入响应。

Campaign 转案只允许 analyst 及以上角色，只接受 `open` 状态。Case ID 由 Campaign ID
确定性生成，重试返回同一案件且不会重复写 `case.created` 审计。

威胁情报指标通过严格 JSONL 导入：

```powershell
python -m highwall_platform intel-import `
  --database .runtime-platform/intel.sqlite3 `
  --tenant-id tenant_demo `
  --input intel.jsonl `
  --json
```

支持 `ip|domain|sha256`，按租户、类型、规范值和过期时间匹配。Console API 使用
`WORKBENCH_INTEL_DATABASE` 只读挂载；情报命中只作为调查上下文，不单独触发响应。

资产漏洞快照通过 `vulnerability-import` 导入，Console API 使用
`WORKBENCH_VULNERABILITY_DATABASE` 挂载。接口只返回 Campaign 资产/设备上的漏洞，
支持开放/全部状态过滤，并统计可利用、已有补丁和严重度数量。

Campaign 状态机：

```text
open -> investigating | closed | false_positive
investigating -> open | contained | closed | false_positive
contained -> investigating | closed
closed | false_positive | suppressed -> open
```

状态更新必须携带 `expected_version` 和原因。业务状态、版本和 transition ledger 在同一
SQLite 事务中提交；检测器重算不会覆盖人工状态。

前端实施要求见
[`../../docs/APT-WORKBENCH-M3-CAMPAIGN-REQUIREMENTS.md`](../../docs/APT-WORKBENCH-M3-CAMPAIGN-REQUIREMENTS.md)。

将 canonical source JSONL 转为统一事件信封：

```powershell
python -m highwall_platform normalize-source `
  --source-type idp `
  --input idp.jsonl `
  --database .runtime-platform/events.sqlite3 `
  --tenant-id tenant_demo `
  --source-id idp-main
```

The source types `agent|idp|edr|network|cloud` may be used. `agent` accepts only
`highwall.agent-decision-audit.v1` records and projects their policy decision, hashes,
identities and audit-chain fields under `extensions.agent`; raw resources are never copied.
Source records reject unknown fields and accept only the documented canonical keys; vendor
connectors must map their responses into this bounded shape before submitting them.

将持续写入的 canonical JSONL 源接入事件库：

```powershell
python -m highwall_platform connect-source `
  --source-type idp `
  --input idp.jsonl `
  --database .runtime-platform/events.sqlite3 `
  --state-database .runtime-platform/idp-state.sqlite3 `
  --tenant-id tenant_demo `
  --source-id idp-main `
  --start-at end
```

连接器只处理完整换行记录；先写事件库/DLQ，最后推进文件 identity + offset 游标。
坏记录进入 DLQ，不静默跳过；进程中断后重试依赖事件 ID 幂等去重。

连接器在同一状态库持久化 `highwall.connector-health.v1` 健康记录。查询全部已登记源：

```powershell
python -m highwall_platform source-status `
  --state-database .runtime-platform/canonical-source-state.sqlite3 `
  --stale-after 300 `
  --json `
  --fail-on-unhealthy
```

状态区分 `healthy`、`running`、`degraded`、`stale`、`broken` 和 `disabled`，并给出最后成功时间、
`source_backlog_bytes`、`source_duplicate_total`、schema/JSON 错误、DLQ 拒绝总数与
连续失败次数。状态查询使用 SQLite 只读连接，不修改运行状态。

多个 canonical 源使用严格 JSON 清单声明：

```powershell
python -m highwall_platform run-connectors `
  --manifest config/connectors.example.json `
  --database .runtime-platform/events.sqlite3 `
  --state-database .runtime-platform/canonical-source-state.sqlite3 `
  --once `
  --json `
  --fail-on-degraded
```

示例见 [`config/connectors.example.json`](config/connectors.example.json)。清单规则：

- 只接受 `highwall.connector-manifest.v1`，拒绝未知字段、重复 `connector_id` 和重复目标。
- 相对路径以清单目录为基准解析；`dead_letter` 为空时使用 `<input>.dlq`。
- 单源 `enabled=false` 时不执行，并在一次性报告中标记 `disabled`。
- 最多 256 个源；单进程按清单顺序执行，避免并发游标和 SQLite 写竞争。
- 单源异常不终止其他源；失败源使用独立指数退避，成功后退避重置。
- 同一清单由持久化 worker lease 保证只有一个活动监管器；崩溃后租约到期可接管。
- `startup_jitter_seconds` 对首次执行做确定性错峰；持久化连续失败数会在重启后继续退避。
- `--once` 适合 CI/巡检；省略时持续按每个源的 `poll_interval_seconds` 调度。
- 一次性运行遇到执行失败或 broken 源返回退出码 1；`--fail-on-degraded` 进一步把
  stale/degraded 也视为失败，且只能与 `--once` 使用。
- `--summary-only` 从 JSON 中移除完整健康对象，避免把源路径写入工单或日志附件。

`connect-source` 和 `run-connectors` 默认写入 SQLite；设置 `--event-store clickhouse` 后可使用
相同的游标、DLQ、幂等和健康语义直接写入 ClickHouse：

```powershell
$env:CLICKHOUSE_PASSWORD = "<secret>"
python -m highwall_platform run-connectors `
  --manifest config/connectors.example.json `
  --state-database .runtime-platform/canonical-source-state.sqlite3 `
  --event-store clickhouse `
  --clickhouse-url http://127.0.0.1:18124 `
  --clickhouse-database highwall `
  --clickhouse-user highwall `
  --clickhouse-password-env CLICKHOUSE_PASSWORD `
  --clickhouse-allow-insecure-http `
  --once
```

非回环 ClickHouse 默认仍要求 HTTPS；`--clickhouse-allow-insecure-http` 只用于受信任本地 lab。
Windows 独立进程快照传感器见
[`../../deploy/windows-sensor/README.md`](../../deploy/windows-sensor/README.md)；Linux
`/proc` 传感器见
[`../../deploy/linux-sensor/README.md`](../../deploy/linux-sensor/README.md)。

### M2.7 受限 HTTP Pull

```powershell
$env:IDP_PULL_TOKEN = "<workload token>"
python -m highwall_platform pull-http `
  --endpoint https://idp.example.test/api/events `
  --allowed-host idp.example.test `
  --source-type idp `
  --tenant-id tenant_demo `
  --source-id idp-api `
  --credential-env IDP_PULL_TOKEN `
  --database .runtime-platform/events.sqlite3 `
  --state-database .runtime-platform/canonical-source-state.sqlite3 `
  --dead-letter .runtime-platform/http-dlq/idp-api.dlq `
  --once `
  --json `
  --fail-on-degraded
```

接口契约固定为：

```json
{
  "records": [],
  "checkpoint": "opaque-next-checkpoint",
  "has_more": false
}
```

- `records` 必须是 canonical IdP/EDR/network/cloud 记录数组。
- `checkpoint` 必须非空并在每页推进；写入事件库和幂等 DLQ 后才提交。
- `has_more=true` 时在当前轮继续请求，单轮页数由 `--max-pages` 限制。
- 非回环 HTTP 一律拒绝；生产端点必须使用 HTTPS。
- 主机必须出现在 `--allowed-host`；URL 不得含内嵌凭据、查询串或 fragment。
- 不跟随重定向；429/5xx 标记为可重试，`Retry-After` 上限 3600 秒。
- bearer token 只从 `--credential-env` 指定的环境变量读取，不进入参数、清单或日志。
- 响应声明大小和实际读取都受 `--max-response-bytes` 限制。

详情见 [`../../docs/APT-ATTACK-COVERAGE.md`](../../docs/APT-ATTACK-COVERAGE.md)。

## 安全边界

- 默认不解析、不持久化 Cookie、Authorization、请求体或原始响应体。
- 归一化后的路径默认保存 SHA-256 摘要，不直接保存原始路径。
- 采集器不接受 chunked 请求、重复 Content-Length 或未知顶层字段。
- 重复 `event_id` 只计为 duplicate，不产生第二条存储记录。
- 无 token、来源不匹配、schema 错误或超限请求均不会写入事件存储。
- 本地 SQLite 只用于 M1 参考验证，不是生产级高可用遥测存储。
- ClickHouse 远程连接必须使用 HTTPS；本地回环允许 HTTP。
- ClickHouse 用户和密码通过参数与环境变量注入，不写入配置文件或日志。
- Kafka token、SASL 密码和证书配置只通过环境变量传入，不进入命令行或日志。
- PostgreSQL DSN 含凭据，必须通过受保护的环境变量或密钥管理注入，不写入仓库配置。

## 验证

```powershell
cd subprojects/platform
python -m unittest discover -s tests -v
python -m ruff check highwall_platform tests
python -m mypy
python scripts/build_workbench_fixtures.py --check
```

工作台后端与前端：

```powershell
cd subprojects/platform/console-api
python -m unittest discover -s tests -v
python -m ruff check highwall_console_api tests
python -m mypy highwall_console_api

cd subprojects/platform/console
npm ci
npm run lint
npm run typecheck
npm run test
npm run build
npm run test:e2e
```

架构与完整验收边界见：

- [`../../docs/APT-PLATFORM-ARCHITECTURE.md`](../../docs/APT-PLATFORM-ARCHITECTURE.md)
- [`../../docs/APT-DATA-SOURCES.md`](../../docs/APT-DATA-SOURCES.md)
- [`../../docs/APT-M1-SERVICE-BOUNDARIES.md`](../../docs/APT-M1-SERVICE-BOUNDARIES.md)
- [`../../docs/APT-WORKBENCH-REQUIREMENTS.md`](../../docs/APT-WORKBENCH-REQUIREMENTS.md)
- [`../../docs/APT-WORKBENCH-IMPLEMENTATION-SPEC.md`](../../docs/APT-WORKBENCH-IMPLEMENTATION-SPEC.md)
- [`../../docs/APT-WORKBENCH-SOURCE-HEALTH-REQUIREMENTS.md`](../../docs/APT-WORKBENCH-SOURCE-HEALTH-REQUIREMENTS.md)
- [`../../docs/APT-WORKBENCH-M3-CAMPAIGN-REQUIREMENTS.md`](../../docs/APT-WORKBENCH-M3-CAMPAIGN-REQUIREMENTS.md)
