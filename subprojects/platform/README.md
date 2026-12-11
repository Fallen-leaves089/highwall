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
- APT 工作台控制台 API（`console-api/`）与 Web 控制台（`console/`）。

当前仍不是完整 M1，也不包含自动响应执行器；检测目前覆盖 5 个 P0 初始规则，
其余 ATT&CK 技术和跨源战役关联仍在后续阶段。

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
python -m highwall_console_api          # http://127.0.0.1:18093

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

将 canonical source JSONL 转为统一事件信封：

```powershell
python -m highwall_platform normalize-source `
  --source-type idp `
  --input idp.jsonl `
  --database .runtime-platform/events.sqlite3 `
  --tenant-id tenant_demo `
  --source-id idp-main
```

The source types `idp|edr|network|cloud` may be used. Source records reject unknown fields and
accept only the documented canonical keys; vendor connectors must map their
responses into this bounded shape before submitting them.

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
