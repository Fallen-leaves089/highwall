# HighWall APT Workbench 技术实现规范

- 文档状态：Approved for implementation，v0.1。
- 产品需求见 [APT-WORKBENCH-REQUIREMENTS.md](APT-WORKBENCH-REQUIREMENTS.md)。
- 目标仓库：`subprojects/platform`。
- 关键约束：API-first、默认演示模式可独立启动、不得绕过现有存储层。

## 1. 交付目录

建议新增：

```text
subprojects/platform/
  console-api/
    highwall_console_api/
      __init__.py
      app.py
      auth.py
      models.py
      repositories/
      fixtures.py
      audit.py
    tests/
    pyproject.toml
  console/
    src/
      app/
      api/
      components/
      features/cases/
      features/entities/
      features/hunt/
      features/approvals/
      features/system/
      styles/
    tests/
    public/
    package.json
    vite.config.ts
    playwright.config.ts
  fixtures/workbench/
    cases.json
    events.jsonl
    entities.json
    approvals.json
    health.json
```

不得把前端构建产物、Playwright 截图、浏览器缓存或真实运行数据库提交到源码仓库。

## 2. 技术栈

### 2.1 Backend

- Python 3.10+。
- FastAPI + Pydantic。
- Uvicorn。
- 测试优先使用标准库 `unittest` 和 FastAPI TestClient。
- 生产模式可选接入现有：
  - `SQLiteEventQueryService`
  - `ClickHouseEventSink.query_events`
  - `PostgresEntityStore`
- v0.1 MUST 提供 fixture repository，不允许以“数据库未安装”为由阻塞界面验收。

### 2.2 Frontend

- React + TypeScript。
- Vite。
- React Router。
- TanStack Query。
- Lucide React 图标。
- 普通 CSS、CSS Modules 或现有设计系统；v0.1 不引入大型重型 UI 框架。
- 禁止手工绘制通用图标。
- 禁止使用图表库伪造没有决策价值的首页。

### 2.3 Tests

- Backend：`unittest` + FastAPI TestClient。
- Frontend：Vitest + React Testing Library。
- End-to-end：Playwright。
- TypeScript：`tsc --noEmit`。
- Lint：ESLint 或等价方案。

## 3. 运行模式

### 3.1 Demo 模式

- 默认 `WORKBENCH_MODE=demo`。
- 从 `fixtures/workbench/` 加载数据。
- 不要求 PostgreSQL、ClickHouse、Kafka 或 Docker。
- 只允许回环监听。
- 可用显式角色切换模拟 viewer/analyst/responder，但页面必须显示 `DEMO MODE`。

### 3.2 Live 模式

- `WORKBENCH_MODE=live`。
- 必须通过环境变量提供依赖配置。
- 缺失依赖时 fail-fast，不静默回退到 fixture。
- 不得把 DSN、密码、token 写入日志或前端 bundle。

关键环境变量示例：

```text
WORKBENCH_MODE=demo|live
WORKBENCH_API_LISTEN=127.0.0.1
WORKBENCH_API_PORT=14093
WORKBENCH_TRUSTED_IDENTITY_HEADER=x-forwarded-user
WORKBENCH_TRUSTED_TENANT_HEADER=x-forwarded-tenant
HIGHWALL_EVENT_DB=<sqlite-path>
WORKBENCH_CLICKHOUSE_URL=<http(s)-url>
WORKBENCH_CLICKHOUSE_USER=<user>
WORKBENCH_CLICKHOUSE_PASSWORD=<secret>
WORKBENCH_POSTGRES_DSN=<secret>
HIGHWALL_KAFKA_BOOTSTRAP_SERVERS=<host:port>
HIGHWALL_KAFKA_TOPIC=highwall.events.v1
```

`HIGHWALL_CLICKHOUSE_URL` / `HIGHWALL_POSTGRES_DSN` are accepted as backward-compatible
aliases, but `WORKBENCH_*` names are preferred for the console service. The session cookie
is owned by the BFF; this service does not read `WORKBENCH_SESSION_SECRET`.

## 4. API 通用契约

### 4.1 成功响应

```json
{
  "data": {},
  "meta": {
    "request_id": "req_...",
    "generated_at": "2026-12-09T05:20:00.000Z"
  }
}
```

### 4.2 列表响应

```json
{
  "data": [],
  "meta": {
    "request_id": "req_...",
    "page": 1,
    "page_size": 25,
    "total": 0
  }
}
```

### 4.3 错误响应

```json
{
  "error": {
    "code": "validation_failed",
    "message": "human-readable summary",
    "fields": {},
    "request_id": "req_..."
  }
}
```

要求：

- 不返回堆栈、SQL、绝对文件路径或内部主机名。
- 4xx 是调用方可修正问题，5xx 是服务或依赖故障。
- 所有响应包含 `X-Request-ID`；客户端传入有效请求 ID时可复用。

## 5. API 端点

### 5.1 Health

```text
GET /api/v1/health
```

返回：

- API 状态。
- 运行模式。
- 各数据源状态。
- 最后成功时间、延迟、错误数和积压状态。

### 5.2 Cases

```text
GET /api/v1/cases
  ?severity=high&status=open&owner=me&q=web
  &start=...&end=...&page=1&page_size=25

GET /api/v1/cases/{case_id}

PATCH /api/v1/cases/{case_id}
{
  "status": "triage",
  "owner": "analyst-demo"
}
```

PATCH 需要 Analyst 或更高权限；每次修改写审计。

### 5.3 Case Timeline

```text
GET /api/v1/cases/{case_id}/timeline
  ?event_type=detection&source_id=edge-main&page=1&page_size=100
```

时间线节点：

```json
{
  "timeline_id": "tl_...",
  "observed_at": "2026-12-09T05:20:00.000Z",
  "event_type": "detection",
  "title": "Blocked SQL injection attempt",
  "description": "Request rejected by WAF policy.",
  "source_id": "edge-main",
  "compatibility_mode": "strict",
  "agent": null,
  "rule_ids": ["HW-WAF-001"],
  "event_id": "evt_...",
  "entity_ids": ["asset-public-web", "ip-203.0.113.10"],
  "decision": "blocked",
  "severity": "high"
}
```

### 5.4 Entities

```text
GET /api/v1/entities/{entity_id}
GET /api/v1/entities/{entity_id}/neighbors?relation=connected_to&limit=100
GET /api/v1/entities/{entity_id}/cases
```

实体响应 MUST 包含稳定 ID、类型、别名、属性和时间。邻居响应 MUST 包含方向和关系。

### 5.5 Hunt

```text
POST /api/v1/query
{
  "tenant_id": "tenant-demo",
  "source_id": "edge-main",
  "event_class": "http_activity",
  "entity_id": "asset-public-web",
  "compatibility_mode": "business_compatible",
  "agent_id": "analysis-agent",
  "tool_id": "http/send",
  "agent_decision": "require_approval",
  "keyword": "",
  "start_time": "2026-12-09T00:00:00.000Z",
  "end_time": "2026-12-10T00:00:00.000Z",
  "limit": 100
}
```

要求：

- 不接受原始 SQL。
- 最大 `limit=1000`，页面默认 100。
- 默认最大查询窗口 7 天；更大窗口只允许 Admin 且必须二次确认。
- 查询结果返回规范化事件，不返回原始秘密字段。
- `compatibility_mode` 只接受 `strict|business_compatible`；Agent 条件分别匹配
  `extensions.agent` 中受控的 `agent_id|tool_id|decision`，旧事件或缺失字段不匹配。

### 5.6 Replay

```text
POST /api/v1/replays/preview
POST /api/v1/replays
```

请求复用 Hunt 条件，并增加：

```json
{
  "dry_run": true
}
```

要求：

- `preview` 永久只读。
- `/replays` 在 v0.1 默认 `feature_enabled=false`，所以普通环境返回 403/409 并说明未启用。
- 如启用真实回放：
  - 需要 Responder。
  - 需要 `confirmation` 计划哈希。
  - 必须有界。
  - 必须写审计。
  - 不得同步等待大型全量回放。

### 5.7 Approvals

```text
GET /api/v1/approvals?status=pending&page=1&page_size=25
GET /api/v1/approvals/{approval_id}
POST /api/v1/approvals/{approval_id}/decision
{
  "decision": "approve|reject",
  "comment": "reason",
  "plan_sha256": "sha256:..."
}
```

要求：

- plan hash 必须服务端重算并比较。
- 已决策项不能再次决策。
- 决策写审计。
- v0.1 不要求实现执行器；可以只保存 `approved/rejected`。

响应执行端点：

```text
POST /api/v1/approvals/{approval_id}/execute
{
  "plan_sha256": "sha256:...",
  "confirmation": "execute:{approval_id}:sha256:...",
  "acknowledge_irreversible": false
}
```

执行状态机：

```text
approved + not_started
  -> queued       （业务执行记录与审计同事务持久化）
  -> succeeded
  -> failed       （允许使用同一 execution_id 重试）
  -> unknown      （适配器异常或结果不可确认，也必须使用同一 execution_id 重试）

queued 超过租约且无终态
  -> 允许复用同一 execution_id 进入新的 attempt
```

`execution_id` 由 tenant、approval_id 和 plan hash 确定性生成。适配器必须把它作为
外部系统的幂等键。执行完成审计写入失败时，不得报告成功；数据库回滚后保持 `queued`。

### 5.8 Audit

```text
GET /api/v1/audit?scope=case&object_id=...
```

仅 Admin，返回脱敏后的审计条目。

## 6. 数据模型

### 6.1 Case

```text
case_id
tenant_id
title
summary
severity
status
owner
affected_entity_ids[]
evidence_count
created_at
updated_at
version
```

### 6.2 Timeline Event

```text
timeline_id
case_id
event_id
observed_at
event_type
title
description
source_id
source_type
compatibility_mode
agent
rule_ids[]
entity_ids[]
decision
severity
evidence_digest
```

`compatibility_mode` 是 HighWall Edge 的运行模式证据，值为 `strict`、
`business_compatible` 或 `null`。`agent` 是 Agent Action Gateway 决策审计的受控投影，
或 `null`；它包含策略/动作标识、Agent/主体/工具、`resource_sha256`、目标摘要、
数据分类、风险、`allow|deny|require_approval` 决策、原因、匹配规则、审批 ID 和
审计哈希链字段。它不包含原始 `resource`、prompt、工具参数或工具结果。

### 6.3 Entity

复用 `highwall_platform.entities.EntityRecord` 语义。

### 6.4 Approval

```text
approval_id
tenant_id
action_type
risk_level
target_ids[]
reason
requested_by
plan_sha256
status: pending|approved|rejected|expired
created_at
expires_at
decided_at
decided_by
decision_comment
execution_status: not_started|blocked|queued|succeeded|failed|unknown
execution_id
execution_attempt
execution_result_summary
execution_error_code
```

## 7. 认证与授权

- 生产模式 MUST 使用 OIDC 或可信反向代理认证。
- 前端不得把长期 access token 保存在 `localStorage`。
- BFF 推荐设置 HttpOnly、Secure、SameSite=Strict 会话 Cookie。
- API 每次请求做角色和对象范围检查。
- Demo 模式允许显式切换角色，但必须显示 DEMO 标识。
- 无权限操作返回 403，不通过隐藏按钮代替服务端授权。

## 8. 审计

以下操作 MUST 写审计：

- 案件状态或负责人修改。
- 保存查询。
- 查询导出。
- 回放预览和真实回放。
- 审批、拒绝、过期。
- 数据源健康状态切换。
- 认证失败和高频拒绝。

审计字段至少包括：请求 ID、操作者、角色、动作、对象、旧值摘要、新值摘要、结果和时间。

生产模式的案件、审批和保存查询 MUST 在同一 PostgreSQL 事务内写业务行与审计行；
审计写入失败时业务写入必须回滚。相同原则适用于未来任何拥有持久状态的响应执行器。
独立审计存储必须通过可验证的复制或事务 outbox 链路交付，不得先返回成功再丢失审计。

## 9. 安全要求

- `MUST NOT`：接受任意 SQL、shell、脚本、URL 抓取或插件代码。
- `MUST NOT`：把 Cookie、Authorization、请求体、密码、token、DSN、私钥写入前端、localStorage、URL、日志或导出。
- `MUST`：React 默认转义；禁止无审计的 `dangerouslySetInnerHTML`。
- `MUST`：设置 CSP、`X-Content-Type-Options`、`Referrer-Policy` 和合理的 CORS。
- `MUST`：API 有请求体、查询窗口、结果行数和并发预算。
- `MUST`：审批计划哈希由服务端验证。
- `MUST`：Demo 模式只监听回环。
- `MUST`：生产模式缺失认证配置时拒绝启动。

## 10. 前端工程要求

- 使用 API client 层，不在组件内散落 `fetch`。
- 服务端状态使用 TanStack Query；不要把服务端数据复制进全局 store。
- 路由参数和查询参数必须同步，刷新可恢复筛选。
- 表格支持键盘访问和稳定的列宽。
- 错误、loading、empty 状态封装为共享组件。
- 除 Lucide 图标外，避免新建独立装饰性图形资产。
- 所有图标按钮有 `aria-label` 和 tooltip。
- 页面标题层级清晰，表单 label 与输入绑定。

## 11. 测试矩阵

### Backend

- health 成功和依赖失败。
- 列表筛选、分页和非法参数。
- 案件详情不存在返回 404。
- PATCH 权限、审计和并发版本。
- entity 不存在和邻居查询上限。
- query 最大窗口、最大返回数和禁止 SQL。
- replay 默认禁用和权限。
- approval hash 不匹配、重复决策和权限。

### Frontend

- 案件列表筛选/empty/error。
- 案件详情时间线和实体抽屉。
- Hunt 表单校验和结果详情。
- 审批确认和错误提示。
- System Health 各状态。
- 角色切换和 403。

### Playwright

至少覆盖需求文档中的 AC-01 至 AC-06。

Playwright MUST 保存：

- 1440×900：
  - Cases
  - Case Detail
  - Hunt
  - Approvals
  - System Health
- 390×844：
  - Cases
  - Case Detail
  - Approvals

截图不得提交真实数据或秘密；只能使用 fixture。

## 12. 性能与可靠性

- Local fixture 模式首屏在普通开发机上应低于 2 秒。
- 案件和查询列表后端 MUST 限制单页最大条数。
- 前端不得一次加载完整时间线到无限 DOM；超过 200 条时使用分页或虚拟列表。
- API 超时、依赖失败和重试必须有界。
- 演示模式不依赖外部网络。

## 13. 交付命令

实现者 MUST 在对应目录提供可执行命令：

```powershell
# backend
cd subprojects/platform/console-api
python -m unittest discover -s tests -v
python -m ruff check highwall_console_api tests
python -m mypy highwall_console_api

# frontend
cd subprojects/platform/console
npm ci
npm run lint
npm run typecheck
npm run test
npm run build
npm run test:e2e
```

如采用不同包管理器，必须提供锁定文件和等价命令。

## 14. MiniMax M3.1 硬性约束

1. 只修改 `subprojects/platform` 和必要的文档/CI 文件。
2. 不得修改 `highwall/`、`subprojects/l4wall/`、`subprojects/l5wall/` 或 `subprojects/native-core/` 的数据面逻辑。
3. 不得删除现有文件、重启用户服务或修改 Docker 配置。
4. 不得提交 fixture 之外的真实事件。
5. 不得用静态 mock 只覆盖页面而绕过 API。
6. 默认演示模式必须能独立启动。
7. 每个页面必须包含 loading、empty、error 状态。
8. 先实现 API 和测试，再实现 UI。
9. 不实现需求范围外的任意 SQL、shell、自动响应或 LLM 自动审批。
10. 最终交付必须附：
   - 文件变更摘要。
   - API 列表。
   - 测试输出。
   - Playwright 截图路径。
   - 未完成项和风险。
   - 本地启动命令。

## 15. 推荐实现顺序

1. Fixture 数据模型和 repository。
2. FastAPI 应用、认证、错误信封和测试。
3. Cases/Entity/Hunt/Approvals/Health API。
4. React 应用壳、路由、API client 和共享状态组件。
5. Cases 与 Case Detail。
6. Entity Drawer。
7. Hunt 与 dry-run replay。
8. Approvals。
9. System Health。
10. 单元测试、Playwright、截图、构建和文档。

## 16. v0.1 不接受的交付

- 只有静态 HTML 或纯前端 mock。
- 无法启动或缺少依赖说明。
- 只有图表首页，没有案件时间线。
- 直接读数据库的前端。
- 把 token 存 localStorage。
- 用隐藏按钮代替后端授权。
- 审批直接执行 shell 或任意 API。
- 只验证 happy path。
- 没有移动端基本可用性。
- 把构建产物、截图、数据库或个人配置提交到仓库。
