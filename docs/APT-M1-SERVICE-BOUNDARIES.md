# HighWall APT 平台 M1 服务边界

- 状态：Proposed；本地参考实现已建立，完整 M1 尚未完成。
- 目标：定义 APT Platform v1 第一阶段的工程边界、数据契约、部署组件和验收条件。
- M1 结果：形成可持续采集、归一化、存储、查询和回放的基础平台，不实现完整响应。
- 设计前提：HighWall Edge 继续独立运行；平台故障不能改变 Edge 的本地 allow/deny。

> [`../subprojects/platform`](../subprojects/platform/README.md) 已提供事件信封、HighWall 审计归一化、可重启审计跟随与轮转感知、批量投递、SQLite 本地存储、ClickHouse 遥测适配器、可选 Kafka/Redpanda 事件总线、可选 PostgreSQL 实体图谱、有界查询和可预演回放作为参考实现。完整查询 DSL、Web API 和规模化回放仍属于后续实现，不能把当前代码当作完整 M1 验收。

## 1. M1 目标

M1 只打通平台底座：

```text
数据源 -> 采集 -> 校验 -> 归一化 -> 事件总线 -> 存储 -> 查询/回放
```

M1 不追求完整检测和自动响应，但必须证明：

- 事件可以从 HighWall Edge 和至少两类其他源进入平台。
- 事件有 stable ID、来源、时间、实体和 schema 版本。
- 坏事件进入 DLQ，不会污染主存储。
- 同一事件重复投递可以幂等处理。
- 数据源停止、积压、schema 变化和迟到事件可以被观察。
- 可以按数据源、时间和实体回放。
- 证据和敏感字段有保留和访问边界。

## 2. M1 部署基线

以下是工程假设，不是最终商业 SLO：

- 单组织，非多租户 SaaS。
- 5,000 个受管终端以内。
- 平均 10,000 EPS，短时突发 30,000 EPS。
- 热遥测 7–14 天，温存储 90 天。
- 单区域部署。
- 至少一个开发/实验室单节点 profile 和一个生产分离 profile。

在进入 M2 前必须根据真实硬件和流量重新校准这些数字。

## 3. 组件图

```text
           ┌──────────────────────┐
           │ HighWall Edge        │
           │ + 第三方数据源       │
           └──────────┬───────────┘
                      │ OTLP / Syslog / HTTPS
           ┌──────────▼───────────┐
           │ collector-gateway    │
           │ auth, limits, cursor │
           └──────────┬───────────┘
                      │ raw.accepted
           ┌──────────▼───────────┐
           │ normalizer           │
           │ schema + OCSF        │
           └───────┬───────┬──────┘
                   │       │ invalid
                   │       └──────────────► DLQ
                   │
           ┌───────▼──────────────┐
           │ event bus            │
           │ topics + partitions  │
           └───────┬───────┬──────┘
                   │       │
        ┌──────────▼───┐ ┌─▼─────────────────┐
        │ ClickHouse   │ │ PostgreSQL        │
        │ telemetry    │ │ entities/rules    │
        └──────┬───────┘ └─────────┬─────────┘
               │                   │
        ┌──────▼───────────────────▼─────────┐
        │ query-service / replay-service     │
        │ read-only investigations            │
        └──────────────────┬─────────────────┘
                           │
                    console-api (M1 minimal)
```

M1 的 `console-api` 可以提供健康、数据源、查询结果和回放任务，不提供响应动作。

## 4. 服务职责

### 4.1 `collector-gateway`

职责：

- 接收 OTLP、Syslog、HTTPS 和无状态 Webhook。
- 验证请求身份、内容类型、大小、速率和 schema envelope。
- 生成 `ingested_at` 和接收批次 ID。
- 做第一层幂等检查。
- 将原始接收事件写入 `raw.accepted`。
- 对超限、认证失败、格式错误和背压写审计。

不负责：

- 解释业务语义。
- 调用响应接口。
- 直接写 ClickHouse 或 PostgreSQL。
- 执行用户提交的脚本或表达式。

### 4.2 `normalizer`

职责：

- 按 `source_type + schema_version` 选择映射器。
- 生成 OCSF/ECS 归一化事件。
- 提取实体和稳定关联键。
- 应用基础脱敏和字段预算。
- 将无效事件写入 `normalized.dlq`。
- 将有效事件写入 `normalized.events`。

不负责：

- 从外部系统拉取资产或身份。
- 生成最终告警。
- 删除原始数据。

### 4.3 `enricher`

职责：

- 查询资产、身份和情报映射。
- 补充 `asset_id`、`subject_id`、`tenant_id`、资产敏感度和组织归属。
- 记录 `enrichment_missing`，不因富化失败丢弃原事件。
- 使用短时缓存和严格超时。

不负责：

- 直接审批响应。
- 修改 CMDB 或 IdP。
- 以单一情报命中生成高影响案件。

### 4.4 `event-bus`

建议消息主题：

| 主题 | 内容 | 保留建议 |
|---|---|---|
| `raw.accepted.v1` | 接收原始事件和完整性摘要 | 7 天或按证据策略 |
| `normalized.events.v1` | 归一化事件 | 7–14 天 |
| `normalized.dlq.v1` | 坏事件和原因 | 7 天 |
| `entities.changed.v1` | 实体变化 | 30 天 |
| `findings.v1` | M2 后生成的告警 | M2 定义 |
| `cases.v1` | M2 后生成的案件 | M2 定义 |
| `actions.v1` | M4 后的响应动作 | M4 定义 |

消费规则：

- 生产消费者使用持久组。
- 同一 `event_id` 的处理必须幂等。
- 发现不可恢复错误时进入 DLQ，不无限重试。
- 延迟超过 SLO 的数据源进入 `stale` 状态。
- 主题和 schema 变更必须版本化。

### 4.5 `telemetry-store`

使用 ClickHouse 保存：

- 归一化安全事件。
- 轻量聚合和调查查询结果。
- 数据源健康时点指标。
- 规则回放结果。

M1 不保存：

- 完整请求体、响应体和邮件正文。
- Cookie、Authorization、刷新令牌或私钥。
- 任意 PCAP。
- 未授权的命令行原文。

### 4.6 `entity-store`

使用 PostgreSQL 保存：

- 数据源和连接器元数据。
- 资产、用户、设备、云资源和组织归属。
- 规则版本和发布状态。
- M1 的回放任务和查询保存项。
- 审计、保留策略和访问策略。

M2 再接案件、告警和响应动作。

### 4.7 `query-service`

职责：

- 提供受限的查询 API。
- 强制租户、时间范围和资源预算。
- 生成可复现的查询摘要。
- 支持导出受控结果和证据引用。

限制：

- 不接受任意 SQL 字符串直接执行。
- 查询模板和参数分开校验。
- 单查询有最大扫描字节、超时和返回行数。
- 导出任务写审计，不直接下载无界数据。

### 4.8 `replay-service`

职责：

- 从 `normalized.events.v1` 或对象存储读取历史事件。
- 使用指定规则/schema 版本进行只读预演。
- 输出命中、未命中、错误和性能统计。
- 回放结果不写生产告警。

M1 可以只实现固定时间范围回放，M2 增加规则回放。

## 5. 事件信封 v1

最小 envelope：

```json
{
  "schema_version": "highwall.apt.event.v1",
  "event_id": "evt_01J...",
  "tenant_id": "tenant_demo",
  "source_id": "edge-main",
  "source_type": "highwall.edge",
  "source_event_id": "native-request-123",
  "event_class": "http_activity",
  "observed_at": "2026-12-07T10:00:00.000Z",
  "ingested_at": "2026-12-07T10:00:00.120Z",
  "connection_id": "conn_01J...",
  "request_id": "req_01J...",
  "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
  "entities": {
    "actor": null,
    "session": null,
    "device": null,
    "asset": "asset_web_public",
    "process": null,
    "file": null,
    "network": {
      "client_ip": "203.0.113.10",
      "server_ip": "10.0.0.20"
    }
  },
  "technique_candidates": [
    "T1595"
  ],
  "raw_ref": "raw://edge-main/2026/12/07/event-123",
  "integrity_digest": "sha256:..."
}
```

约束：

- `event_id` 在平台内全局唯一。
- `source_event_id` 由数据源提供，允许为空但要记录派生幂等键。
- `observed_at` 使用 UTC；迟到事件不能覆盖原事件。
- `raw_ref` 只保存引用，不内嵌原始敏感数据。
- `integrity_digest` 覆盖归一化事件的稳定字段。
- 未知字段进入 `extensions`，不能静默丢弃或覆盖核心字段。

## 6. HTTP API 边界

### 6.1 采集

```text
POST /v1/events/otlp
POST /v1/events/json
POST /v1/events/syslog
GET  /v1/sources/{source_id}/health
```

要求：

- mTLS 或短期工作负载令牌。
- 请求大小、速率、租户和源 ID 校验。
- 不接受客户端自报的高权限字段。
- 返回接收 ID 和去重状态。

### 6.2 查询

```text
POST /v1/query/execute
GET  /v1/query/{query_id}
POST /v1/query/export
```

要求：

- 查询使用模板化 DSL/SQL，不接受任意原始 SQL。
- 租户、时间、数据源、字段和扫描预算由服务端校验。
- 导出任务必须异步、可取消、可审计。

### 6.3 回放

```text
POST /v1/replays
GET  /v1/replays/{replay_id}
POST /v1/replays/{replay_id}/cancel
```

要求：

- 回放必须只读。
- 回放携带 schema、规则和时间范围。
- 回放结果进入独立结果存储，不污染生产告警。

## 7. 租户与授权

M1 默认单组织，但数据模型仍然保留 `tenant_id`，以便后续扩展。

- 采集器绑定 `source_id` 和允许的 `tenant_id`。
- 查询 API 使用租户和服务身份校验。
- 管理 API 只允许管理网或本地 break-glass。
- 不能通过查询参数跨租户读取。
- 访问策略、查询和导出都写审计。

## 8. 失败与背压

### 8.1 采集失败

- 认证失败：拒绝并记录来源指纹，不推进游标。
- schema 失败：进入 DLQ，保留坏事件和错误分类。
- 总线不可用：使用有界磁盘队列，达到上限后拒绝新批次。
- 磁盘接近上限：提前告警，拒绝高风险大批量、不静默丢数据。

### 8.2 消费失败

- 瞬时错误：指数退避和有限重试。
- 永久错误：进入 DLQ 并标记数据源降级。
- 重复事件：幂等忽略并计数。
- 迟到事件：接受并标记，不重写历史结论。

### 8.3 存储失败

- ClickHouse 写失败：保留总线消息和重试；超过窗口后进入对象存储缓冲。
- PostgreSQL 写失败：阻止管理变更、规则发布和高风险查询。
- 对象存储失败：证据任务失败，响应动作不得继续。

## 9. M1 验收

### 功能

- [ ] 接入 HighWall Edge、模拟 IdP、模拟 EDR 和至少一个静态日志源。
- [ ] OTLP/JSON/Syslog 三种入口至少各有一条测试事件。
- [ ] schema 校验、DLQ、去重和迟到事件测试通过。
- [ ] ClickHouse 可按时间、来源、实体和事件 ID 查询。
- [ ] PostgreSQL 可查询数据源、连接器、规则版本和回放任务。
- [ ] 查询 API 有租户、时间、字段和扫描预算限制。
- [ ] 固定时间范围回放可重复执行。
- [ ] 数据源健康、积压、丢弃和最后成功时间可观察。
- [ ] 敏感字段测试确认不会进入 ClickHouse 默认列。

### 安全

- [ ] 采集身份、查询身份和管理身份分离。
- [ ] 所有管理入口只允许管理网或本机。
- [ ] 凭据从环境/工作负载身份或密钥服务读取，不写入配置。
- [ ] 查询导出和回放都有审计。
- [ ] 任意 SQL、任意脚本和原始 shell 不可执行。
- [ ] 审计不可用时拒绝管理写入。

### 可靠性

- [ ] 总线断开、ClickHouse 延迟、DLQ 增长和连接器重启演练通过。
- [ ] 重复投递不会产生重复主记录。
- [ ] 数据源停止后产生 `stale` 告警。
- [ ] 单节点重启后游标、队列和审计可恢复。
- [ ] 在声明测试负载下记录吞吐、p95 查询延迟和资源占用。

## 10. M1 明确不包含

- 完整检测规则库。
- 案件和调查 UI 的全部功能。
- 自动封禁、终端隔离、会话撤销和防火墙修改。
- 自研 EDR、内核驱动或全流量 PCAP。
- 多租户 SaaS、跨地域复制和无限容量。
- 生产级第三方审计结论。

## 11. 建议目录边界

如果不拆成独立仓库，建议先在同一个 monorepo 中建立独立部署单元：

```text
subprojects/platform/
  collectors/
  normalizer/
  enricher/
  event-bus/
  storage/
  query/
  replay/
  console-api/
  contracts/
  deploy/
  tests/
```

HighWall Edge 现有 `highwall/`、`subprojects/l4wall/`、`subprojects/l5wall/` 和
`subprojects/native-core/` 保持各自版本和发布边界。平台服务通过版本化事件契约接入，
不能直接导入 Edge 内部运行时状态。

## 12. M1 结束后的决策点

M1 完成后，根据真实数据决定：

- ClickHouse 还是其他存储满足查询和成本要求。
- 事件总线是否继续使用 Redpanda/Kafka。
- 是否需要独立图数据库。
- IdP、EDR 和云连接器哪些优先产品化。
- M2 的第一条攻击链选择哪个业务场景。
- 是否将平台拆分为独立仓库和独立发布列车。
