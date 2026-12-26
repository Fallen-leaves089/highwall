# HighWall APT 平台 M5 生产化演练与 SLO 基线

- 状态：初始基线，适用于 Console API 与 Workbench 控制面。
- 目标：让故障、容量和恢复能力有可测证据，而不是用单次冒烟代替生产验收。
- 范围：Prometheus 指标、日志、探针、负载测试、故障注入和告警阈值。

## 1. 已完成指标

Console API 的 `GET /metrics` 提供 Prometheus 文本指标：

| 指标 | 类型 | 含义 |
|---|---|---|
| `highwall_console_http_requests_total` | counter | 已完成 HTTP 请求数 |
| `highwall_console_http_request_errors_total` | counter | HTTP 4xx/5xx 请求数 |
| `highwall_console_http_in_flight` | gauge | 当前在途请求数 |
| `highwall_console_http_request_duration_seconds` | histogram | HTTP 请求延迟 |
| `highwall_console_query_rejections_total{reason}` | counter | 查询因 `capacity` 或 `timeout` 被拒绝 |
| `highwall_console_query_capacity_limit` | gauge | 配置的查询准入上限 |
| `highwall_console_query_capacity_available` | gauge | 当前可用查询槽位 |
| `highwall_console_process_uptime_seconds` | gauge | 进程运行时间 |

`/healthz/live` 只表示进程存活；`/healthz/ready` 表示当前实例的必要依赖可服务。
现有 `/api/v1/health` 仍是业务组件健康详情，不直接充当容器探针。
ClickHouse 查询会把剩余 deadline 同时写入 HTTP 超时和服务端 `max_execution_time`；
超过预算后客户端返回 `query_timeout`，服务端查询也会被终止或连接被关闭。

## 2. 初始 SLI / SLO

以下为生产前需要确认的初始目标：

| 服务目标 | SLI | 初始目标 |
|---|---|---|
| Console API 可用性 | 非 5xx 且未超过延迟预算的请求比例 | 月度 99.9% |
| 查询服务延迟 | 成功查询请求延迟 | p95 ≤ 500 ms，p99 ≤ 2 s |
| 查询准入 | `query_rejections_total{reason=*}` / 查询请求 | 15 分钟窗口内拒绝率 < 1% |
| 管理写审计 | 业务与管理审计同事务成功比例 | 100%，任一审计异常立即失败并告警 |
| 就绪状态 | `/healthz/ready` 成功比例 | 90% 实例持续返回 200 |
| 备份新鲜度 | 当前时间减最近成功备份时间 | 控制面 ≤ 24 小时 |
| 恢复演练 | 最近一次成功恢复演练时间 | ≤ 90 天 |

## 3. 告警规则

```promql
# 5xx 比例
sum(rate(highwall_console_http_request_errors_total[5m]))
/
clamp_min(sum(rate(highwall_console_http_requests_total[5m])), 1)
> 0.02

# p95 延迟超过 500ms
histogram_quantile(
  0.95,
  sum(rate(highwall_console_http_request_duration_seconds_bucket[5m])) by (le)
) > 0.5

# 查询准入拒绝
sum(rate(highwall_console_query_rejections_total[5m])) > 0

# 查询容量耗尽
highwall_console_query_capacity_available == 0
```

审计事务失败、备份任务失败、备份过期、连接器积压和检测延迟依赖外部采集器或数据库监控，
必须在部署时接入同一 Alertmanager，不能因 Console API 暂时提供不了这些指标就视为覆盖。

## 4. 故障注入矩阵

| 故障 | 必须观察 | 通过条件 |
|---|---|---|
| PostgreSQL 不可用 | readiness、写失败、审计拒绝 | API 不返回成功，恢复后自动重连 |
| ClickHouse 不可用 | readiness、查询错误 | 查询失败可见，不返回伪造事件 |
| 查询适配器阻塞 | 容量、超时计数、在途请求 | 有界拒绝，超时后槽位恢复 |
| 审计写入失败 | 写请求失败、事务回滚 | 业务数据和审计数据均不部分提交 |
| 迁移失败/校验和不一致 | 启动失败、ledger | 不启动到分叉 schema |
| SQLite WAL 活跃 | 恢复拒绝 | 不覆盖未 checkpoint 状态 |
| ClickHouse 非空恢复 | 恢复拒绝 | 未显式覆盖时目标不变 |

## 5. 负载与稳定性测试

生产验收前至少执行：

- 常规查询、导出、审批、执行的混合负载测试；
- 查询准入饱和与恢复测试；
- 8 小时持续负载与一次 24 小时稳定性测试；
- PostgreSQL、ClickHouse、审计存储和消息总线分别中断与恢复；
- 备份、完整恢复、恢复后继续写入与检测 checkpoint 连续性演练。

负载测试结果必须记录请求分布、并发数、p95/p99、错误率、查询拒绝率、资源上限和恢复时间。

## 6. 单机生产化演练

`deploy/platform-lab/` 提供单机 Docker 演练拓扑，持久数据、日志、备份和升级回滚状态全部位于
D 盘运行时目录。该拓扑包含双 Console API、HAProxy、PostgreSQL 主备、ClickHouse、
Prometheus 和 Alertmanager，并提供：

- `verify-lab.ps1`：核对服务健康、网关、live 会话、Prometheus 目标、Alertmanager 和
  PostgreSQL streaming replica；
- `drill-backup-restore.ps1`：创建控制面逻辑备份，在临时数据库中恢复并比对行数；
- `drill-api-failover.ps1`：保持网关就绪的前提下停止一个 API 实例并验证恢复；
- `rolling-upgrade.ps1`：逐实例重建升级，失败时自动恢复升级前镜像；`-Mode Rollback`
  可从保存的镜像状态显式回退。

HAProxy 使用 1 秒连接超时、1 秒健康检查间隔、连续 2 次失败摘除和跨实例重试，并禁用后端
连接复用，避免实例重启后的陈旧连接继续接收请求。修改这些参数后必须重新运行故障转移演练。

该 lab 的 Alertmanager 可通过受 Token 保护的本地 Webhook 把 firing/resolved 告警送到
安卓手机的 Termux 通知；Token 和手机地址从 D 盘运行时配置注入，不写入仓库。Grafana
面板未随仓库提供。它只能证明单机多实例、主备复制、备份恢复和升级回滚路径，不能当作
跨主机生产 HA。

`deploy/android-probe/` 可用一台安卓手机提供旁路就绪探测、本地告警和加密控制面备份
副本，但手机不是数据库或服务副本。实测华为 Android 11 需要手动放行 Termux 后台活动；
即使放行，厂商仍可能延迟第三方开机广播，因此手机重启后的首次探测可能等待持久
JobScheduler 调度窗口，不能宣称重启后立即恢复。

`soak-gateway.ps1` 提供 1 分钟快速负载和 8 小时稳定性测试入口，输出成功率和延迟分位数。
8 小时测试必须实际跑满后才能作为稳定性证据；短时冒烟不能替代。

2026-12-26 已完成一次单机 8 小时测试：6,826 次请求、0 错误、p95 46.810ms、
p99 65.014ms。详见 [APT-M5-SOAK-RESULTS-20261226.md](APT-M5-SOAK-RESULTS-20261226.md)。
该结果只覆盖当前单机 lab 的请求路径，不等同于 24 小时或跨主机生产验证。

## 7. 仍未覆盖

- 连接器、检测器、ClickHouse、PostgreSQL 主机和备份任务的指标仍需部署适配器。
- 跨主机 HA、数据库自动选主、跨节点故障切换和异机灾难恢复未由单机 lab 证明。
- 真实通知路由、Grafana 面板、长期负载和 24 小时稳定性测试仍需在目标环境验收。
