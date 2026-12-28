# HighWall APT 平台数据源清单

- 状态：M2.3 canonical 适配层、M2.4 JSONL connector、M2.5 source health、M2.6 多源运行监管和 M2.7 受限 HTTP pull 已实现；M6.1 已用干净 Windows 11 VM 和隔离 Ubuntu 非 root Linux 传感器验证 `canonical EDR JSONL -> ClickHouse -> Workbench query`。厂商专用分页映射、真实凭据和 HA 调度仍未实现。
- 目的：定义 APT Platform v1 的数据源范围、优先级、归一化要求、健康检查和接入验收。
- 原则：完整平台不等于所有传感器自研；可以自建 HighWall Edge，同时通过受控连接器集成 EDR、IdP、网络、邮件和云审计。

## 1. 数据源分层

```text
P0 基础身份与入口
  HighWall Edge / IdP / EDR / DNS 或网络检测 / 云审计

P1 攻击面与上下文
  资产与漏洞 / CMDB / 邮件 / 威胁情报 / 蜜罐与 Canary

P2 扩展与增强
  SaaS 审计 / 数据防泄漏 / Kubernetes 审计 / OT 与物联网 / 业务风险信号
```

P0 是第一条 APT 攻击链的最低要求。P1、P2 可以分批接入，但在覆盖矩阵中必须保持 `planned`，不能按已覆盖统计。

## 2. P0 数据源

### 2.1 HighWall Edge

用途：

- 公网 HTTP/API 入口的请求、响应、策略、WAF/DLP、蜜罐、标记和告警。
- L4Wall TCP 连接级准入、速率、封禁和审计。
- 原生核心的 TLS/QUIC、H1/H2/H3、WebSocket、gRPC 和资源边界事件。

建议事件：

- `http_activity`
- `network_activity`
- `authentication_observation`
- `detection_finding`
- `deception_hit`
- `policy_decision`
- `resource_event`

关键字段：

- `tenant_id`
- `source_id`
- `connection_id`
- `request_id`
- `trace_id`
- `client_ip`
- `server_asset_id`
- `http_method`
- `normalized_path`
- `status`
- `decision`
- `rule_ids`
- `policy_version`
- `tls_profile_hash`
- `alpn`
- `bytes_in`
- `bytes_out`
- `duration_ms`

禁止默认采集：

- Cookie 原文
- Authorization 原文
- 查询串原文
- 请求体原文
- 响应体中的凭证或个人信息

### 2.2 身份系统 IdP

可用来源：

- Microsoft Entra ID
- Okta
- Keycloak
- Active Directory / 域控制器
- VPN / Zero Trust 入口

用途：

- 登录成功、失败、MFA 结果、会话创建和撤销。
- 用户、服务账号、组、角色和租户关系。
- 风险登录、设备状态、认证强度和条件访问结果。

建议事件：

- `authentication`
- `session`
- `user_inventory`
- `group_membership`
- `identity_risk`

关键字段：

- `subject_id`
- `subject_type`
- `tenant_id`
- `session_id_hash`
- `device_id_hash`
- `authn_strength`
- `mfa_result`
- `source_ip`
- `asn`
- `geo_bucket`
- `user_agent_hash`
- `result`
- `failure_reason`

隐私要求：

- 会话标识只保存稳定摘要或派生 ID。
- 不在遥测库中保存刷新令牌、访问令牌、密码和 MFA secret。
- 地理信息优先保留国家/区域级别，不默认记录精确位置。

### 2.3 终端 EDR

可用来源：

- Microsoft Defender for Endpoint
- CrowdStrike Falcon
- SentinelOne
- 其他支持只读 API 或流式遥测的 EDR

用途：

- 进程创建和终止、父子关系、命令行摘要。
- 文件创建、修改、哈希、签名和隔离结果。
- 网络连接、DNS 查询、远程线程、注册表和服务变化。
- 终端隔离、文件取证、进程终止等响应能力。

建议事件：

- `process_activity`
- `file_activity`
- `registry_activity`
- `network_connection`
- `dns_query`
- `security_control`
- `endpoint_isolation`

关键字段：

- `device_id`
- `hostname_hash`
- `process_guid`
- `parent_process_guid`
- `process_name`
- `command_line_hash`
- `command_line_summary`
- `file_sha256`
- `signer`
- `user_id`
- `remote_ip`
- `remote_domain`
- `action`

注意：

- 命令行是高风险敏感数据，默认保存摘要和受限样本引用。
- 需要完整命令行的狩猎场景必须经过明确策略、ACL 和保留期审批。
- 平台不以 EDR 数据替代 HighWall 的入口证据。

### 2.4 网络与 DNS

可用来源：

- Zeek
- Suricata
- 防火墙和云安全组日志
- DNS 解析器或 DNS 安全网关
- NetFlow / IPFIX
- 云 VPC Flow Logs

用途：

- 横向移动、扫描、异常连接、DNS 隧道和 C2 迹象。
- 连接对象和字节量基线。
- 资产之间的东西向关系。
- 被封禁 IP/域名在响应后的效果验证。

建议事件：

- `network_flow`
- `dns_activity`
- `network_detection`
- `firewall_action`

关键字段：

- `src_endpoint`
- `dst_endpoint`
- `src_asset_id`
- `dst_asset_id`
- `protocol`
- `src_port`
- `dst_port`
- `dns_query`
- `dns_answer`
- `bytes_in`
- `bytes_out`
- `duration_ms`
- `app_protocol`
- `tls_sni`
- `ja4`
- `flow_id`
- `connection_id`

默认不保存完整 payload 和任意 PCAP；需要时通过临时取证任务单独授权和保留。

### 2.5 云审计

可用来源：

- AWS CloudTrail
- Azure Activity Log
- Google Cloud Audit Logs
- Kubernetes Audit
- 云身份和访问管理日志

用途：

- 身份或密钥被滥用后的云 API 活动。
- 对象存储、密钥、计算资源和网络规则变更。
- 云资源与业务资产的映射。
- 横向移动、持久化和数据外传迹象。

建议事件：

- `api_activity`
- `cloud_resource`
- `iam_change`
- `storage_access`
- `network_change`

关键字段：

- `cloud_provider`
- `account_id`
- `region`
- `resource_id`
- `resource_type`
- `actor_id`
- `session_id_hash`
- `api_name`
- `read_only`
- `result`
- `source_ip`
- `user_agent_hash`
- `request_id`

## 3. P1 数据源

### 3.1 资产与漏洞

用途：

- 为 IP、域名、云资源、应用和业务负责人建立稳定映射。
- 关联漏洞暴露、补丁状态、资产敏感度和业务依赖。
- 将 APT 告警转换为业务影响。

建议来源：

- CMDB
- 云资源清单
- 漏洞扫描器
- SBOM
- 域名和证书清单
- 业务服务目录

### 3.2 邮件与协作

用途：

- 钓鱼投递、附件、链接、收件人、点击和报告。
- 账号被盗后的邮件规则、外部转发和异常登录。
- 跨邮件和身份系统的初始访问关联。

建议来源：

- Microsoft 365 / Google Workspace 审计
- 邮件安全网关
- 钓鱼报告邮箱
- 协作和文件共享审计

### 3.3 威胁情报

用途：

- IP、域名、URL、文件哈希、证书和基础设施关联。
- 检测富化、优先级和调查背景。
- 情报过期、置信度和来源管理。

建议来源：

- STIX/TAXII
- MISP
- OpenCTI
- 商业情报 API

情报不得单独触发高影响响应。必须和本地行为、资产或身份证据组合，并保留过期时间。

### 3.4 蜜罐与 Canary

来源：

- HighWall 静态和高交互蜜罐。
- L4Wall 协议模板。
- Canary 路径、Canary API token、服务账号和伪凭据。

要求：

- Canary 命中只保存派生 token ID 和 HMAC 结果，不保存原文。
- Canary 路径不能与真实业务路径冲突。
- 高交互后端必须是隔离、只读、无出网、可重建资产。
- 命中后默认生成高优先级告警；是否自动封禁由策略决定。

## 4. P2 数据源

- SaaS 安全审计和第三方应用授权。
- 数据防泄漏和对象存储访问审计。
- Kubernetes、容器运行时和服务网格审计。
- OT、物联网和专用协议网关。
- 业务风控信号，如异常转账、批量下载和权限变更。
- 代码托管、CI/CD 和制品库审计。

P2 数据源接入前必须更新数据分类、检测覆盖和隐私评审。

## 5. 归一化要求

### 5.1 标准模型

- 安全事件优先映射到 OCSF。
- 与可观测性相关的事件可以保留 OTel 语义并映射到 OCSF。
- 内部事件信封统一使用 `highwall.apt.event.v1`。
- 原始事件和归一化事件分开保存，使用 `raw_ref` 关联。

### 5.2 字段等级

| 等级 | 含义 | 示例 |
|---|---|---|
| 必需 | 缺失则事件不可进入主分析链路 | `event_id`、`observed_at`、`source_id` |
| 重要 | 缺失可用但会降低关联能力 | `connection_id`、`asset_id`、`subject_id` |
| 可选 | 取决于数据源能力 | `ja4`、`process_guid`、`cloud_resource` |
| 敏感 | 必须脱敏或只保存引用 | 命令行原文、Cookie、token、文件内容 |

### 5.3 实体提取

- 用户和账号必须带主体类型和来源。
- IP 地址必须区分客户端、服务端、代理和内部地址。
- 域名和 URL 必须规范化为可比较视图。
- 文件以 SHA-256 为主键，保留来源和首次出现时间。
- 进程以设备 + PID + 启动时间建立标识，不能只用 PID。
- 资产必须使用稳定资产 ID，不能只用 hostname 或 IP。

### 5.4 时间

- 所有事件保存 UTC 时间。
- 同时保留原始时间、采集时间和时间偏差。
- 长窗口检测使用单调时钟做内部计时，使用 UTC 做证据和展示。
- 迟到事件进入允许的窗口，超过水位后标记 `late_arrival` 并进入回放。

## 6. 连接器契约

每个连接器至少声明：

```json
{
  "connector_id": "entra-signin-v1",
  "source_type": "idp",
  "mode": "pull",
  "auth": "workload_identity",
  "scopes": ["signin.read"],
  "poll_interval_seconds": 30,
  "max_batch_bytes": 1048576,
  "schema_version": "highwall.apt.source.v1",
  "cursor_type": "opaque",
  "supports_replay": true,
  "sensitive_fields": ["command_line", "ip_address"],
  "health_endpoint": "/healthz"
}
```

连接器规则：

- 只读采集凭据不得具备响应权限。
- 响应凭据不得出现在采集进程环境、日志或模型上下文。
- 游标和去重键必须持久化。
- 连接器失败使用指数退避，连续失败触发健康告警。
- 连接器不得执行用户提交的脚本、模板或 shell。
- 连接器升级包含 schema 兼容检查和回放验证。

M2.6 使用 `highwall.connector-manifest.v1` 严格 JSON 清单。清单只允许声明数据源类型、
租户、源 ID、文件路径、游标和批次参数，不接受 shell、脚本、模板、凭据或任意 HTTP 请求。
相对路径以清单目录为基准；重复源目标和未知字段在启动前 fail closed。

`run-connectors` 顺序执行多个连接器，单源失败不会阻断后续源。每个失败源按自身
`poll_interval_seconds` 独立指数退避，最大 300 秒；成功后重置。一次性运行输出每个源的
执行状态、健康状态、接受数、重复数、DLQ 数和错误码，便于 CI 或值班巡检。

M2.7 `pull-http` 面向由厂商适配层托管的标准化 GET 端点。端点必须显式加入主机白名单；
非回环连接必须使用 HTTPS，不跟随重定向，响应大小、连接超时、单轮页数和记录数都有上限。
认证仅接受环境变量中的 Bearer token 引用。响应 checkpoint 只能在事件和 DLQ 都成功写入后
推进，因此网络失败或本地写入失败不会跳过证据。

标准响应：

```json
{"records": [], "checkpoint": "opaque", "has_more": false}
```

429/5xx 会被标记为可重试并返回 `Retry-After` 提示；401/403、schema、TLS、重定向和超限
响应 fail closed。通用 HTTP connector 不做厂商字段猜测，厂商 payload 必须先映射为该契约。

## 7. 数据质量与健康指标

每个数据源至少暴露：

- `source_last_success_timestamp`
- `source_events_total`
- `source_rejected_total`
- `source_dropped_total`
- `source_lag_seconds`
- `source_schema_errors_total`
- `source_duplicate_total`
- `source_backlog_bytes`
- `connector_credential_expiry_timestamp`

当前 canonical JSONL connector 已持久化以下字段，可通过
`highwall-platform source-status --json` 或采集器 `/healthz` 的 `connectors` 节点读取：

- 最后尝试时间和最后成功时间。
- 文件 identity、游标 offset、源文件大小和 backlog 字节数。
- 源文件最后修改时间和 `source_lag_seconds`；连接器自身轮询延迟另见
  `connector_poll_lag_seconds`。
- 已接收、已接受、重复、schema 错误、JSON 错误和 DLQ 拒绝总数。
- 当前批次的重复和拒绝数，以及连续失败次数和最后错误码。

凭据过期时间只有在接入带凭据的厂商连接器后才会产生；当前文件 connector 不伪造该指标。

数据源健康状态：

| 状态 | 条件 | 行为 |
|---|---|---|
| `healthy` | 最近成功且无高错误率 | 正常分析 |
| `degraded` | 延迟、重复或 schema 错误升高 | 告警，降低相关检测置信度 |
| `stale` | 超过 SLO 没有新事件 | 高优先级数据源告警 |
| `broken` | 凭据、网络或 schema 失败 | 停止推进水位，启用最后成功游标 |
| `disabled` | 管理员显式停用 | 覆盖矩阵自动标记数据缺口 |

`source-status` 使用 `broken > stale > running > degraded > healthy > disabled` 的聚合优先级，并支持
`--fail-on-unhealthy` 作为监控任务退出码。文件源缺失、路径不可读、游标损坏、事件库或
DLQ 写失败会进入 `broken`；未读尾部和单批 schema 错误进入 `degraded`；超过
`--stale-after` 源文件没有新写入进入 `stale`。这些状态来自持久化运行事实，不从演示数据推断。

## 8. 去重、回放和保留

### 去重

- 使用 `source_id + source_event_id` 作为首选去重键。
- HighWall 审计归一化后的 `extensions.highwall.compatibility_mode` 保留 Edge 的
  `strict` / `business_compatible` 运行模式；旧记录缺失时按 `strict` 处理。
- 没有源事件 ID 时，使用规范化字段摘要和时间窗口生成派生键。
- 去重不能删除合法的重复行为事件。
- 去重结果和原始事件都保留计数，便于调查数据质量。

### 回放

- 支持按时间、数据源、schema 版本和案件范围回放。
- 回放使用独立规则版本和只读模式。
- 回放结果不能直接写生产告警，必须先形成预演报告。
- 规则晋级要求至少一次历史样本回放和一次故障样本回放。

### 保留

建议默认值，最终以合规和组织策略确认：

- 热遥测：7–30 天，支持快速检索和检测。
- 温遥测：90–180 天，压缩保存聚合和关键字段。
- 案件和证据：按案件等级和法规保留。
- 原始对象：仅在有证据授权时保存。
- 响应审计：至少一年，生产建议外送 WORM。

## 9. 隐私与数据分类

| 数据 | 默认处理 |
|---|---|
| 用户名、显示名 | 保留稳定主体 ID，显示名可脱敏 |
| IP、域名 | 内部事件保留，外部导出按策略处理 |
| Cookie、Authorization、token | 默认不采集；必要时只存 HMAC 或对象引用 |
| 请求/响应体 | 默认不采集；证据任务单独授权 |
| 命令行 | 默认摘要；原文需高权限和短保留 |
| 文件内容 | 只进隔离样本库，不进遥测库 |
| 地理定位 | 默认国家/区域级别 |
| 邮箱和附件 | 按邮件数据分类和法规处理 |

数据删除必须同时覆盖热存储、温存储、对象存储、搜索索引、备份和缓存。删除任务要可审计、可恢复验证。

## 10. 接入验收

新增数据源必须通过以下检查：

- [ ] 数据源负责人、用途、权限和网络路径已登记。
- [ ] 连接器只读权限最小化，凭据可轮换。
- [ ] schema 有版本、样本、字段映射和未知字段处理策略。
- [ ] 敏感字段有分类、脱敏和保留策略。
- [ ] 事件有稳定 ID、时间和来源。
- [ ] 重复、乱序、迟到和坏数据测试通过。
- [ ] 数据源故障、恢复和积压演练通过。
- [ ] 至少一个检测或调查场景使用该数据源。
- [ ] 覆盖矩阵、数据字典和健康指标已更新。

## 11. 第一条攻击链的数据组合

第一条完整攻击链至少需要：

1. HighWall Edge：慢速扫描、路径探测、蜜罐和入口请求。
2. IdP：失败登录、MFA、新会话和会话撤销。
3. EDR：Web 主机子进程、文件落地和网络连接。
4. DNS/网络：域名查询、外连和 C2 beacon。
5. 云审计：云身份或对象存储访问异常。

只有 HighWall Edge 数据时，只能验证入口检测和单点关联，不能宣称完整 APT 攻击链覆盖。

## 12. 当前非目标

- 不默认保存全流量 PCAP。
- 不默认把邮件正文、附件和请求体复制进 ClickHouse。
- 不把第三方 EDR 或邮件产品当作已验收的内置功能。
- 不以威胁情报命中单独证明攻击者身份。
- 不在没有数据源健康 SLO 的情况下宣称平台可运营。
