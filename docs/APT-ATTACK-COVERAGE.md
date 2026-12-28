# HighWall APT 平台 ATT&CK 覆盖矩阵

- 状态：M2.1 初始检测已实现；M7.4 增加两条 Agent 工具绕路窄场景规则；其余矩阵项仍为计划项。
- 基线：MITRE ATT&CK Enterprise。
- 目的：定义 APT Platform v1 的检测范围、数据依赖、响应映射和验收门槛。
- 重要：下表中的能力全部是计划项，不能据此宣称平台已经检测或阻断对应技术。

## 1. 覆盖判定

一个 ATT&CK 技术只有同时满足以下条件，才能在发布说明中标记为 `covered`：

1. **数据可用**：至少一个声明的数据源能提供所需字段，并有健康和回放。
2. **检测可执行**：有规则、状态序列或基线，能产生稳定的 `finding`。
3. **证据可追溯**：告警可定位到原始事件、规则版本和实体。
4. **测试可重复**：有正例、反例、边界样本和历史回放。
5. **响应有归属**：有至少一种人工或自动处置路径。
6. **边界已声明**：明确不能覆盖的协议、身份、终端或部署条件。

覆盖级别：

| 级别 | 含义 |
|---|---|
| `missing` | 无数据源或无可执行检测 |
| `measured` | 有数据，能调查，但尚未形成稳定检测 |
| `detected` | 有检测和测试，但没有自动响应 |
| `responded` | 检测、案件和至少一种受控响应闭环 |
| `covered` | 数据、检测、测试、响应、误报和边界全部验收 |

`detected` 不等于完整防护，`responded` 也不等于阻断成功。

## 2. 已实现的 M2.1 初始规则

这些规则已达到 `tested` 级别，但不代表完整 ATT&CK 覆盖：

| 规则 | 技术 | 作用 |
|---|---|---|
| `HW-APT-T1595-001` | T1595 | 低慢路径扫描 |
| `HW-APT-T1110-001` | T1110 | 多来源认证喷洒 |
| `HW-APT-T1078-001` | T1078 | 多来源失败后的有效账号活动 |
| `HW-APT-T1059-001` | T1059 | Web/邮件进程派生 shell |
| `HW-APT-T1071.001-001` | T1071.001 | 周期性外连节奏 |
| `HW-APT-T1562-001` | T1562 | 固定策略阻断后，通过另一工具/操作路径得到 allow |
| `HW-APT-T1562-002` | T1562 | 固定策略阻断后，继续尝试其他仍被阻断的工具/操作路径 |

实现使用固定 evaluator，规则不能执行任意 Python、Shell、SQL 或模板。M2.3 canonical
adapters 已验证 HighWall + IdP + EDR + 网络的跨源链路；Finding 会生成 `draft` 案件草案，
不会自动确认案件或执行响应。两条 T1562 规则只覆盖 Agent Gateway 权威审计中的同会话、
同策略、同资源阻断后工具绕路，不代表完整 T1562 覆盖；下表的 `planned` 仍然有效。

## 3. v1 优先级

### P0：第一条 APT 纵向链路

- 公网应用扫描与枚举。
- 撞库、密码喷洒和有效账号滥用。
- 新会话访问高价值或管理接口。
- 蜜罐、Canary 路径和 Canary token 命中。
- WebShell 迹象和异常子进程。
- 可疑 DNS/HTTP C2。
- 云身份或对象存储异常访问。

### P1：完整调查与遏制

- 横向移动、凭证窃取、账号创建和权限提升。
- 邮件钓鱼和账号接管。
- 数据收集、下载量异常和 Web 外传。
- 防御规避、日志清理和安全控制变更。

### P2：扩展覆盖

- 供应链、CI/CD、代码托管和制品库。
- 容器、Kubernetes、OT 和物联网。
- 更复杂的跨云、跨身份和跨地域战役。

## 4. 攻击阶段与技术矩阵

下表列的是 v1 计划，不是当前实现状态。

| 阶段 | 技术 ID | 技术 | 优先级 | 主要数据源 | v1 检测或调查动作 | 目标响应 | 初始状态 |
|---|---|---|---|---|---|---|---|
| Reconnaissance | T1595 | Active Scanning | P0 | HighWall、DNS/网络 | 低频慢速路径探测、来源分布、路径熵、404/403 比例 | 限速、精确来源处置、案件聚合 | planned |
| Reconnaissance | T1590 | Gather Victim Network Information | P1 | DNS、证书、资产、云审计 | 新域名/子域探测、证书和资产地图异常 | 告警、资产负责人确认 | planned |
| Reconnaissance | T1598 | Phishing for Information | P1 | 邮件、IdP、HighWall | 钓鱼链接点击、异常登录页探测、收集表单访问 | 告警、阻断恶意域名 | planned |
| Initial Access | T1190 | Exploit Public-Facing Application | P0 | HighWall、EDR、网络 | WAF 命中、异常上传、WebShell 子进程、响应替换 | 阻断请求、隔离路由、隔离终端 | planned |
| Initial Access | T1133 | External Remote Services | P0 | VPN、IdP、网络 | 异常远程服务登录、来源变更、失败后成功 | 会话挑战、撤会话、限时封禁 | planned |
| Initial Access | T1078 | Valid Accounts | P0 | IdP、云审计、EDR | 新设备/新 ASN、异常时段、首次高价值资源访问 | step-up、撤会话、案件 | planned |
| Initial Access | T1566 | Phishing | P1 | 邮件、EDR、DNS | 恶意附件/链接、点击后进程链、域名查询 | 邮件隔离、终端隔离、域名封禁 | planned |
| Execution | T1059 | Command and Scripting Interpreter | P0 | EDR、网络 | 父进程为 Web/邮件服务的 PowerShell、cmd、bash、sh 子进程 | 进程终止、终端隔离 | planned |
| Execution | T1204 | User Execution | P1 | EDR、邮件 | 附件打开后异常子进程和网络连接 | 告警、隔离、用户确认 | planned |
| Persistence | T1505.003 | Web Shell | P0 | HighWall、EDR、文件完整性 | 上传后文件落地、Web 进程派生子进程、可疑请求响应 | 路由隔离、文件取证、终端隔离 | planned |
| Persistence | T1136 | Create Account | P1 | IdP、云审计、EDR | 非变更窗口创建账号、异常操作者、批量创建 | 禁用账号、审批回滚、案件 | planned |
| Persistence | T1098 | Account Manipulation | P1 | IdP、云审计 | 权限、组成员、MFA 或应用授权异常变更 | 撤销变更、通知资产负责人 | planned |
| Privilege Escalation | T1068 | Exploitation for Privilege Escalation | P1 | EDR、漏洞、资产 | 已知漏洞利用链、异常提权进程和驱动 | 终端隔离、补丁工单 | planned |
| Privilege Escalation | T1548 | Abuse Elevation Control Mechanism | P1 | EDR | 异常 UAC、sudo、权限令牌或组策略行为 | 终端隔离、调查 | planned |
| Defense Evasion | T1070 | Indicator Removal | P1 | EDR、云审计、平台审计 | 日志清理、审计关闭、历史删除和证据变更 | 高优先级告警、证据保全 | planned |
| Defense Evasion | T1562 | Impair Defenses | P1 | EDR、云审计、网络 | EDR/防火墙/日志代理被停用或策略被放宽 | 告警、恢复控制、隔离 | planned |
| Defense Evasion | T1036 | Masquerading | P1 | EDR、文件 | 系统进程名伪装、异常签名、路径和父进程不一致 | 样本取证、终端隔离 | planned |
| Credential Access | T1110 | Brute Force | P0 | IdP、HighWall | 多来源密码喷洒、账号锁定、失败后成功 | 限速、挑战、撤会话 | planned |
| Credential Access | T1539 | Steal Web Session Cookie | P0 | HighWall、IdP、EDR | 同一会话跨设备/ASN 突变、浏览器进程异常 | 撤会话、强制重认证 | planned |
| Credential Access | T1550 | Use Alternate Authentication Material | P1 | IdP、云审计 | token/证书/密钥异常使用、设备绑定不符 | 撤 token、禁用客户端、案件 | planned |
| Discovery | T1046 | Network Service Discovery | P0 | HighWall、网络、防火墙 | 多端口/多路径低慢扫描、连接失败比例 | 限速、精确来源处置 | planned |
| Discovery | T1087 | Account Discovery | P1 | IdP、云审计、EDR | 异常账号枚举、批量目录查询、权限查询 | 告警、限速、撤会话 | planned |
| Discovery | T1018 | Remote System Discovery | P1 | 网络、EDR | 内网主机发现、SMB/RDP/SSH 探测序列 | 隔离来源、阻断目标 | planned |
| Lateral Movement | T1021 | Remote Services | P1 | EDR、网络、IdP | 异常 SMB/RDP/WinRM/SSH、源资产高风险、首次访问 | 隔离来源、封禁目标端口 | planned |
| Lateral Movement | T1570 | Lateral Tool Transfer | P1 | EDR、网络、文件 | 工具落地、远程共享写入、异常命名和哈希 | 文件取证、终端隔离 | planned |
| Collection | T1005 | Data from Local System | P1 | EDR、DLP | 文件批量读取、压缩、暂存和敏感目录访问 | 终端隔离、证据保全 | planned |
| Collection | T1039 | Data from Network Shared Drive | P1 | EDR、网络、文件审计 | 批量共享访问、异常账号和离线压缩 | 撤会话、共享隔离 | planned |
| Command and Control | T1071.001 | Web Protocols | P0 | HighWall、DNS/网络、EDR | 周期 beacon、固定 URI 形状、异常 User-Agent、低字节长连接 | 路由隔离、域名/IP 封禁 | planned |
| Command and Control | T1071.004 | DNS | P2 | DNS、网络 | 高熵子域、请求周期、长标签和异常解析量 | DNS 策略、域名封禁 | planned |
| Command and Control | T1573 | Encrypted Channel | P1 | 网络、TLS、EDR | 新证书、JA4、SNI、目的 ASN 和周期组合 | 阻断、样本取证 | planned |
| Command and Control | T1105 | Ingress Tool Transfer | P1 | HighWall、EDR、网络 | 下载后子进程、文件哈希、外部域名和工具特征 | 文件隔离、终端隔离 | planned |
| Exfiltration | T1041 | Exfiltration Over C2 Channel | P1 | 网络、EDR、DLP | 连接字节量异常、长时间上传、同一实体多目标 | 路由隔离、出口封禁 | planned |
| Exfiltration | T1567 | Exfiltration Over Web Service | P0 | HighWall、云审计、DLP | 高价值接口下载量、对象存储写入、外部 web 服务 | 撤会话、限流、证据保全 | planned |
| Exfiltration | T1048 | Exfiltration Over Alternative Protocol | P2 | DNS/网络 | DNS、ICMP、非标准端口异常流量 | 阻断、案件升级 | planned |
| Impact | T1486 | Data Encrypted for Impact | P1 | EDR、文件、备份 | 快速文件改写、勒索扩展名、备份删除 | 终端隔离、备份保护 | planned |
| Impact | T1490 | Inhibit System Recovery | P1 | EDR、备份、云审计 | 阴影副本、快照、备份任务被删除或停用 | 高优先级告警、冻结变更 | planned |

## 5. 第一条纵向链路的覆盖目标

场景：

```text
慢速公网扫描
  -> IdP 多来源失败登录
  -> 新会话访问管理接口
  -> HighWall 蜜罐或 Canary 命中
  -> Web 服务派生异常子进程
  -> DNS/网络出现周期外连
  -> 云对象存储异常读取
  -> 案件、证据、审批和响应
```

该链路至少映射：

- T1595 Active Scanning
- T1110 Brute Force
- T1078 Valid Accounts
- T1505.003 Web Shell
- T1059 Command and Scripting Interpreter
- T1071.001 Web Protocols
- T1567 Exfiltration Over Web Service

验收时要同时展示：

- 正常业务流量和合法自动化不会产生同类高优先级案件。
- 攻击链可以被拆成独立证据节点，也能聚合为一个案件。
- 每条证据都能回到数据源、时间、实体和规则版本。
- 响应动作经过审批，并能观察执行结果。
- 关闭单个数据源后，覆盖矩阵明确显示数据缺口，而不是静默显示健康。

## 6. 检测规则契约

每条规则至少包含：

```yaml
id: HW-APT-T1595-001
title: Low-and-slow Application Path Discovery
version: 1
status: experimental
priority: P0
data_sources:
  - highwall.edge
tactics:
  - reconnaissance
techniques:
  - T1595
required_fields:
  - connection_id
  - source_asset_id
  - normalized_path
  - status
  - decision
window: 7d
group_by:
  - tenant_id
  - actor_key
false_positives:
  - authorized scanners
  - synthetic monitoring
response:
  - alert
  - case
  - rate_limit
tests:
  positive:
    - fixture-low-slow-path-scan
  negative:
    - fixture-normal-api-traffic
    - fixture-authorized-scanner
```

规则晋级：

1. `experimental`：开发样本通过。
2. `tested`：正例、反例和历史回放通过。
3. `staged`：隔离环境观察，统计误报和覆盖率。
4. `active`：生产只告警或低风险动作。
5. `responded`：有稳定人工/自动处置闭环。
6. `covered`：覆盖矩阵和响应验收全部通过。

任何规则降级、停用或删除都必须保留审计和历史解释。

## 7. 覆盖矩阵发布规则

发布说明必须报告：

- 数据源覆盖：可用、降级、缺失。
- ATT&CK 覆盖：`covered`、`responded`、`detected`、`missing` 数量。
- 每个技术的检测规则、测试、响应和未覆盖边界。
- 最近 30 天的误报、漏报、规则延迟和案件关闭情况。
- 已知不能检测的协议、身份、终端和部署条件。

禁止：

- 把“有日志”写成“已检测”。
- 把“单次规则命中”写成“技术覆盖”。
- 把“能封 IP”写成“阻止攻击链”。
- 把“关联到案件”写成“确认攻击者身份”。
- 把第三方 EDR 或情报能力写成 HighWall 自有实现。

## 8. 紫队与回放

每个 P0 技术至少需要：

- 一个正例样本。
- 一个正常业务反例。
- 一个边界或规避样本。
- 一次 7 天回放。
- 一次数据源缺失演练。
- 一次响应失败演练。

紫队场景必须使用授权隔离环境，不能在未授权生产环境执行。

建议第一组场景：

1. 7 天低慢扫描正常的电商/API 流量。
2. 多 IP 密码喷洒后单账号成功登录。
3. 合法账号从新设备访问管理接口。
4. Web 上传后文件落地并派生子进程。
5. 高价值接口批量下载并写入外部 web 服务。
6. DNS 周期外连与云对象存储读取。

## 9. v1 最低覆盖门槛

APT Platform v1 至少满足：

- 12 项 ATT&CK 技术达到 `detected` 或更高。
- 其中 5 项达到 `responded`。
- 7 项 P0 技术有端到端案件。
- 3 项技术具备跨源关联，不使用单一 IP 或单一 UA 作为唯一证据。
- 至少 2 项技术有真实第三方数据源，而不是模拟数据。
- 所有 P0 规则有反例和误报说明。
- 所有响应动作有审批和失败路径。

达到这些门槛后，仍只能声明“在声明的数据源和部署范围内覆盖”，不能声明“防御所有 APT”。
