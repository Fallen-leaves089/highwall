# HighWall

[English](README.en.md) | 简体中文

[![CI](https://github.com/Fallen-leaves089/highwall/actions/workflows/ci.yml/badge.svg)](https://github.com/Fallen-leaves089/highwall/actions/workflows/ci.yml) [![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE) [![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)

HighWall 是一个**失败关闭（fail-closed）的 HTTP 应用层反向代理与防护网关**。它保留零第三方依赖的 Python HTTP/1.1 基线，同时提供 Rust 原生 B+D-4 数据面，目标是让应用入口的解析、策略、资源限制和审计可验证、可回归。

## 项目主线

HighWall 的主项目目标不是单个 WAF、Agent 审查器或审计日志收集器，而是建立一个能够同时防御以下三类对手的 ATP 防御体系：

1. **AI 组织化的 ATP 攻击**：多 Agent 协作、机器速度侦察与漏洞尝试、凭据滥用、工具/插件/MCP 滥用、自动化横向移动和自适应绕过。
2. **人类团队组织的 ATP 攻击**：低慢速渗透、身份与权限滥用、多阶段横向移动、持久化、规避、内部违规和受控数据外带。
3. **肉鸡 DDoS**：这是必须覆盖的产品需求，不是可选项。单机软件无法独自吸收大流量，完整防御必须由 L4/L7、连接与请求预算、容量规划、Anycast/CDN 或运营商清洗协同完成。

Agent Action Gateway、L4Wall、原生核心、传感器和平台都是实现这条主线的模块，不能以单个模块替代项目定位。当前仍未完成完整 ATP 平台或生产准入，已有能力与缺失项必须分别声明。

当前源码：`0.13.0.dev0`（开发构建）；最新预发布：`0.12.0` Alpha；最新稳定版：`0.11.0`。v0.3 把防护目标从“防响应泄漏”扩展为同时覆盖**机密性、完整性和可用性**；v0.4 增加可配置的精确路径蜜罐、首击封禁和有界拖延；v0.5 增加内置蜜罐模板与预设组；v0.6 增加配置生成、实际生效值检查和本地快速部署；v0.7 收紧路径规范化、请求 body 编码、响应 DLP 与审计脱敏，并加入路由级限速和 TLS HSTS；v0.8 增加多信号攻击者指纹、持久标记、两阶段遏制、L7 DDoS 告警和异步 Webhook；v0.9 增加原子配置热加载、TLS 证书热轮换、优雅排空停机和重载代次指标；v0.10 增加配置变更预演 `highwall diff`、CI 静态检查/类型检查/覆盖率门槛、CodeQL、Dependabot 和发布镜像签名/证明；v0.11 增加独立的 L4Wall 连接级防护子项目、标准复合部署骨架和可复现实机攻防靶场，并补齐 503 在途审计与发布脱敏检查；v0.12 进入护栏阶段，加入精确 IP 执法键、Safe Ops 只读预演、运行时能力清单、独立 L5Wall 子项目、L4Wall PROXY v2 真实来源链和原生 B+D-4 数据面。原生核心已覆盖 TLS/QUIC、H1/H2/H3、H1 WebSocket、H2/H3 gRPC、有界正文 WAF/DLP 和 QUIC 来源 ACL，H1/H2/H3 按 C3 声明，C4 仍有未覆盖项。DSH 已完成首轮、r5 与 r6 定向独立复测：0 Critical、0 High；r5 的 8 个定向项中 7 项关闭，HWA-11 随后在 r6 窄范围复测中关闭；维护者 r7 又对 HWA-04/05/06 做了可重复定向回归。完整生产准入尚未完成，因此它仍不是已经完成第三方审计或生产准入的产品。

> **v0.12 重点**：L4Wall 继续负责 TCP 连接准入、限速、字节上限和封禁；Python HighWall 保留 H1 基线和策略工具；Rust 原生 B+D-4 数据面负责 TLS/QUIC、H1/H2/H3 和有界正文检查。上线前先用 [docs/STACK.md](docs/STACK.md) 核对入口、直连封堵、真实客户端 IP 和 TCP/UDP 分叉。

> **APT 平台路线**：完整 APT 平台仍处于设计和早期实现阶段，当前发布物是平台内置的入口数据面与执法点，不代表完整 APT 平台已经实现。平台边界、数据源、ATT&CK 覆盖和 M1 服务拆分见 [docs/APT-PLATFORM-ARCHITECTURE.md](docs/APT-PLATFORM-ARCHITECTURE.md)、[docs/APT-DATA-SOURCES.md](docs/APT-DATA-SOURCES.md)、[docs/APT-ATTACK-COVERAGE.md](docs/APT-ATTACK-COVERAGE.md) 和 [docs/APT-M1-SERVICE-BOUNDARIES.md](docs/APT-M1-SERVICE-BOUNDARIES.md)。

## 目录

- [30 秒看懂](#30-秒看懂)
- [30 秒演示](#30-秒演示)
- [它解决什么](#它解决什么)
- [攻击者指纹、标记与拖延](#攻击者指纹标记与拖延)
- [L7 DDoS 自动减载与 5 分钟响应窗口](#l7-ddos-自动减载与-5-分钟响应窗口)
- [威胁防护快速启用](#威胁防护快速启用)
- [L4Wall 子项目与复合部署](#l4wall-子项目与复合部署)
- [L5/H2/H3 架构设计](#l5h2h3-架构设计)
- [快速开始](#快速开始)
- [配置要点](#配置要点)
- [配置变更检查](#配置变更检查)
- [Safe Ops 只读预演](#safe-ops-只读预演)
- [协议覆盖清单](#协议覆盖清单)
- [常见问题与排查](#常见问题与排查)
- [部署原则](#部署原则)
- [测试与冒烟](#测试与冒烟)

## 30 秒看懂

HighWall 把入口处最容易出错的解析、默认拒绝、资源上限、审计和响应检查放进一个只依赖 Python 标准库的小进程，适合放在应用前面做一层可审计的 L7 防护。

- **fail-closed**：解析歧义、配置错误或上游失败时返回错误，不静默放行。
- **零第三方运行时依赖**：核心代理只使用 Python 标准库，便于审计和小规模部署。
- **可验证**：自带测试、`highwall check` / `inspect` / `diff`、本地 quickstart 和 JSONL 审计。

- 适合：给内部服务、静态站、管理面或小型 API 增加一层入口防护。
- 单进程边界：Python HTTP/1.1 基线不单独承担大流量 DDoS 清洗、不代理 WebSocket/HTTP/2，也不能替代应用自身的认证授权；完整 DDoS 防御必须叠加项目主线所述分层能力。
- 复合部署：仓库包含独立的 L4 子项目 [L4Wall](subprojects/l4wall/README.md)；标准形态、旁路规则和验收方法见 [docs/STACK.md](docs/STACK.md)。

> HighWall 当前发布为 `0.12.0` Alpha 预发布，最新稳定版仍为 `0.11.0`，尚未经过独立第三方安全审计。生产使用前请先读 [它不解决什么](#它不解决什么) 和 [部署原则](#部署原则)。

> **防护边界**：WAF、DLP、行为评分和蜜罐都是降低暴露面的启发式，不是认证或安全边界；同主机、同命名空间或已失陷客户端无法靠它们区分，DLP 也不能承诺“防泄漏”。

## 30 秒演示

Windows 单机演示（无需第二台电脑、无需管理员权限）：

```powershell
git clone https://github.com/Fallen-leaves089/highwall.git
cd highwall
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\demo.ps1
```

脚本会在回环地址上启动一个临时上游和 HighWall，发送正常请求、错误 Host、SQL 注入、路径穿越、蜜罐和非法方法，打印审计事件，然后自动停止并清理。输出类似：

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

任何断言失败时脚本返回非零退出码。需要保留临时运行目录时加 `-KeepRuntime`。

持久运行仍然使用 quickstart（会启动一个演示上游）：

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\quickstart.ps1 -WithDemoUpstream
```

也可以只生成配置并检查：

```bash
python -m highwall init --upstream http://127.0.0.1:8080 --allowed-host app.internal --output config.json
python -m highwall check -c config.json
python -m highwall serve -c config.json
```

更多参数见 [快速开始](#快速开始)。

## 它解决什么

- 严格解析 HTTP/1.x：请求只接受 origin-form。Python 代理路径要求显式 `Content-Length`；原生 H1 核心额外接受单个合法 `Transfer-Encoding: chunked`，解块后重新生成长度 framing。两条路径都拒绝重复或组合 TE、TE+CL、`TE`、trailers、折叠头、重复敏感头、协议升级和编码请求体，直接消除常见的 CL.TE / TE.CL 请求走私面。
- Host、方法、路径前缀三层默认拒绝；Host 必须精确匹配配置中的 authority。
- 路径解码后做点段、编码分隔符、反斜杠、控制字符和 NFKC 归一化检查；默认拒绝路径参数、尾随点和尾随空格，路由 ACL/方法/只读判断统一按大小写不敏感的规范化路径执行。
- 保守的应用层签名（SQL 注入、XSS、路径穿越、命令注入、JNDI、SSRF 启发式），支持 `detect` 与 `block` 模式。
- 每个请求有绝对头/体期限；上游连接、读取和整个上游响应都有独立上限。
- 并发连接、请求行、头数量/大小、请求体、响应体和内存预算均有硬上限。
- 可按客户端 CIDR 做应用层允许/拒绝；拒绝列表优先，未配置时保持兼容。
- 可选的 Origin 白名单：配置后，写方法缺少或伪造 Origin 会被拒绝，`Sec-Fetch-Site: cross-site` 的写请求也会被拒绝。
- 可按客户端限制并发连接数，并在短时间内反复触发协议/策略错误时临时封禁该客户端。
- 可对 HTTP/TLS 形状做多信号指纹；执法封禁键绑定精确客户端地址与稳定形状，`/24`、`/64` 只用于关联分析，不直接扩大封禁范围。疑似阶段先限速，确认后写入有界持久标记，并对慢速通道施加 5 分钟疑似窗口或 15 分钟确认窗口。
- 可聚合 L7 请求速率、拒绝比例、连接饱和度、TLS 失败和上游错误，触发 DDoS 告警并异步推送 Webhook；持续触发后可自动进入有界 L7 减载，只放行定频探测请求并返回 `503 + Retry-After`，支持恢复事件和 5 分钟响应窗口。
- 可按最长路径前缀配置路由策略：方法子集、只读、路由级来源 CIDR、请求体上限、独立并发槽位和每客户端令牌桶限速。
- 可配置精确路径蜜罐：内置 34 个扫描路径模板，默认返回本地静态诱饵；可增加多个独立蜜罐端口，并把未命中静态路径的流量接到隔离 HTTP 高交互后端。命中记录独立审计，并可立即封禁来源或施加有上限的短延迟。
- 支持全局或路由级 `read_only`：写方法在到达上游前被拒绝，适合静态站、备份浏览和管理读写分离。
- 可对精确 `GET` 路径做响应完整性钉扎：校验状态码和响应体 SHA-256；`detect` 记录，`block` 返回 502 且不转发被替换的内容。
- 可启用上游熔断：连续连接失败、超时或 5xx 后短暂拒绝请求，冷却后用有界半开探针验证恢复，避免故障放大。
- 可设置全局在途请求上限，防止已建立连接同时占满处理线程；路由级并发槽位可保护昂贵接口。
- 响应侧 DLP：扫描有界响应体前缀和响应头，识别私钥、常见云/代码托管/支付/AI token、JWT、数据库 URI 凭证和常见调试栈泄漏；支持 UTF-8、Latin-1 和 UTF-16，`Set-Cookie` 默认排除以避免登录会话误报。
- 对上游强制 `Accept-Encoding: identity`，拒绝压缩或编码歧义的响应，避免 DLP 被压缩层绕过。
- 上游响应重新分帧：拒绝重复/非法 `Content-Length`、`Content-Length` 与 `Transfer-Encoding` 冲突、非 `chunked` 的上游 `Transfer-Encoding`，并重新生成 `Content-Length`。
- 客户端的 `X-Forwarded-*`、`Forwarded`、`X-Original-URL`、`X-HTTP-Method-Override` 等绕过头不会原样到达上游。
- 审计 JSONL 固定字段，不记录查询串、Cookie、Authorization 或请求体；敏感路径段和路径参数默认脱敏，也可选择哈希或显式精确记录；审计文件限制大小并轮转。
- 启用 TLS 时若未显式配置 HSTS，自动添加 `Strict-Transport-Security: max-age=31536000`。
- 管理面只允许回环地址，使用环境变量提供的 Bearer token，只读暴露健康、指标和审计尾部。
- 附带只读 Windows 宿主审计脚本，检查防火墙默认策略、RPC/SMB/RDP 监听、端口转发、Defender/ASR、备份可见性和 HighWall 文件 ACL；脚本不修改任何系统状态。
- 附带 `highwall init`、`highwall inspect` 和 Windows `scripts/quickstart.ps1`：一条命令生成配置、启动、验收并记录状态；不会静默覆盖已有配置。
- `highwall capabilities --json` 输出当前 L5/L7 覆盖等级；`highwall ops preview` 只读预演类型化运维计划，R2/R3 破坏性动作默认拒绝，且不存在执行入口。

## CIA 覆盖边界

| 目标 | HighWall 可做的 L7 控制 | 仍需其他层完成 |
|---|---|---|
| 机密性 | Host/路径/来源约束、WAF、响应 DLP、安全头、回环管理面 | 用户认证、密钥管理、磁盘/内存/回环保护、最小出网 |
| 完整性 | 路由方法白名单、只读模式、请求体限制、响应 SHA-256 钉扎、受控响应头 | 上游业务授权、数据库约束、文件完整性、EDR、不可变备份 |
| 可用性 | 连接/在途/路由并发上限、速率限制、临时封禁、攻击者标记、慢速槽位、L7 DDoS 告警与自动减载、上游熔断、超时 | 带宽清洗、SYN flood 防护、主机容量、上游高可用与灾备 |

## 攻击者指纹、标记与拖延

HighWall 0.8 的指纹是**多信号关联**，不是身份认证，也不承诺“全球最精确”：

- HTTP header 名称、顺序和稳定字段（User-Agent、Accept、Sec-Fetch-* 等）；
- HighWall 终止 TLS 时的 ClientHello：版本、cipher、extension、group、signature algorithm、ALPN 和 SNI 是否存在；
- 来源 `/24`（IPv4）或 `/64`（IPv6）前缀。

Cookie、Authorization、Proxy-Authorization、Set-Cookie、API Key 等敏感头只以 `<redacted>` 参与形状哈希。原始路径、查询串、请求体、Cookie 值和 token 不进入指纹、持久标记或告警载荷。TLS 指纹只在 HighWall 自己终止 TLS 时可用；如果 TLS 在前面终止，则只能使用 HTTP 形状和来源前缀。

判定分两阶段：

1. `suspected`：请求速率、路径广度和策略违规分数达到阈值后，在 `throttle` / `tarpit` 模式下先延迟；默认遏制窗口 `containment_seconds=300`（5 分钟）。
2. `confirmed`：达到 `confirm_score`、命中已有确认标记，或持续疑似 `confirm_after_seconds=300` 后确认；写入 `offenders.json`，默认持续慢速 `confirmed_containment_seconds=900`（15 分钟），标记 TTL `mark_ttl_seconds=86400`。

`mode` 可选 `monitor`（只告警、不启用慢速，但达到 `confirmed` 仍会写标记）、`throttle`（延迟）、`tarpit`（慢速响应）和 `block`（429）。`tarpit` 只在已确认攻击者上启用慢速通道；每个攻击者和全局槽位都有上限，槽位满时返回 429，不会继续占用线程。建议先 `monitor` 观察误报，再切换到 `tarpit`。

慢速通道的容量估算为 `T ≈ ceil(N / S) × H`：默认 `S=4` 个单攻击者槽位、`H=15` 秒时，约 80 个请求可形成 5 分钟窗口，约 240 个请求可形成 15 分钟窗口。`H` 来自 `tarpit_hold_seconds`，并受 `max_tarpit_hold_seconds` 上限约束；HighWall 从响应头发送完成到最后一个响应体分块完成，按 `H` 秒调度。若单请求保持时间调为 10 秒，则 5 分钟约需 120 个请求。它是容量估算，不是 SLA：攻击者轮换 `/24`、TLS/Header 指纹、使用僵尸网络或在槽位满后重试，都会改变实际效果。共享 NAT 也可能造成连带慢速。

标记文件只包含派生指纹、分数、信号和可选客户端 IP（默认不记录），不包含请求内容；应放在受 ACL 保护的数据目录。管理面开启后，可用 Bearer token 查看：

```powershell
curl.exe -H "Authorization: Bearer $env:HIGHWALL_ADMIN_TOKEN" http://127.0.0.1:18091/offenders
```

## L7 DDoS 自动减载与 5 分钟响应窗口

HighWall 聚合 5 类 L7 信号：请求速率、拒绝比例、连接饱和度、TLS 握手失败数和上游错误比例。默认至少 2 类信号同时成立才发出 `ddos_suspected`；持续 300 秒后升级为 `ddos_escalated`，无信号 30 秒后发出 `ddos_recovered`。告警载荷中的 `containment_window_seconds=300` 是建议的 5 分钟响应窗口，不是带宽清洗承诺。

示例配置和 `standard` 部署启用 `shed_when_triggered=true`：过载持续 `shed_after_seconds` 后，代理进入有界 L7 shedding，只按 `probe_interval_seconds` 放行单路恢复探测；被减载请求在占用限速器和上游容量前返回 `503 + Retry-After`，并记录 `ddos_shed`、`HW-DDOS-1002` 和 `ddos_shed_total`。这能保住进程与上游资源，但会拒绝正常新请求，因此是持续过载后的容量保护动作，不是把肉鸡流量吸收掉的清洗器。

Webhook 通过有界异步队列发送，失败重试一次，队列满时丢弃并计数，不阻塞请求线程。默认只允许 HTTPS，禁止重定向和 URL 内嵌凭证：

```powershell
$env:HIGHWALL_ALERT_WEBHOOK = "https://alerts.example.com/highwall"
$env:HIGHWALL_ALERT_TOKEN = "<16+ random characters>"
```

DDoS 告警应接入 NOC/值班系统，并在 5 分钟窗口内完成：确认 CDN/清洗中心状态、检查上游容量和错误、保留审计证据、按预案启用边缘限流。**带宽型 L3/L4 DDoS 必须在运营商/清洗中心处理**；HighWall 可能先于告警失去可达性，因此必须配置独立于本机的外部心跳监控。不要为了看告警把管理面暴露到公网。

### 告警事件与第一动作

| 事件 | 含义 | 值班第一动作 |
|---|---|---|
| `threat_suspected` | 单个攻击者指纹达到疑似阈值 | 核对来源前缀、共享 NAT、正常自动化与审计事件，观察是否继续升级 |
| `threat_confirmed` | 达到确认阈值或命中已有持久标记 | 保留证据，确认慢速槽位没有拖垮正常连接，再决定是否人工封禁 |
| `ddos_suspected` | 至少 2 类 L7 信号同时异常 | 立即通知值班，开始 5 分钟响应窗口，不等待 HighWall 自动清洗 |
| `ddos_escalated` | 异常持续 300 秒仍未恢复 | 升级 NOC、网络或清洗团队，检查 CDN、上游容量和边缘限流 |
| `ddos_recovered` | L7 信号已恢复 | 退出自动 L7 shedding，先观察并保留证据，不要立即撤销所有人工处置 |
| `ddos_shed` | 持续过载后非探测请求被主动减载 | 返回 503 和 Retry-After，保护上游与本地预算；仍须由外部清洗承接带宽攻击 |

### 5 分钟响应清单

- **0–1 分钟**：确认告警时间、受影响域名和告警来源；先不要重启 HighWall，避免丢失现场和慢速槽位状态。
- **1–3 分钟**：检查 CDN/清洗中心状态、上游 5xx/超时、连接饱和度、TLS 握手失败和审计事件。
- **3–5 分钟**：按预案启用边缘限流或清洗，保留审计和指标，通知业务负责人。
- **5 分钟后仍为 `ddos_escalated`**：升级网络、运营商或清洗团队；HighWall 不能替代带宽清洗和上游扩容。

### Webhook 载荷示例

以下只是字段示例，不是固定值。默认不包含客户端 IP、原始路径、Cookie、Authorization 或请求体：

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

## 威胁防护快速启用

`highwall init` 和 `scripts/quickstart.ps1` 生成的配置默认关闭 `threat_detection`、`ddos_detection` 和 `alerting`，避免在未确认业务流量前自动限速或发告警。`config.example.json` 为了展示字段，把威胁检测和 DDoS 检测设为 `true`，并启用持续过载后的 L7 shedding，但仍将 `alerting.enabled` 设为 `false`；不能直接把它当成生产配置。

建议按以下顺序启用：

1. 先使用 `mode=monitor` 观察 `threat_suspected` / `threat_confirmed`，确认共享 NAT、监控探针和正常自动化没有被误判。
2. 确认 `per_actor_tarpit_slots`、`global_tarpit_slots` 和 `tarpit_hold_seconds` 不超过连接/线程预算，再切换为 `mode=tarpit`。
3. 把 `offender_path` 放在服务账户可写、其他账户不可读写的目录；Windows 可使用 `C:/ProgramData/HighWall/data/offenders.json`，不要放在公开静态目录或审计日志目录。
4. 设置 Webhook 并在同一服务环境中打开 `alerting.enabled=true`，然后观察 `alert_sent_total`、`alert_failed_total` 和 `alert_dropped_total`。

`monitor` 不会慢速或阻断请求，但达到 `confirmed` 后仍会写入 `offenders.json`，以便重启后继续关联风险；若当前阶段完全不想产生持久标记，请先不要启用 `threat_detection`，或把 `offender_path` 指向单独的临时目录。

`threat_detection.agent_mode` 默认 `score`：请求呈现明显的脚本/Agent 特征（自动化 UA、缺少浏览器头、无 Cookie、节奏规律、单路径聚焦或同路径参数扫描）时只加分。企业需要直接处置时，只改这一行：`block` 按来源 IP 封禁，`throttle` 按当前指纹/请求形状限流；该开关不依赖 `rate_limit.auto_ban_threshold`。`throttle` 不是 IP 级封禁，轮换 UA 或请求形状可能重新获得干净配额；需要强处置明显 Agent 时选 `block`。`agent_min_signals` 默认 3，`agent_score` 默认 30。

### 人工处置与自动封禁

默认配置以人工研判为主，不使用低阈值自动封禁：

- `policy.waf_mode=block` 只拒绝当前已命中的恶意请求，不会因为单次命中封禁来源 IP；
- `threat_detection.agent_mode=score` 只加分和审计；`highwall init` 生成的配置默认关闭 `threat_detection`；
- `rate_limit.auto_ban_threshold` 默认 `500`，即在 `auto_ban_window=60` 秒内累计 500 次协议或策略错误才自动拒绝来源，`auto_ban_seconds=300` 后自动恢复；正常业务、共享 NAT 和监控探针不应接近该阈值；
- 原生核心默认普通违规 `500/60` 秒、响应违规 `500/300` 秒，达到后才自动封来源。

怎么改、怎么做：

1. **保持人工处置**：默认无需改动。按审计和告警人工研判，需要阻断来源时使用宿主防火墙或上游 ACL/负载均衡策略；应用管理面提供查询和受保护的配置重载，但不提供封禁写接口。
2. **完全关闭错误累计自动封禁**：将 `rate_limit.auto_ban_threshold` 设为 `0`。这不会关闭 `agent_mode=block` 的定向封禁，也不会关闭 WAF 单请求拦截。
3. **调整阈值**：先观察 `auto_bans_total`、`parse_errors_total`、`waf_blocked_total` 和审计中的 `client_ip`，再按 NAT/出口规模修改 `auto_ban_threshold`、`auto_ban_window` 和 `auto_ban_seconds`；不要为了“更快封禁”把阈值降到个位数。
4. **启用自动处置**：只有确认误报率可接受后，才把 `threat_detection.agent_mode` 改为 `block` 或 `throttle`，并用 `highwall diff` 复核配置变化。

自动封禁状态只在内存中，重启会清空；需要持久封禁时使用主机防火墙或上游访问控制。

把以下关键字段合并到现有配置中（片段不能单独作为完整配置）：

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

`HIGHWALL_ALERT_TOKEN` 是可选 Bearer token，但生产环境建议使用；不要把 token 写进配置文件、README、命令行参数或审计日志。Webhook 默认只允许 HTTPS，并禁止重定向和 URL 内嵌凭证。

## 自定义蜜罐

蜜罐是显式配置的**精确路径诱饵**。请求只有在通过来源 ACL 和 Host 白名单后，才会按规范化路径匹配；默认命中由 HighWall 直接返回静态内容，不连接上游。为避免扫描器因普通 WAF/方法规则提前收到 403，蜜罐路径不套用普通 `allowed_methods`、Content-Type、Origin、只读和 WAF 约束。

```json
{
  "enabled": true,
  "ban_seconds": 0,
  "presets": ["common"]
}
```

需要把蜜罐移出主业务端口时，可用 `listeners` 增加独立端口。某个端口配置
`backend` 后，静态诱饵仍优先；未命中静态路径才转发到专用 HTTP 后端，失败时
只返回 502/504，绝不回落业务上游。高交互后端必须位于回环/私网，且不能是
业务上游、主代理、管理面、自身或其他蜜罐端口。隔离部署和完整仿真成本见
[`deploy/honeypot/README.md`](deploy/honeypot/README.md)。

安全约束：

- 只按规范化后的完整路径精确匹配，不做前缀或通配符匹配；查询串不参与匹配。
- `presets` 可直接启用内置组：`common`、`secrets`、`wordpress`、`spring`、`admin`、`devops`、`cloud`、`build`、`infra`、`observability` 或 `expanded`/`all`，也可列出单个模板名；显式 `routes` 会按路径覆盖预设。
- 响应体必须写在配置内且不超过 64 KiB；只允许安全自定义响应头，限制 `Content-Type`、`Content-Length`、`Set-Cookie`、`Server` 等托管头。
- 不反射 URL、Header 或请求体，不记录请求体、Header、Cookie、Authorization 或查询串；审计只记录方法、路径、来源、状态和规则 ID。
- `ban_seconds` 大于 0 时，第一次命中即封禁该来源；封禁状态只保存在内存中。共享 NAT 出口可能被连带封禁，可通过设为 `0` 关闭。
- `delay_ms` 最大 5000，用于低成本拖延，不是抗 DDoS 队列；它仍占用全局在途槽位。
- 禁止把蜜罐路径设置为真实业务端点，也不要放入任何真实凭证、私钥或可用于横向移动的信息。

详细说明见 [`docs/HONEYPOT.md`](docs/HONEYPOT.md)，模板清单与参考来源见 [`docs/HONEYPOT-TEMPLATES.md`](docs/HONEYPOT-TEMPLATES.md)。命中在审计中表现为 `honeypot_hit`，并产生 `honeypot_hits_total`、`honeypot_bans_total`、`honeypot_ban_rejections_total` 和 `honeypot_ban_entries` 指标。

## 它不解决什么

HighWall 是 L7 网关，不是“绝对高防”：

- **不做**流量清洗或抗大流量 DDoS；带宽、连接数和上游容量仍需网络层防护。
- **指纹不是身份**：HTTP/TLS 形状可被伪造或轮换；`/24` 或 `/64` 关联可能把共享出口的正常用户一起限速。标记只用于风险关联，不能作为认证、归因或司法证据。
- **自动减载不是流量清洗**：`ddos_shed` 只保护到达 HighWall 之后的 L7 进程和上游预算，不识别肉鸡来源，也无法挽救已经饱和的链路或主机；大流量仍必须由边缘容量、Anycast/CDN 或运营商清洗消化。
- **不能修复**上游应用自身的认证、授权、IDOR、默认口令、密钥泄漏或未修补漏洞。
- **不能保护**已经拿到同主机 root / 同名字空间 / 读进程内存 / 嗅探环回流量的攻击者。它必须和独立用户、命名空间、文件 ACL、网络隔离一起使用。
- **不能防勒索软件或擦除型攻击**。L7 网关无法阻止拥有主机写权限的进程删除文件；必须依赖低权限账户、受控文件夹、EDR、离线/不可变备份和恢复演练。
- **不能替代主机防火墙或网络分段**：客户端 CIDR ACL 只处理已经到达 HighWall 的 HTTP 请求，不处理 DNS 隧道、RPC、原始套接字或其他非 HTTP 流量。
- `read_only` 只按 HTTP 方法阻断 `POST`/`PUT`/`PATCH`/`DELETE`，无法识别通过 `GET` 触发副作用的错误业务设计。
- 完整性钉扎只覆盖配置中精确匹配的静态 `GET` 路径和状态码；查询串不参与匹配，也不会因为加了 query 就绕过校验。它不覆盖 HEAD、动态页面、响应头、WebSocket 或流式响应。
- 默认蜜罐只覆盖显式配置的精确路径，不能发现所有扫描；它可能被指纹识别，误触封禁会影响共享 NAT 来源。可选高交互后端是独立部署的可被攻陷资产，不是完整业务仿真，也不提供反制能力；网关本身不执行不可信内容。
- 熔断器会在上游连续故障时主动返回 503；它是故障隔离，不是 DDoS 清洗或容量保证。
- 持久标记可能因共享 NAT、代理池或刻意模仿正常浏览器而产生误报；默认先 `monitor`，并保护 `offenders.json` 不被未授权修改或删除。
- **不代理** WebSocket、HTTP/2、双向流式响应；检测到 Upgrade 会拒绝。响应会缓冲到 `max_response_bytes`。
- WAF 签名是启发式，不保证覆盖所有变体，可能误报；未知业务建议先 `detect` 观察再 `block`。
- 响应 DLP 也是启发式：只扫描 `response_scan_max_bytes` 限定的响应体前缀和响应头，媒体类型不构成免扫条件，会启发式尝试 UTF-8/Latin-1/UTF-16；`Set-Cookie` 被有意排除以避免登录 JWT 误报。未知编码、分片、二进制和业务自定义格式仍可能漏报。未知业务应先设 `response_scan_mode=detect`。
- 不给上游添加登录、MFA 或授权能力。上游自己的会话安全仍然重要。
- 不自动管理证书；TLS 证书和私钥需要由部署者提供并保护。

## L4Wall 子项目与复合部署

HighWall 仓库包含独立的 L4 子项目 [L4Wall](subprojects/l4wall/README.md)。它负责连接级准入、限速、超时、行为评分、封禁和审计；Python HighWall 继续负责 HTTP/1.1 的 WAF、DLP 和 L7 策略，原生 B+D-4 核心负责 H1/H2/H3。它们不合并进程，也不互相替代。

支持三种形态：

- `lite`：`客户端 -> L4Wall -> HighWall -> 上游`，适合单机、小规模和 Windows。
- `standard`：`客户端 -> HAProxy/Envoy -> HighWall -> 上游`，HAProxy 负责 TLS、HTTP/2、WebSocket 和真实 IP 清洗；L4Wall 作为连接级控制面。部署骨架见 [`deploy/standard/`](deploy/standard/README.md)。
- `native B+D-4`：TCP 走 `客户端 -> L4Wall -> PROXY v2 -> 原生 TLS/H1/H2 -> 上游`；UDP 走 `客户端 -> 原生 QUIC/H3 -> 上游`。H3 当前不经过 L4Wall，必须在网络层单独收紧 UDP 来源。

上线前必须读 [docs/STACK.md](docs/STACK.md)，重点确认：HighWall 和上游没有公网端口、L4Wall 管理面只回环、客户端转发头会被边缘删除并重写、直连 HighWall/上游在攻击者视角下不可达。L4Wall 已实现可选的 Redis 共享封禁读取端；自动发布端、Controller 和多节点 HA 仍在后续里程碑，不能把标准骨架当成完整控制面。

L4Wall `0.1.0` 已作为独立 Release 发布：[l4wall-v0.1.0](https://github.com/Fallen-leaves089/highwall/releases/tag/l4wall-v0.1.0)。该版本原样复用 `v0.11.0` 的历史构建，wheel、sdist 和 L4Wall 专用 `SHA256SUMS` 由该独立 Release 的 Assets 提供；`v0.11.0` 页仅保留兼容旧链接的副本。不随 `v0.12.0` 打包，也没有 GHCR 镜像、PyPI 包或其他下载渠道。当前 `main` 上后续加入的 PROXY v2 等 L4Wall 改动不在这个 `0.1.0` 包中，完整说明见 [L4Wall 发布说明](subprojects/l4wall/docs/RELEASE-NOTES.md)。

## L5/H2/H3 与原生 B+D-4

原生 B+D-4 数据面位于 [`subprojects/native-core`](subprojects/native-core/README.md)，当前源码版本 `0.13.0-dev0`（最近发布资产为 `0.12.0`）。它在同一 Rust 网关内完成 TLS/QUIC 终止和 H1/H2/H3 严格解析，支持 H1 WebSocket、H2/H3 gRPC、压缩/trailers、有界正文 WAF/DLP、精确 IP 封禁、TLS mTLS/CRL、QUIC Retry、默认禁 0-RTT/迁移和 QUIC 客户端网络 ACL。TCP 的 H1/H2 可由 L4Wall 发送标准 PROXY v2 后进入原生核心；UDP 的 H3 当前直达原生 QUIC，不经过 L4Wall，这是部署中必须显式理解的 TCP/UDP 分叉。

当前 H1/H2/H3 按 C3 声明，C4 尚未声明：标准 JA3/JA4、真实 WebSocket 端到端、QPACK 阻塞、流式背压饱和和部分 slow-flow 攻击仍属未覆盖项。精确 IP 封禁、Safe Ops 只读预演和独立 L5Wall `0.2.1` 也已落地；L5Wall 仍为 C1，提供 TLS 终止、会话策略、有界 H1 回环桥接、瞬时监听错误退避和有界优雅排空。Safe Ops 还没有执行器，R2/R3 保持默认拒绝。

能力是否成立以 C0-C4 等级和测试门槛为准，不能把协议透传当作完整检查。启用 HAProxy/Envoy 终止 TLS 时，必须明确它是否导致真实客户端 JA3/JA4 丢失。

L5 已按 L4Wall 的方式独立为 [`subprojects/l5wall`](subprojects/l5wall/README.md)，当前版本 `0.2.1`、覆盖等级 C1，拥有独立测试、配置检查、回环 `serve` 桥接、威胁模型和独立发布流；该版本修复了连接抖动触发监听器退出的问题，并为 `SIGTERM` 增加有界排空。`l5wall-v0.2.1` 已于 2026-11-03 单独发布，wheel/sdist、`SHA256SUMS` 与 GHCR 镜像见 [L5Wall 发布说明](subprojects/l5wall/docs/RELEASE-NOTES.md)，部署边界见 [部署文档](subprojects/l5wall/docs/DEPLOYMENT.md)。原生核心内另有一套共享策略目标的 L5/L7 实现，L5Wall 子项目继续独立演进，不被它替代。

DSH 子系统 AI Agent 已完成首轮独立验收：0 Critical、0 High、3 Medium、8 Low、3 信息项。r2/r3、r5 和 r6 定向复测随后完成；r5 的 8 个指定项中 7 项定向关闭（HWA-01/02/03/07/08/09/10），HWA-11 随后在 r6 窄范围独立复测中关闭，线路级 400 + 270、失败回退、上游零命中和审计不泄漏均通过；HWA-04/05/06 本轮未复测。运行进程映像仍无独立取证，H3/UDP 仍绕过 L4Wall，完整生产准入未完成。证据、逐项边界和残余风险见 [docs/DSH-R6-RESULTS-20261101.md](docs/DSH-R6-RESULTS-20261101.md)、[docs/DSH-R5-RESULTS-20261101.md](docs/DSH-R5-RESULTS-20261101.md) 与 [docs/DSH-REMEDIATION-20261101.md](docs/DSH-REMEDIATION-20261101.md)；完整验收范围见 [docs/DSH-SECURITY-ACCEPTANCE.md](docs/DSH-SECURITY-ACCEPTANCE.md)。r5/r6 可以支持人工发布评审，但不等于生产准入，DSH 对生产发布仍建议 no push；本次公开源码和脱敏测试记录已获单独授权。

## 架构

```text
client / browser
      |
      | HTTP/1.1 (可选 TLS)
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

管理面是独立的回环 HTTP listener，不能从外部网络访问。

## 快速开始

要求 Windows PowerShell 5.1 或更新版本、Python 3.10 或更新版本，不安装第三方依赖。

不想使用源码检出时，可从 [v0.12.0 Release](https://github.com/Fallen-leaves089/highwall/releases/tag/v0.12.0) 下载 wheel/sdist、原生二进制和 `SHA256SUMS`，校验后安装：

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

脚本会自动：

- 在 `.runtime\config.json` 生成回环监听、管理面关闭、WAF/DLP 阻断、在途背压、上游熔断和 `common` 蜜罐预设的配置；
- 校验配置并启动 HighWall；
- `-WithDemoUpstream` 时同时启动本地演示上游，并验证 Host 拒绝、正常转发、蜜罐命中与审计落盘；
- 写入 PID、日志、配置 SHA-256 和审计文件；重复执行不会重复启动。配置在启动后被改动时 `-Status` 返回异常并提示重启；这是实验脚本的保守行为，生产实例可用本文的 `/reload`。

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\quickstart.ps1 -Status
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\quickstart.ps1 -Stop
```

对真实上游部署时去掉 `-WithDemoUpstream`。已有配置会直接复用；如果命令行参数与配置不一致，脚本返回错误，不会假装修改成功。要修改已有配置，先停止实例并显式使用 `-Reconfigure`：脚本只合并命令行显式传入的参数，未指定的路由、TLS、限流、扫描模式等字段保持原值，旧配置会备份为 `config.json.bak.<时间戳>`。

也可以直接生成配置并核对实际生效值：

```powershell
python -m highwall init --upstream http://127.0.0.1:8080 --allowed-host app.internal --output config.json
python -m highwall check -c config.json
python -m highwall inspect -c config.json
```

`init` 默认拒绝覆盖已有文件；需要局部修改时可使用 `init --base config.json --output config.json --force --listen-port 18091`，未显式给出的字段会保留。`inspect` 会展开蜜罐预设，并输出生效后的监听、TLS、超时、上游熔断、ACL、WAF、响应扫描、安全头、限流、审计和管理面参数。

`config.example.json` 仍可作为完整字段参考。快速部署脚本只面向本地实验/验收，不创建 Windows 服务、计划任务或 ACL；生产托管按部署基线执行。

如果要启用管理面，修改配置中的：

```json
{
  "admin": { "enabled": true }
}
```

然后生成 token 并注入环境变量：

```powershell
$env:HIGHWALL_ADMIN_TOKEN = python -c "import secrets; print(secrets.token_urlsafe(32))"
python -m highwall serve -c .runtime\config.json
```

访问：

```powershell
curl.exe http://127.0.0.1:18091/healthz
curl.exe -H "Authorization: Bearer $env:HIGHWALL_ADMIN_TOKEN" http://127.0.0.1:18091/metrics
curl.exe -H "Authorization: Bearer $env:HIGHWALL_ADMIN_TOKEN" http://127.0.0.1:18091/offenders
curl.exe -H "Authorization: Bearer $env:HIGHWALL_ADMIN_TOKEN" "http://127.0.0.1:18091/audit/tail?lines=50"
```

管理 token 只在环境变量中读取；不要写进 `config.json`、命令行或审计日志。token 长度必须是 32–512 个可见非空格 ASCII 字符。

## 容器镜像

Docker 镜像和 Compose 是**可选的交付方式**，不是运行、测试或 DSH 验收的前置条件。当前可以直接使用 Rust/Python 原生可执行文件完成本地和隔离靶场验证；只有需要容器隔离、统一打包或多节点编排时才需要 Docker。Docker daemon 不可用不应阻塞原生链路，也不应通过恢复出厂设置来“修复”它。

版本标签会构建多架构镜像并发布到 GitHub Container Registry（GHCR）。镜像页见 [HighWall GHCR package](https://github.com/Fallen-leaves089/highwall/pkgs/container/highwall)，版本说明见 [v0.12.0 Release](https://github.com/Fallen-leaves089/highwall/releases/tag/v0.12.0)。`0.12.0` Alpha 预发布镜像随 tag 发布，并带有 cosign 签名和 GitHub provenance attestation；`0.11.0` 是最新稳定版，`latest` 不会由这个预发布自动移动；更早的 `0.9.0` 镜像没有这些证明，不能反向声称已签名。

```bash
docker pull ghcr.io/fallen-leaves089/highwall:0.12.0
```

镜像以 UID `10001` 非 root 运行，默认执行 `python -m highwall serve -c /etc/highwall/config.json`。镜像不内置配置，缺少配置时会直接拒绝启动，不会退化为放行。

先生成一个适合容器的配置。容器内必须监听 `0.0.0.0`，审计文件写到持久卷：

```bash
python -m highwall init \
  --upstream http://host.docker.internal:8080 \
  --listen-host 0.0.0.0 \
  --allowed-host app.internal \
  --audit-path /var/lib/highwall/audit.jsonl \
  --output config.json
```

`host.docker.internal` 适用于 Docker Desktop；Linux Docker 请改成容器可达的服务名或私网地址。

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

- 生产环境启用 TLS 时，把证书和私钥只读挂载到容器内，并在配置中使用容器内路径。
- 不要暴露管理面端口；管理面默认关闭，开启后也应只在受控网络内访问。
- `latest` 当前仍指向 `0.11.0`；`v0.12.0` 是 Alpha 预发布，不会自动移动 `latest`。生产部署应固定不可变版本号。
- `v0.10.0` 及之后发布的镜像可用以下命令验证构建来源和签名；验证时把版本号替换为实际部署的不可变 tag：

```bash
gh attestation verify oci://ghcr.io/fallen-leaves089/highwall:0.12.0 \
  --repo Fallen-leaves089/highwall

cosign verify ghcr.io/fallen-leaves089/highwall:0.12.0 \
  --certificate-identity-regexp '^https://github.com/Fallen-leaves089/highwall/.github/workflows/container.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

### 原生 B+D-4 镜像

上面的 Python 镜像只包含 Python H1 基线，不包含 Rust 原生核心或 vendored `h3`；不能把它称为完整 B+D-4 镜像。原生核心使用独立的 `Dockerfile.native` 构建，镜像以 UID `10001` 非 root 运行，入口是 `highwall-native-core`，不会自动启动 L4Wall：

```bash
docker build --file Dockerfile.native --tag highwall-native-core:dev .
docker run --rm highwall-native-core:dev --version
```

当前版本尚未发布 GHCR 原生镜像，也没有在本机完成 Docker 构建验证（Docker daemon 未运行）。Docker 只是可选打包层；没有 Docker 时仍可直接运行原生可执行文件。正式部署时，只读挂载配置、证书和私钥，并给审计目录单独的持久卷；挂载私钥的 UID 和权限必须满足 `tls.require_private_key_permissions`，否则原生核心会拒绝启动。H3/UDP 不经过 L4Wall，网络层还必须单独只放行授权 UDP 来源。

## 配置要点

- `mode`：`strict`（默认）或 `business_compatible`。兼容模式只为未显式配置的策略字段采用旧业务默认值：允许分号路径参数和尾随点/空格、WAF/响应扫描/完整性先 `detect`、威胁检测 `monitor`；显式配置优先，编码分隔符、Host/ACL、资源上限和 fail-closed 审计不自动放宽。详见 [ATP 业务兼容模式](docs/ATP-BUSINESS-COMPATIBILITY-MODE.md)。
- `policy.allowed_hosts`：精确 authority 白名单。`example.com`、`example.com:443`、`www.example.com` 是三个不同的值；Host 大小写会归一化，末尾点会去掉。
- `policy.allowed_path_prefixes`：按完整路径段匹配；建议生产环境收窄到实际业务前缀，不要长期使用 `/`。
- `policy.deny_path_prefixes`：先做路径归一化，再按前缀拒绝。默认覆盖 `.git`、`.env`、`server-status`、部分 actuator 端点。
- `policy.allow_path_parameters` / `allow_trailing_dot_or_space`：默认均为 `false`。只有旧业务确实依赖 `;jsessionid` 或尾随点/空格时才显式打开；兼容模式仅影响路由判据，WAF 仍扫描完整路径。
- `policy.waf_mode`：`detect` 只记录命中，`block` 直接拒绝。第一次接入未知业务建议用 `detect`。
- `policy.trusted_proxies`：只有 HighWall 确实在可信反向代理后面时才填写；不要填写 `0.0.0.0/0`。
- `policy.allowed_client_networks` / `denied_client_networks`：可选的 CIDR ACL，拒绝优先；空列表表示不按来源网段过滤。它是 L7 判据，不替代主机防火墙。
- `policy.allowed_origins`：可选的规范 Origin 白名单，例如 `https://app.example.com`。配置后，`POST`/`PUT`/`PATCH`/`DELETE` 必须带允许的 Origin，跨站写请求会被拒绝；为空时保持原来的非浏览器兼容行为。浏览器跨域写请求会先发 `OPTIONS` 预检，启用该白名单时要把 `OPTIONS` 加入 `allowed_methods`，并确认上游能响应预检。
- `policy.read_only`：全局只读开关；`routes[].read_only` 只对命中的最长路径前缀生效。它不识别 GET 副作用。
- `policy.routes`：按最长路径前缀选择；可设置 `methods`、`read_only`、`max_body_bytes`、`max_concurrent`、`rate`、`rate_burst` 和 `allowed_client_networks`。路由方法必须是全局 `allowed_methods` 的子集，空路由来源列表会被拒绝而不是静默放行；`rate` 是每客户端每秒令牌数，`rate_burst` 省略时取速率向上取整。
- `policy.honeypot`：默认关闭；启用后按规范化后的精确路径拦截诱饵，支持 34 个内置模板、自定义 `routes`、独立 `listeners`、静态状态码、Content-Type、Body、受限响应头、服务端标识、首击封禁和 0–5000 ms 拖延。静态命中不访问上游；独立端口可选 `backend` 转发到隔离高交互服务，失败不回落业务上游。蜜罐绕过普通方法/Content-Type/WAF/只读限制，但 Host、客户端 ACL 和资源上限仍然优先。
- `policy.response_integrity_mode` / `integrity_pins`：对规范化后的 `GET` 路由路径（大小写不敏感）校验 `status` 和响应体 SHA-256；支持 `off`、`detect`、`block`。钉扎值必须随受控发布流程更新。
- `upstream.circuit_breaker`：`failure_threshold`、`window`、`open_seconds` 和 `half_open_max_requests` 控制上游故障隔离；只把超时、连接/协议失败和 5xx 计为失败，4xx 视为上游可达。
- `server.max_inflight_requests`：全局在途请求上限，`0` 表示关闭；应小于 `max_connections` 才能形成独立背压。
- `server.shutdown_timeout`：收到 `SIGINT`/`SIGTERM`/`SIGBREAK` 后等待在途请求完成的秒数，默认 30；`0` 表示不等待并立即关闭剩余连接。
- `policy.allowed_body_content_types`：没有 Content-Type 或媒体类型不在列表中的请求体一律拒绝。
- `policy.response_scan_mode` / `response_scan_max_bytes` / `response_scan_headers`：上游响应的秘密/调试信息扫描，分别支持 `off`、`detect`、`block`；只扫描有界前缀，默认 1 MiB。媒体类型不再作为免扫条件，并尝试 UTF-8/Latin-1/UTF-16 解码；响应头默认参与扫描，`Set-Cookie` 固定排除。
- `server.max_connections_per_ip`：单个来源 IP 的并发连接上限；`0` 关闭限制，可信代理来源不计入。它不能替代总连接上限。
- `policy.routes[].max_concurrent`：路由级在途请求上限，`0` 表示关闭，不能超过 `server.max_connections`；超限返回 503 和 `Retry-After`。
- `rate_limit.auto_ban_threshold` / `auto_ban_window` / `auto_ban_seconds`：在时间窗内累计协议或策略错误后临时拒绝该来源；默认 `500/60` 秒，封禁 `300` 秒。`threshold=0` 关闭这条“错误累计”自动封禁路径，但不关闭 `threat_detection.agent_mode=block` 的定向封禁。封禁状态只在内存中，重启即清空。
- `threat_detection`：多信号攻击者指纹、两阶段确认、慢速槽位和持久标记。`enabled` 默认关闭；建议先 `mode=monitor`，再切 `tarpit`。`agent_mode` 默认 `score`（只加分），可改为 `block` 或 `throttle` 来直接处置明显自动化：`block` 封来源 IP，`throttle` 只限制当前指纹，换请求形状可能绕过限速。`containment_seconds=300` 是疑似窗口，`confirmed_containment_seconds=900` 是确认后的持续慢速窗口；`offender_path` 必须是受保护的可写路径。
- `ddos_detection`：L7 请求速率、拒绝比例、连接饱和度、TLS 失败和上游错误的多信号聚合；`escalation_seconds=300` 表示持续 5 分钟才升级告警，`shed_when_triggered` / `shed_after_seconds` 控制何时自动减载，`probe_interval_seconds` 限制恢复探测频率，`shed_retry_after_seconds` 控制 503 建议重试时间，`recovery_seconds` 控制退出减载。它不会清洗带宽型 DDoS。
- `alerting`：异步 Webhook 告警。`enabled=true` 时 `HIGHWALL_ALERT_WEBHOOK` 必须存在且默认为 HTTPS；可选 `HIGHWALL_ALERT_TOKEN`。`include_client_ip` 默认 `false`，`allow_http` 默认 `false`。队列满会丢弃并增加 `alert_dropped_total`，不会阻塞请求。
- `upstream.total_timeout`：整个上游交换（连接、响应头、响应体）的绝对上限；`read_timeout` 是单次读取上限。
- `server.tls`：只做服务端 TLS，不替代上游 TLS 校验；证书和私钥路径按配置文件所在目录解析。握手在工作线程内执行并受 `handshake_timeout` 约束，慢握手不会阻塞新的 accept；TLS 启用且未配置 HSTS 时会自动添加一年期 HSTS。替换证书文件或路径后可通过 `POST /reload` 让新握手使用新证书。
- `audit.path`：相对路径按配置文件目录解析；日志目录必须由服务账户和运维账户保护。`audit.path_mode` 支持 `redact`（默认）、`hash` 和 `exact`；默认模式会清洗/解码路径并脱敏敏感键、后续值和明显高熵段。`audit.on_write_failure` 默认 `fail_closed`：运行期写失败后，从下一次请求起返回 503；设为 `continue` 则只计数并继续。启动时路径不可写会直接拒绝启动。
- `admin.enabled`：默认关闭；打开后强制回环监听和 token。管理面提供 `/healthz`、`/metrics`、`/offenders`、`/audit/tail` 和受保护的 `POST /reload`。

完整示例见 [`config.example.json`](config.example.json)。蜜罐配置见 [`docs/HONEYPOT.md`](docs/HONEYPOT.md)，威胁边界见 [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md)，部署基线见 [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md)，漏洞报告方式见 [`SECURITY.md`](SECURITY.md)。

## 配置变更检查

`highwall check --strict` 在普通校验之外检查高危配置开关：只有 `high` 级告警会让退出码变为 `4`，`medium` 级仍只打印 warning。建议在企业 CI 中启用，避免以下组合悄悄进入生产：`trusted_proxies` 非空、打开分号路径参数/尾随点空格、关闭编码分隔符或重复头拒绝、关闭 WAF、配置了完整性钉扎却关闭强制检查、审计写入失败改为 `continue`。

`highwall check` 只回答“候选配置能否启动”；`highwall diff` 比较两份配置解析、默认值展开和路径规范化后的**实际生效值**，并回答“切换后哪些字段会变、需要重启还是可热加载、是否削弱了现有安全控制”。比较不含管理 token、Webhook token 等秘密值，只保留环境变量名。

```powershell
python -m highwall diff -c config.json --candidate config.next.json
python -m highwall diff -c config.json --candidate config.next.json --json
```

候选配置会经过完整加载和 TLS/管理 token 检查；无效配置返回 `2`，不会进入比较。排序差异（例如 Host、方法、CIDR 白名单顺序）不会产生虚假变更。

| 退出码 | 含义 | 建议动作 |
|---|---|---|
| `0` | 没有生效值变化 | 可继续其他验收 |
| `1` | 只有可热加载变化，且未检测到安全降级 | 评审 `security_review` 后通过 `SIGHUP` 或 `POST /reload` 应用 |
| `2` | 配置无效或命令行错误 | 修复配置，不启动、不重载 |
| `3` | 存在必须重启的字段；未检测到阻断性安全降级 | 安排滚动重启并复核变更 |
| `4` | 检测到安全降级 | 默认阻止晋级；确认是受控变更后再调整策略 |

安全降级包括关闭 WAF/DLP/限流/只读、关闭 TLS 或降低最低 TLS 版本、扩大 Host/方法/路径/CIDR/Origin 白名单、移除安全头或完整性钉扎、弱化威胁遏制模式，以及放宽路由方法、来源、请求体、并发或限速限制。上游目标、管理面启用、TLS 证书/私钥路径和审计路径变化会进入非阻断的 `security_review`，仍需人工确认。`diff` 是变更审阅工具，不是“配置已无漏洞”的证明。

## Safe Ops 只读预演

`highwall ops preview` 读取一份类型化 JSON 计划，只做策略判断和目标规范化，不执行任何操作。R0 只读动作允许通过；R1 必须显式 `dry_run`；R2 可回滚破坏性动作默认拒绝；R3 删除、格式化、改防火墙、删证书/备份和原始 shell 默认拒绝，并要求离线 break-glass 与双人批准。当前版本没有执行器，所以“通过预演”也不等于已执行。

```json
{
  "action": "dry_run_config",
  "targets": ["D:\\HighWall\\config.next.json"],
  "environment": "production",
  "dry_run": true
}
```

```powershell
python -m highwall ops preview --plan plan.json --allow-root D:\HighWall --json
```

允许返回 `0`，拒绝返回 `4`，计划格式错误返回 `2`。路径必须是绝对路径、位于显式 `--allow-root` 内，并拒绝通配符、环境变量、父目录穿越、UNC/设备路径、符号链接和 Windows reparse point。预演不能消除执行时的 TOCTOU；将来执行器必须在变更前重新校验路径、目标 ID 和计划哈希。

## 协议覆盖清单

`highwall capabilities --json` 描述 **Python H1 基线**：当前 `http1` 为 C3；`tls` 为 C1；`http2`、`http3`、`websocket`、`grpc` 为 C0。它不代表原生 B+D-4 核心；原生 H1/H2/H3 当前按 C3 声明，L5Wall 子项目 0.2.1 也仍只声明 C1。C0/C1 不等于完整防护，无法在清单中声明的能力按未支持处理。

## 配置热加载与优雅停机

HighWall 支持原子配置重载和排空停机。重载会先完整加载、校验新配置，并构建新的运行时和 TLS 上下文；任一步失败都会保留旧配置和旧连接，进程继续服务。

上线前先运行 `highwall diff`：退出码 `4` 应先按安全降级处理；退出码 `3` 表示本次变更不能只靠热加载，需要滚动重启。

- POSIX 使用 `SIGHUP`；Windows 使用管理面 `POST /reload`（管理面需启用并携带 Bearer token）。
- 可热更新策略、路由、上游、限流、审计、告警、威胁/DDOS 检测、管理 token、TLS 证书内容和路径、超时等。
- 不能热改监听地址/端口、`max_connections`、`max_inflight_requests`、TLS 启用状态和管理面监听；这些变更返回 `rejected` 并提示重启。
- 未变化的限速桶、自动封禁、蜜罐封禁、攻击者标记、熔断器和指标会复用；配置变化的部分重建。旧运行时在在途请求结束后释放。
- `server.shutdown_timeout` 控制停机排空等待，默认 30 秒；超时会关闭剩余连接。排空期间新连接返回 503（TLS 连接直接关闭）。
- 证书轮换：替换证书/私钥文件或修改路径后触发重载，新握手使用新证书；已建立连接保持旧上下文直到结束。

```powershell
curl.exe -X POST -H "Authorization: Bearer $env:HIGHWALL_ADMIN_TOKEN" http://127.0.0.1:18091/reload
```

## 常见问题与排查

**没有收到 Webhook 告警。** 先确认配置文件里 `alerting.enabled=true`，并确认 `HIGHWALL_ALERT_WEBHOOK` 存在于启动 HighWall 的同一个进程环境中；只设置 shell 变量但配置关闭不会发送。再检查接收端是否返回 2xx，以及 `alert_failed_total` / `alert_dropped_total` 是否增长。管理面只用于查看状态，不要暴露到公网。

**没有生成攻击者标记。** 只有 `confirmed` 会写入 `offenders.json`；`suspected` 只做限速或告警。检查请求是否达到 `score_threshold`、`confirm_score` 或 `confirm_after_seconds`，并确认 `offender_path` 对服务账户可写。标记是风险关联，不是认证或永久封禁。

**正常用户被限速。** 行为检测和告警会保留来源 `/24`、`/64` 关联，但持久封禁键使用精确客户端地址与稳定形状，不会因为邻居被确认而自动封禁整个前缀。共享 NAT、代理池和监控探针仍可能各自触发限速；先在 `monitor` 模式观察，再调整阈值和槽位。本地回环压测默认所有客户端都是 `127.0.0.1`，如果开启自动封禁或 `agent_mode=block`，压测流量和正常请求会共享同一个封禁桶；应让测试客户端绑定 `127.0.0.2` 等独立来源，或先关闭该处置路径，再比较正常请求。

**HighWall 能自动处理哪一层 DDoS。** 它能对已经到达代理的持续 L7 过载执行告警和自动减载，避免进程与上游被继续耗尽；它不能吸收带宽型 L3/L4 DDoS、伪造源 SYN flood 或运营商侧拥塞，这些仍必须在 CDN、运营商或清洗中心完成。主机或链路饱和时 HighWall 可能先失联，因此外部心跳监控和上游清洗接入仍是必需的。

## 部署原则

1. 先只绑定回环做验收，再绑定业务网卡；不要直接暴露到公网。
2. 使用专用低权限账户运行，配置、审计、证书目录与运行账户分离 ACL。
3. 不要从 WSL 可写目录、共享开发工作区或任何攻击机可写目录启动生产实例。
4. 上游放在回环或私有网段，并用主机防火墙限制“网关 -> 上游”和“运维 -> 管理面”。
5. 生产环境启用 TLS，私钥权限只给服务账户；不要使用自签名证书对外。
6. 保留现有网络隔离和用户/命名空间分离。HighWall 不能替代操作系统边界。
7. 先运行 `highwall check`、`highwall inspect`；配置晋级前再运行 `highwall diff`。配置错误时进程应拒绝启动，而不是降级放行。
8. 把审计日志持续外送或写入不可变存储；本机可写日志无法抵抗同权限攻击者。定期做离线恢复演练。
9. 对高风险写接口优先做路由级只读、方法子集和来源限制；不要让 `GET` 承担删除、转账或改配置等副作用。
10. 指纹/标记先以 `monitor` 观察，确认共享 NAT 和正常自动化流量没有误伤后再启用 `tarpit`；持久标记文件和审计文件使用同一级别的 ACL 保护。
11. DDoS 告警接入外部 NOC，并配置独立于 HighWall 主机的主动心跳；L3/L4 清洗、运营商联动和上游扩容属于本产品之外的能力。

## 测试与冒烟

```powershell
Set-Location <HighWall checkout>
python -m pip install -e ".[dev]"
python -m ruff check highwall scripts tests
python -m mypy
python -m coverage run --branch -m unittest discover -s tests -v
python -m coverage report
```

测试只使用临时目录和临时回环端口，不会修改防火墙、端口转发或外部服务。`coverage report` 从 `pyproject.toml` 读取 80% 的行/分支覆盖率门槛；低于门槛时返回非零。

只验证威胁检测、攻击者标记、慢速槽位、DDoS 状态机和 Webhook 队列：

```powershell
python -m unittest tests.test_threat -v
```

发布前建议再跑配置和语法检查：

```powershell
python -m compileall -q highwall scripts tests
python -m highwall check -c config.example.json
python -m highwall check -c config.example.json --strict
python -m highwall diff -c config.example.json --candidate config.example.json
```

解析器模糊测试使用确定性种子，只把 `HighWallError` 视为预期拒绝；其他异常、超时或崩溃会导致非零退出：

```powershell
python -m scripts.fuzz_parser --iterations 20000 --seed 20261028
```

fuzz 用于发现解析边界上的未处理异常和性能退化，不是形式化证明，也不替代代码审计。

本地性能基线使用临时回环上游和临时端口，不需要外部服务：

```powershell
python -m scripts.benchmark_proxy
python -m scripts.benchmark_proxy --json
```

脚本分别测量直连上游、经 HighWall 的允许请求和 WAF 拦截请求，输出 p50/p95/p99 与吞吐。数字会受当前机器负载、审计落盘、DLP/WAF 规则和 Python 版本影响，只能作为同机回归基线，不是容量 SLA 或采购承诺。

当前测试套件覆盖严格解析、路径参数/尾随点绕过、大小写路由绕过、请求编码、WAF 绕过矩阵、DLP（二进制/UTF-16/响应头/Set-Cookie 误报）、路由限速、HSTS、审计脱敏、路由策略、只读、响应钉扎、熔断状态机、在途/路由并发背压、自定义蜜罐、首击封禁、精确 IP 封禁键与 `/24` 关联隔离、攻击者指纹/标记/慢速槽位、DDoS 状态机、告警去重与队列背压、管理面、Safe Ops 只读预演与路径拒绝、协议覆盖清单、配置生成/覆盖规则、配置 diff 的重启/安全降级分类与宿主审计脚本。Windows 集成测试会真实启动回环网关，验证 TLS 指纹关联、确认后慢速响应、上游零转发、审计落盘、漂移检测、重配备份和停止流程；不修改防火墙、端口转发或外部服务。

L5Wall 子项目另有独立的真实回环 TLS 握手测试、SNI/ALPN/mTLS/最低版本策略测试和配置拒绝测试：

```powershell
cd subprojects/l5wall
python -m unittest discover -s tests -v
```

原生核心使用 Rust 工具链独立验证。`cargo test --all-targets --locked` 当前 148 项通过，覆盖真实 TCP/TLS/QUIC/H1/H2/H3 监听器、PROXY v2、Retry、未知 ALPN、0-RTT、连接迁移、WAF/DLP、gRPC/trailers、资源预算和 TCP 重连风暴：

```powershell
cd subprojects/native-core
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --all-targets --locked
cargo build --release --locked
```

真实 L4Wall 到原生核心的串联测试默认跳过，构建出 release 二进制后显式开启：

```powershell
$env:HIGHWALL_RUN_NATIVE_CHAIN='1'
python -m unittest tests.test_native_chain -v
```

没有 Rust 工具链时，可从 Release 下载并校验 `highwall-native-core-*` 预编译二进制，然后把 `HIGHWALL_NATIVE_CORE_BIN` 指向它，运行同一条串联测试；这可以验证 L4Wall→原生 H1 的真实进程链，但不能替代 H2/H3/gRPC 的 Rust 源码测试，后者仍需 `cargo test` 或 CI 完成。分支上的原生改动必须重新构建二进制，不能把旧 Release 资产当作新代码的验证结果。

跨层回环攻防验收位于 `tests/test_attack_defense.py`：真实 TCP 串联 L4Wall、HighWall 和模拟上游，覆盖 L4 封禁/限速/超时、共享封禁故障隔离、L7 Host/走私/穿越/WAF/DLP/CSRF/XFF，以及直连 HighWall/上游的绕过边界。完整矩阵、实测结果和未验证项见 [docs/ATTACK_TESTING.md](docs/ATTACK_TESTING.md)。

GitHub Actions 在 Ubuntu/Windows 和 Python 3.10–3.15 上执行 Ruff、mypy、覆盖率与完整测试；CodeQL 每周和每次 PR 扫描；Dependabot 每周检查 Actions、Python 开发依赖和 Docker 基础镜像。所有第三方 Actions 固定到提交 SHA，发布镜像附带 SBOM、provenance、cosign 签名和 GitHub attestation。tag 保护、环境审批和供应链门禁见 [发布治理](docs/RELEASE-GOVERNANCE.md)。

## 开源许可

HighWall 以 [Apache License 2.0](LICENSE) 开源发布，版权与归属信息见 [NOTICE](NOTICE)。原生核心静态链接的 Rust 依赖、完整许可证文本和 vendored 补丁来源见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。你可以在许可证允许的范围内使用、修改、分发和商业部署；许可证包含明确的专利授权与专利反制条款，软件按现状提供，不附带任何担保。

HighWall 不是“装上就安全”的魔法墙。它提供的是一组能被审计、能被测试、默认拒绝的 L7 不变量，真正的安全仍然来自纵深防御。
