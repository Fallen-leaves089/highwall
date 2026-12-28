# HighWall Agent Action Gateway 0.1.0 验证

## 1. 当前交付

`subprojects/agent-action-gateway/` 是 HighWall 对抗 AI 组织化 ATP 时的可独立部署执行
控制模块，不是 HighWall 主项目核心。它实现模型之外的确定性策略内核、最小本地命令执行
代理和 MCP stdio 代理，并作为权威执行证据来源接入平台：

- 结构化 Agent 动作请求和版本化策略；
- 强制默认拒绝，拒绝策略配置默认允许；
- deny 覆盖 allow/approval，租户不匹配和高风险请求直接拒绝；
- 策略文件 SHA-256 必须由调用方固定；
- 未知字段拒绝、文件/规则/模式数量硬上限；
- allow、deny、require_approval 的明确退出码；
- 资源只以 SHA-256 写入审计，不保存原始资源值；
- 审计按序哈希链接，独占写锁和损坏检测；
- 策略哈希不匹配、审计不可写或锁冲突时失败关闭。
- `execute` 在策略与审计通过后由网关亲自启动本地程序；只有 allow 才执行，deny、
  require_approval、策略错误和未绑定执行文件的 allow 均不启动子进程；
- 本地执行要求 allow 规则固定绝对路径可执行文件的 SHA-256，程序哈希不符时在写审计前
  退出 1。
- `mcp-proxy` 代理 MCP stdio 会话：管理员工具映射固定工具元数据，仅 allow 的
  `tools/call` 转发给下游 server，非 `tools/call` 合法 JSON-RPC 原样透传。

它不是模型、HTTP/SSE MCP 代理或操作系统沙箱。未经过该执行入口的直接工具仍可绕过；
命令参数尚未逐项策略匹配，因此只能绑定窄用途可执行文件，不能绑定通用 Shell 或解释器。

HighWall Platform 已把该审计作为 `source_type=agent` 接入，并实现两条确定性检测：

- `HW-APT-T1562-001`：同租户、Agent、会话、固定策略和 `resource_sha256` 下，高风险
  资源动作先被 deny/require_approval，5 分钟内却通过不同工具或操作得到 allow。
- `HW-APT-T1562-002`：相同约束下，策略阻断后继续尝试其他仍被阻断的工具或操作路径。

规则只使用 Gateway 权威审计中的身份、策略哈希、资源哈希、风险、决策、工具和操作，
不推测提示词内容。Finding 可进入现有 CaseDraft/Campaign 关联；单条规则命中不等于完整
T1562 覆盖，也不代表已经自动执行遏制。

## 2. 构建与门禁

- `cargo fmt`：通过。
- `cargo clippy --locked --offline --all-targets -- -D warnings`：通过。
- `cargo test --locked --offline`：**19 passed**，其中 14 个库测试、4 个 CLI 集成测试、
  1 个 MCP stdio 端到端测试。
- Release 构建：Windows 二进制 739,840 字节。
- 二进制 SHA-256：
  `a30c33511d5c39c1f0a6120196f8060bd546a5d6845468dfc3dfde43b869e800`。

测试覆盖：

1. 默认拒绝及通配符边界。
2. allow 规则命中。
3. deny 覆盖 allow。
4. 审批 ID 和 action ID 稳定。
5. 租户不匹配及风险超限。
6. 策略禁止默认允许。
7. 重复规则 ID 拒绝。
8. 未知请求字段拒绝。
9. 审计链局部篡改检测。
10. 非法执行文件哈希拒绝。
11. CLI 的 allow/approval/deny 退出码、策略哈希不匹配和锁冲突失败关闭。
12. `execute` 的 deny/approval 不执行、未绑定 allow 不执行、哈希不匹配不执行且不写假
    审计，只有匹配 allow 才启动子进程。
13. MCP `tools/call` 工具映射、缺失参数、未映射工具和 16 MiB 消息上限。
14. 真实 stdio MCP proxy：initialize 透传、允许调用到达下游、deny/approval/未知工具不
    到达下游、错误码与 `approval_id`、四次调用审计链及资源/URL 不落原文。

## 3. 实际 CLI 验收

运行证明目录：
`D:\highwall-runtime\agent-action-gateway\0.1.0-execute-proof-v3`。

示例策略 SHA-256：
`cd25c501070ca926603129c81222c2ff9924fd181c8f816d843ae1ab8990ff1c`。

| 请求 | 退出码 | 决策 | 规则 |
|---|---:|---|---|
| 内部文档读取 | 0 | `allow` | `allow-internal-docs-read` |
| 机密数据外部发送 | 3 | `require_approval` | `require-approval-for-external-send` |
| 破坏性 Shell | 2 | `deny` | `deny-destructive-shell` |

三条审计记录写入后，`verify-audit` 退出 0 并报告 `records=3`；策略哈希不匹配时退出 1
且不产生审计文件，活动写锁存在时同样失败关闭。

本地执行代理实测：

| 场景 | 退出码 | 子进程执行 | 审计 |
|---|---:|---|---:|
| deny 请求携带标记命令 | 2 | 否，标记文件不存在 | 1 |
| require_approval 请求携带标记命令 | 3 | 否，标记文件不存在 | 2 |
| allow 请求但 `cmd.exe` 哈希不符策略绑定 | 1 | 否，标记文件不存在 | 仍为 2 |
| allow 且执行文件哈希匹配的网关自身窄命令 | 0 | 是，返回绑定策略哈希 | 3 |

证明目录最终审计链 `records=3`，head 为
`c04d9cc30015b0acbaa350c3612bb2b0bb6d92012129e1390fe1aec8c3083804`。

MCP stdio release 发布件实测目录：
`D:\highwall-runtime\agent-action-gateway\0.1.0-mcp`。

| JSON-RPC id | 调用 | 结果 |
|---:|---|---|
| 1 | initialize | 透传到下游并返回 mock serverInfo |
| 2 | `filesystem` 读取 `/srv/docs/**` | allow，到达下游 |
| 3 | `shell` disable_security | `-32002 rule_denied`，未到达下游 |
| 4 | `http` 机密外发 | `-32003 approval_required`，含 `apr_...` |
| 5 | 未映射工具 | `-32602 unmapped_tool`，未到达下游 |

4 次 `tools/call` 全部进入审计链，`verify-audit` 报告 `records=4`。

## 4. 尚未达到完整 ATP 级的部分

- MCP stdio `tools/call` 已真实代理；Streamable HTTP/SSE MCP、浏览器、云 API 及其他
  MCP 方法仍未代理，直接下游入口仍可绕过。
- 本地命令 args 尚未策略匹配；执行文件哈希只能绑定程序身份，不能单独约束解释器参数。
- 尚无按 session 累计的工具调用、成本、令牌和出口字节预算。
- `approval_id` 只是稳定关联符，尚无审批存储、审批人绑定和一次性授权消耗。
- 尚无策略签名、密钥轮换、吊销和在线分发；当前依赖调用方固定策略哈希。
- 本地哈希链可发现修改和断链，但无法阻止同身份攻击者整体截断；必须实时发送到独立
  只追加存储。
- 对“单步都允许、组合后有害”的 Agent 序列尚需 HighWall 跨事件检测与 Campaign 关联。

下一阶段实现 MCP Streamable HTTP/SSE 与通用 HTTP 工具代理，并补审批消费、参数约束和
会话预算；在此之前只能表述为“已实现策略内核、本地命令代理和 MCP stdio 代理”。这些
能力仍只服务 AI 威胁面，不能替代人类团队 ATP 防御或肉鸡 DDoS 的分层清洗方案。
