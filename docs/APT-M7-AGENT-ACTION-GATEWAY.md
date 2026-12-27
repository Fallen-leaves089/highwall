# HighWall Agent Action Gateway 0.1.0 验证

## 1. 当前交付

`subprojects/agent-action-gateway/` 是独立可拆分的 Rust 项目，实现模型之外的确定性
策略内核：

- 结构化 Agent 动作请求和版本化策略；
- 强制默认拒绝，拒绝策略配置默认允许；
- deny 覆盖 allow/approval，租户不匹配和高风险请求直接拒绝；
- 策略文件 SHA-256 必须由调用方固定；
- 未知字段拒绝、文件/规则/模式数量硬上限；
- allow、deny、require_approval 的明确退出码；
- 资源只以 SHA-256 写入审计，不保存原始资源值；
- 审计按序哈希链接，独占写锁和损坏检测；
- 策略哈希不匹配、审计不可写或锁冲突时失败关闭。

它不是模型、HTTP 代理或操作系统沙箱。工具代理必须在真实调用前执行该内核，并且只在
退出码 0 时继续；退出码 3 必须进入独立审批，退出码 1/2 必须阻止执行。

## 2. 构建与门禁

- `cargo fmt`：通过。
- `cargo clippy --locked --offline --all-targets -- -D warnings`：通过。
- `cargo test --locked --offline`：**13 passed**，其中 10 个库测试、3 个 CLI 集成测试。
- Release 构建：Windows 二进制 502,272 字节。
- 二进制 SHA-256：
  `be2356e82a3638a4e1e984360a1560e21b617ceff5b2265aa94c2cbcbe714749`。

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
10. CLI 的 allow/approval/deny 退出码、策略哈希不匹配和锁冲突失败关闭。

## 3. 实际 CLI 验收

运行目录：`D:\highwall-runtime\agent-action-gateway\0.1.0`。

示例策略 SHA-256：
`cd25c501070ca926603129c81222c2ff9924fd181c8f816d843ae1ab8990ff1c`。

| 请求 | 退出码 | 决策 | 规则 |
|---|---:|---|---|
| 内部文档读取 | 0 | `allow` | `allow-internal-docs-read` |
| 机密数据外部发送 | 3 | `require_approval` | `require-approval-for-external-send` |
| 破坏性 Shell | 2 | `deny` | `deny-destructive-shell` |

三条审计记录写入后，`verify-audit` 退出 0 并报告 `records=3`；策略哈希不匹配时退出 1
且不产生审计文件，活动写锁存在时同样失败关闭。

## 4. 尚未达到完整 ATP 级的部分

- 尚无 MCP、HTTP、Shell、浏览器或云 API 的真实拦截适配器；未经过它的工具调用仍可绕过。
- 尚无按 session 累计的工具调用、成本、令牌和出口字节预算。
- `approval_id` 只是稳定关联符，尚无审批存储、审批人绑定和一次性授权消耗。
- 尚无策略签名、密钥轮换、吊销和在线分发；当前依赖调用方固定策略哈希。
- 本地哈希链可发现修改和断链，但无法阻止同身份攻击者整体截断；必须实时发送到独立
  只追加存储。
- 对“单步都允许、组合后有害”的 Agent 序列尚需 HighWall 跨事件检测与 Campaign 关联。

下一阶段必须先实现一个真实工具代理（优先 MCP/本地工具 broker）强制调用该内核，并补
审批消费和会话预算；在此之前只能表述为“已实现可执行的策略与审计内核”。
