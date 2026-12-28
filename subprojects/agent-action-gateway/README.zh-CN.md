# HighWall Agent Action Gateway

本目录是可独立公开的 Agent 工具调用确定性策略内核和本地命令执行代理。工具执行前先提交
结构化动作请求，程序返回：

- 退出码 `0`：允许执行；
- 退出码 `2`：拒绝；
- 退出码 `3`：必须人工审批；
- 退出码 `1`：输入、策略哈希、审计或运行错误。

只有退出码 `0` 才能继续执行工具。策略校验失败、审计锁冲突、哈希不匹配或审计不可写时，
调用方必须终止动作，不能把错误当成放行。

`execute` 命令在判定和审计完成后，只有 `allow` 才由网关启动本地程序；匹配的 allow 规则
必须固定可执行文件 SHA-256，程序路径必须是绝对路径。拒绝、待审批、错误规则或未绑定执行
文件的 allow 都不会启动子进程。

`mcp-proxy` 已提供 MCP stdio 代理：只拦截 `tools/call`，由管理员维护的工具映射生成
ActionRequest，只有 allow 才转发给下游 MCP server，其他合法 JSON-RPC 消息原样透传。
0.1.0 仍不是 HTTP 代理或操作系统沙箱；直接可调用的工具入口仍可绕过。

## 安全不变量

- 默认动作必须是 `deny`，允许默认放行的策略会被拒绝。
- 任意匹配的拒绝规则覆盖允许和审批规则。
- 租户不匹配、风险高于策略上限时直接拒绝。
- 调用方必须固定并校验策略文件 SHA-256。
- 请求和策略拒绝未知字段。
- 审计只记录资源哈希，不保存原始资源值。
- 审计记录按顺序哈希链接，并使用独占写锁；审计失败时进程返回 1。
- 本地执行要求 allow 规则绑定匹配的绝对程序 `executable_sha256`。

## 构建与测试

```powershell
cargo test --locked
cargo build --release --locked
```

示例策略见 `config/policy.example.json`，允许、审批、拒绝样例位于 `examples/`。
策略语法见 [docs/POLICY-LANGUAGE.md](docs/POLICY-LANGUAGE.md)，威胁边界见
[docs/THREAT-MODEL.md](docs/THREAT-MODEL.md)，部署要求见
[docs/DEPLOYMENT-HARDENING.md](docs/DEPLOYMENT-HARDENING.md)。

## 当前未完成

- MCP stdio `tools/call` 已代理；Streamable HTTP/SSE MCP、其他 MCP 方法及云 API 尚未代理。
- 本地命令参数尚未逐项策略匹配；只能绑定参数不会绕过审查操作的窄用途可执行文件，禁止
  把通用 Shell 或脚本解释器绑定为宽泛 allow。
- 审批 ID 可稳定生成，但审批存储和审批人身份绑定仍需实现。
- 哈希链可发现局部改写，无法阻止写权限持有者整体截断，必须及时发送到独立存储。
- 会话累计预算、出口字节和成本配额需要外层有状态网关。
- 策略签名与密钥分发不在本 MVP 内，当前以固定 SHA-256 作为强制门禁。
