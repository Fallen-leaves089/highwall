# ATP 业务兼容模式

## 1. 目标

`business_compatible` 是 HighWall Edge 的显式运行模式，用于 ATP 向已有业务部署时，
保持旧应用依赖的路径和观测行为。它不是一个无提示的“关闭安全”开关：

- 默认模式仍是 `strict`；
- 兼容模式只在配置字段未显式给出时采用旧业务默认值；
- 显式配置始终优先，厂商可逐项保持 `block` 或关闭兼容例外；
- 兼容模式本身、有效策略和每条 Edge 审计事件都进入 ATP，不能静默切换或无记录漂移。

## 2. 模式对比

| 配置 | `strict` 默认 | `business_compatible` 默认 |
|---|---|---|
| `policy.allow_path_parameters` | `false` | `true` |
| `policy.allow_trailing_dot_or_space` | `false` | `true` |
| `policy.waf_mode` | `block` | `detect` |
| `policy.response_scan_mode` | `block` | `detect` |
| `policy.response_integrity_mode` | `off` | `detect` |
| `threat_detection.enabled` | `false` | `true` |
| `threat_detection.mode` | `monitor` | `monitor` |

兼容模式不放宽以下约束：

- `reject_encoded_separators`、`reject_duplicate_headers`、`reject_get_body` 仍默认拒绝；
- Host、方法、路径前缀、来源 CIDR、Origin 白名单、只读、并发、速率和体积上限继续生效；
- WAF、响应扫描和完整性扫描仍运行；`detect` 只是记录而不阻断；
- 审计仍要求 `fail_closed`，不会以兼容为由跳过审计；
- 安全响应头、蜜罐、熔断和资源上限不会自动关闭。

## 3. 与旧开关的关系

兼容模式等价于一组**默认值**，不是对显式配置的强制覆盖。例如：

```json
{
  "version": 1,
  "mode": "business_compatible",
  "policy": {
    "waf_mode": "block",
    "allow_path_parameters": false
  }
}
```

此配置仍处于 `business_compatible` 模式，但 WAF 阻断和路径参数严格判据由显式字段保持。
这允许厂商只为真实旧业务开启必要例外，并在其余部分继续采用严格防御。

## 4. 初始化与识别

```powershell
python -m highwall init --mode business-compatible --output config.json
python -m highwall inspect -c config.json
python -m highwall check -c config.json --strict
```

`inspect` 在有效配置根部输出：

```json
{"mode": "business_compatible"}
```

`check --strict` 仍会报告 `mode` 和兼容路径风险；这些兼容项在兼容模式下按已接受的中风险
显示。关闭编码分隔符检查、关闭 WAF、审计不 fail-closed、信任通配代理等其他高危问题
仍然阻断 strict 门禁。

`diff` 把 `strict -> business_compatible` 视为高危安全回退并要求人工评审；从兼容模式
切回严格模式不应被静默跳过。

## 5. ATP 数据面兼容

HighWall Edge 的每条审计记录携带当前模式：

```json
{"event":"request_allowed","compatibility_mode":"business_compatible"}
```

旧审计记录缺少该字段时，平台归一化默认按 `strict` 处理以保持历史兼容。新事件归一化后
包含：

```json
{
  "extensions": {
    "highwall": {
      "compatibility_mode": "business_compatible"
    }
  }
}
```

ATP 不因该字段关闭检测或抑制告警。该字段用于：

- 区分严格模式事件和业务兼容模式事件；
- 标记可能存在路径歧义或 detect-only 命中的证据；
- 在案件、回放和规则调优中保留部署上下文；
- 在模式漂移或配置回退时保留可审计依据。

## 6. 部署建议

1. 仅对确实依赖旧路径、旧写请求行为或 detect-only 扫描的既有业务使用兼容模式。
2. 先用 ATP 观察误报和协议例外，不直接把全局 `block` 切成 `off`。
3. 通过显式字段对真实业务保留最小例外，其余保持严格。
4. 使用 `inspect` 保存有效配置，用 `check --strict` 和 `diff` 纳入变更门禁。
5. 将 Edge 审计持续送入 ATP，确认事件携带 `compatibility_mode`。
6. 新部署默认使用 `strict`；兼容模式退出必须作为版本化变更。

当前模式是 Edge 全局 profile；按路由独立选择兼容模式尚未实现，不应伪造为已有能力。
