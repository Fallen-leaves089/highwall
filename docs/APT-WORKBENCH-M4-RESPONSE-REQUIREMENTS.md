# HighWall Workbench M4 响应前端需求

- 状态：M4.1 动作目录与策略校验后端已实现；前端待规划。
- 范围：扩展现有 `Approvals` 页面，不新增一级导航。
- 原则：前端只展示服务端动作目录和策略结论，不在浏览器自行判断动作是否合法。

## 1. 已实现的后端契约

```http
GET /api/v1/action-catalog
GET /api/v1/approvals/{approval_id}/policy
```

动作目录响应：

```json
{
  "schema_version": "highwall.response-action-catalog.v1",
  "actions": [
    {
      "action_type": "quarantine_endpoint",
      "title": "Quarantine endpoint",
      "description": "Isolate a managed endpoint from normal network segments.",
      "risk_level": "R2",
      "target_prefixes": ["device-"],
      "target_type": "device",
      "max_targets": 8,
      "max_ttl_seconds": 2592000,
      "reversible": true,
      "rollback_action": "release_endpoint",
      "approval_roles": ["responder", "admin"],
      "execution_roles": ["responder", "admin"]
    }
  ]
}
```

计划策略响应：

```json
{
  "approval_id": "apr-2026-0041",
  "action_type": "quarantine_endpoint",
  "valid": true,
  "policy_version": "highwall.response-action-catalog.v1",
  "definition": {},
  "violations": []
}
```

违规项包含稳定 `code`、`field`、`message`。审批或执行发现违规时，服务端返回
`response_policy_violation`，审批拒绝仍写审计。

## 2. 必须新增的界面

### Action Catalog

在 Approvals 页面增加只读 `Action catalog` 抽屉/面板，展示：

- Action type、标题和说明。
- 最低风险级别、目标类型、最大目标数和最大 TTL。
- 是否可逆及 rollback action；不可逆动作必须有明确文本警示。
- 允许审批和执行的 Workbench 角色。
- 当前 deployment executor 是否支持该动作；若接口未提供支持结果，不得推断为可用。

目录不提供编辑、新增或删除动作按钮。

### Approval Policy

审批详情加载 `/approvals/{id}/policy`：

- 顶部显示 `Policy valid` 或 `Policy violation`。
- 有效计划继续显示 Approve / Reject。
- 无效计划显示全部 violation code 和可读消息；`Approve` 按钮禁用并说明原因。
- `Reject` 必须仍可用，操作员不能因为计划无效而无法拒绝。
- 后端返回 422 `response_policy_violation` 时，页面刷新策略并保留审批备注。
- 409 版本/哈希/过期冲突不得自动重试；提示刷新计划。

### 执行前检查

已批准计划的 Execute 区域必须显示：

- 策略是否仍有效。
- executor 是否可用并支持该 action type。
- 计划哈希、过期时间和 R3 不可逆确认要求。
- 策略失效时禁用 Execute，不得只依赖服务端 409 兜底。

## 3. 状态与权限

- viewer 可以读取动作目录和策略。
- 只有 responder/admin 可以看到可执行的 Approve/Execute 操作。
- 工具角色切换必须使用会话生效角色，不能使用本地残留角色。
- 策略加载失败时使用 `Policy unavailable`，不能显示绿色有效状态。
- 动作目录失败时保留审批详情，并提供局部 Retry。
- 所有错误使用现有 request ID 和脱敏错误格式。

## 4. 规划边界

本轮前端规划只需覆盖动作目录和策略校验。以下能力后端尚未实现，不能提前做成可用按钮：

- 双人审批。
- break-glass 审批。
- 自动回滚执行。
- 计划编辑和任意参数输入。
- 新动作类型或厂商适配器管理。

这些能力进入对应后端阶段后，再补充前端契约。

## 5. 验收用例

1. 动作目录准确显示三种现有动作及其风险/TTL/可逆性。
2. 有效计划显示 `Policy valid` 并允许 responder 审批。
3. 目标类型不符的计划显示 `target_type_mismatch`，Approve 禁用、Reject 可用。
4. TTL 超限计划显示 `ttl_exceeds_limit`。
5. 服务端返回 `response_policy_violation` 后刷新策略并显示审计相关错误。
6. 策略请求失败显示 `Policy unavailable`，不显示有效状态。
7. viewer 看不到 Approve/Execute；live 模式不信任本地角色残留。
8. 未知 action type 显示 `unknown_action`，不得静默丢弃。
9. 中英文覆盖动作标题、风险、可逆性和全部 violation code。
10. 320 px、768 px、1440 px 无文本截断、遮挡或横向页面溢出。
