# HighWall Workbench M4 响应前端需求

- 状态：M4.1 动作目录与策略校验后端已实现；前端待规划。
- 范围：扩展现有 `Approvals` 页面，不新增一级导航。
- 原则：前端只展示服务端动作目录和策略结论，不在浏览器自行判断动作是否合法。

## 1. 已实现的后端契约

```http
GET /api/v1/action-catalog
GET /api/v1/approvals/{approval_id}/policy
POST /api/v1/approvals/plans/preview
POST /api/v1/approvals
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

计划预览和创建请求：

```json
{
  "tenant_id": "tenant-demo",
  "action_type": "quarantine_endpoint",
  "target_ids": ["device-lt-4412"],
  "target_values": ["device-lt-4412"],
  "reason": "Contain suspicious device",
  "ttl_seconds": 3600,
  "impact_scope": ["Device is isolated"],
  "irreversible_risks": []
}
```

预览不持久化。创建使用当前请求 ID 作为幂等键，服务端重新计算风险、时间、策略和
`plan_sha256`。重复提交同一请求返回 `created=false`；同一幂等键换成不同计划返回 409。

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

### Response plan builder

Approvals 页面增加 `New response plan` 抽屉，只允许 analyst 及以上角色进入：

1. 从 Action Catalog 选择 action，自动显示风险、目标类型、TTL 上限、可逆性和角色要求。
2. 选择或输入稳定目标 ID；多目标必须保持明确列表，不使用自由文本拼接。
3. 填写原因、TTL、影响范围和不可逆风险。
4. 点击 `Preview` 调用 `/approvals/plans/preview`，显示候选计划和服务端策略报告。
5. 只有预览有效时启用 `Submit for approval`；提交调用 `POST /approvals`。
6. 提交成功后进入生成的 pending 审批详情，显示最终计划哈希，不得使用预览时的临时时间。
7. 网络重试使用同一请求 ID；页面不得自行生成新的幂等键导致重复计划。

计划创建后在前端只读。当前后端不提供修改已有计划；需要修改时必须新建计划，旧计划保留。

## 3. 状态与权限

- viewer 可以读取动作目录和策略。
- 只有 responder/admin 可以看到可执行的 Approve/Execute 操作。
- 工具角色切换必须使用会话生效角色，不能使用本地残留角色。
- 策略加载失败时使用 `Policy unavailable`，不能显示绿色有效状态。
- 动作目录失败时保留审批详情，并提供局部 Retry。
- 所有错误使用现有 request ID 和脱敏错误格式。

## 4. 规划边界

本轮前端规划覆盖动作目录、策略校验和计划创建。以下能力后端尚未实现，不能提前做成可用按钮：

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
11. Action 切换后自动更新目标类型和 TTL 上限，不允许提交超过目录限制的值。
12. 不可逆动作未填写 irreversible risk 时 Submit 禁用。
13. Preview 有效后 Submit 返回 pending approval，并跳转到最终计划哈希详情。
14. 同一次提交因网络重试两次，只创建一个 pending approval。
15. 同一请求 ID 提交不同 target/TTL/reason 返回 409，页面要求重新创建草稿。
