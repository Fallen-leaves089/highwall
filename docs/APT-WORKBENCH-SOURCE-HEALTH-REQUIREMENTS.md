# HighWall Workbench 数据源健康前端需求

- 状态：待后端工作台 API 合约落地后实施。
- 目标读者：前端实现者、API 维护者、验收人员。
- 范围：只描述 `System Health` 中的数据源健康视图；不修改采集器、连接器或响应流程。
- 交付性质：产品需求文档，随平台源码维护；不是演示数据或运行产物。

## 1. 前置条件

前端不得直接请求采集器 `highwall-platform serve /healthz`。采集器接口使用独立
Bearer token，且不包含工作台会话、角色和租户授权语义。

开始前端实现前，`console-api` 必须先提供受 OIDC/演示会话保护的只读接口：

```http
GET /api/v1/sources
```

建议响应：

```json
{
  "generated_at": "2026-12-12T01:30:00.000Z",
  "status": "degraded",
  "counts": {
    "healthy": 3,
    "degraded": 1,
    "stale": 1,
    "broken": 1
  },
  "sources": [
    {
      "connector_id": "idp:idp-main",
      "source_type": "idp",
      "source_id": "idp-main",
      "tenant_id": "tenant-demo",
      "source_transport": "jsonl",
      "state": "degraded",
      "reasons": ["backlog_pending", "schema_errors"],
      "last_success_at": "2026-12-12T01:29:58.000Z",
      "source_last_modified_at": "2026-12-12T01:29:30.000Z",
      "source_lag_seconds": 30,
      "poll_lag_seconds": 2,
      "has_more": false,
      "backlog_bytes": 65536,
      "events_total": 12000,
      "duplicate_total": 12,
      "rejected_total": 4,
      "schema_errors_total": 3,
      "json_errors_total": 1,
      "consecutive_failures": 0,
      "last_error_code": "",
      "last_error_message": ""
    }
  ]
}
```

后端要求：

- 只返回当前身份租户范围内的数据源；跨租户记录不得进入响应。
- `System Health` 权限沿用 admin 能力；viewer/analyst/responder 不显示该模块。
- 错误信息必须在服务端脱敏、限长，前端不得渲染 HTML。
- `status` 聚合优先级固定为 `broken > stale > running > degraded > healthy > disabled`。
- 后端不得读取不存在的数据源状态并伪造 `healthy`。

## 2. 页面位置

不新增一级导航。在现有 `System Health` 页面增加 `Data sources` 区域，位置在组件健康之后、
配置摘要之前。

桌面端使用紧凑表格；移动端改为纵向状态卡片。不得使用营销式大标题、渐变背景或嵌套卡片。

## 3. 列表字段

默认列：

| 列 | 要求 |
|---|---|
| Source | `source_id`；辅助显示 `source_type` |
| State | 图标 + 文本，不允许只用颜色表达 |
| Last success | 相对时间；悬浮显示绝对 UTC 时间 |
| Data lag | `source_lag_seconds`，格式化为秒/分钟/小时/天 |
| Backlog | 字节数的可读格式；0 显示 `0 B` |
| Rejected | `rejected_total`，大于 0 时进入可查看状态 |
| Reasons | 最多显示两个 reason badge，其余显示 `+N` |

筛选项：

- State：All / Healthy / Running / Degraded / Stale / Broken / Disabled。
- Source type：All / HighWall / IdP / EDR / Network / Cloud。
- Source ID：文本搜索，输入去抖 250 ms。

默认排序：`broken`、`stale`、`running`、`degraded`、`healthy`、`disabled`，同状态按
`source_id` 升序。

## 4. 详情抽屉

点击行打开右侧详情抽屉，只读展示：

- connector ID、source type、source ID、tenant ID。
- 当前状态、全部 reason code、最后错误码和脱敏错误说明。
- 最后成功、源文件最后修改、轮询延迟、数据滞后、积压字节。
- 累计事件、重复、拒绝、schema 错误、JSON 错误和连续失败。
- 空状态说明：`No health data is available for this source.`

详情抽屉不得提供启用、停用、重试、删除游标或修改连接器配置的按钮。这些能力需要独立的
管理面、审批和审计流程。

## 5. 刷新与错误状态

- 首次加载显示 skeleton，不显示空表。
- 成功后每 30 秒刷新；页面不可见时暂停轮询。
- 提供 `Refresh` 图标按钮；请求中禁用，避免重复提交。
- 刷新失败时保留上次成功数据，同时显示过期时间和错误横幅。
- 从未成功加载时显示完整错误状态与 Retry，不显示陈旧数字。
- 搜索结果为空与数据源总数为零必须使用不同文案。

## 6. Reason Code 文案

前端必须使用显式映射，未知 reason 显示原始 code，不得丢弃：

| Code | 英文 | 中文 |
|---|---|---|
| `source_missing` | Source file missing | 源文件缺失 |
| `source_unreadable` | Source unreadable | 源不可读 |
| `backlog_pending` | Backlog pending | 存在积压 |
| `schema_errors` | Schema errors | Schema 错误 |
| `duplicates` | Duplicates detected | 发现重复 |
| `stale` | Source is stale | 数据源已过期 |
| `file_rotated` | File rotated | 文件已轮转 |
| `cursor_reset_required` | Cursor reset required | 需要重置游标 |
| `event_store_write_failed` | Event store write failed | 事件库写入失败 |
| `dead_letter_write_failed` | Dead-letter write failed | 死信写入失败 |
| `state_write_failed` | State write failed | 状态写入失败 |
| `never_started` | Connector never started | 连接器尚未启动 |
| `run_in_progress` | Connector run in progress | 连接器正在运行 |
| `run_interrupted` | Connector run interrupted | 连接器运行中断 |
| `disabled` | Connector disabled | 连接器已禁用 |
| `credential_missing` | Credential missing | 凭据缺失 |
| `http_connection_failed` | HTTP connection failed | HTTP 连接失败 |
| `http_timeout` | HTTP request timed out | HTTP 请求超时 |
| `response_too_large` | Response too large | 响应超过预算 |
| `host_not_allowed` | Host not allowed | 目标主机未授权 |

英文与中文语言包必须同时覆盖上述 key；缺失 key 必须导致类型检查或单元测试失败。

## 7. 可访问性与视觉约束

- 状态同时使用 Lucide 图标、文本和颜色；不得只靠红/黄/绿区分。
- 表格、筛选器、刷新和时间信息都必须有可访问名称。
- 键盘可以打开和关闭详情抽屉，Esc 关闭并把焦点还给触发行。
- 所有文本在 320 px、768 px、1440 px 视口内不得截断或覆盖相邻内容。
- 卡片圆角不超过 8 px；不引入新的色彩主题。

## 8. 验收用例

至少覆盖：

1. 六种数据源状态混合时，排序和聚合状态正确。
2. Broken 详情显示 reason、错误码、连续失败和积压。
3. 按 state 与 source type 组合筛选。
4. source ID 搜索去抖且无匹配时显示搜索空状态。
5. 首次请求失败显示完整错误状态；刷新失败保留旧数据并标记过期。
6. 自动刷新在页面隐藏时停止，恢复可见后重新请求。
7. admin 可见；viewer/analyst/responder 不可见。
8. 中英文切换后表头、状态、reason 和抽屉字段完整翻译。
9. 320 px、768 px、1440 px 下无横向溢出、遮挡或不可读按钮。
10. 响应中的未知 reason 仍以原始 code 显示。

## 9. 非目标

- 不新增连接器管理、编辑凭据、启停或手动重试按钮。
- 不在浏览器显示绝对源文件路径。
- 不读取 collector token，不直连 collector。
- 不从 fixture 生成虚假 source health。
- 不把 `healthy` 解释为“没有攻击”，只表示连接器运行和数据新鲜度满足当前阈值。
