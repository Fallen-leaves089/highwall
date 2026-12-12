# HighWall Workbench M3 Campaign 前端需求

- 状态：后端 campaign 契约已实现，前端待实施。
- 范围：在现有 `Detections` 模块中增加 Campaign 视图与详情，不新增一级导航。
- 交付性质：产品需求文档，随平台源码维护；不包含演示专用逻辑。

## 1. 后端契约

```http
GET /api/v1/campaigns?status=open&limit=100
GET /api/v1/campaigns/{campaign_id}
GET /api/v1/campaigns/{campaign_id}/investigation?neighbors_per_entity=25
GET /api/v1/campaigns/{campaign_id}/timeline
GET /api/v1/campaigns/{campaign_id}/graph/paths?source_entity_id=...&target_entity_id=...
GET /api/v1/campaigns/{campaign_id}/intel
GET /api/v1/campaigns/{campaign_id}/vulnerabilities
GET /api/v1/campaigns/{campaign_id}/compare/{other_campaign_id}
PATCH /api/v1/campaigns/{campaign_id}/status
GET /api/v1/campaigns/{campaign_id}/transitions
POST /api/v1/campaigns/{campaign_id}/promote
```

列表响应中的 campaign 字段：

```json
{
  "campaign_id": "campaign_...",
  "tenant_id": "tenant-demo",
  "name": "Long-running campaign involving asset-web",
  "summary": "3 findings across 3 rules and 3 ATT&CK techniques.",
  "severity": "critical",
  "finding_ids": ["finding_a", "finding_b", "finding_c"],
  "entity_ids": ["asset-web"],
  "techniques": ["T1059", "T1071.001", "T1595"],
  "tactics": ["command-and-control", "execution", "reconnaissance"],
  "data_sources": ["edr", "highwall.edge", "network"],
  "evidence_event_ids": ["event_a", "event_b", "event_c"],
  "first_seen": "2026-12-01T10:00:00.000Z",
  "last_seen": "2026-12-10T10:05:00.000Z",
  "confidence": 0.82,
  "status": "open",
  "created_at": "2026-12-10T10:06:00.000Z"
}
```

所有请求沿用当前 Workbench 会话、RBAC 和租户范围。前端不得直连 detection SQLite。

调查接口在 Campaign 基础字段之外返回：

- `findings`：按时间排序的 Finding。
- `entities`：Campaign 实体的属性与别名快照。
- `missing_entity_ids`：已无实体记录引用的 ID，必须显示为“实体上下文缺失”。
- `graph.nodes` 和 `graph.edges`：最多 201 个节点的一跳关系图。
- `related_campaigns`：与当前 Campaign 共享实体的其他 Campaign。
- `evidence_event_ids` 与 `summary`：证据事件计数和调查上下文统计。

时间线接口把 Finding 证据按 `observed_at` 去重排序，返回每条事件的来源、类别、规则、技术、
战术和关联 Finding，并提供最大阶段间隔。路径接口只允许从 Campaign 实体出发，最大深度 3，
邻居数和扩展数都有上限。

情报接口返回与 Campaign 实体别名匹配的 IP、域名和 SHA-256 指标，包括严重度、置信度、
来源、有效期、标签和 `matched_entity_ids`。未配置情报库时返回真实空结果和
`intel_available=false`，不得伪造命中。

漏洞接口只查询 Campaign 中 `asset` 或 `device` 类型实体，返回漏洞、CVSS、状态、
exploit/patch 可用性和按资产分组结果。未配置漏洞库时返回
`vulnerability_available=false`。

比较接口返回共享/独有实体、共享技术、共享 Finding、时间重叠或间隔、实体/技术/时间
相似度以及 `likely_merge|related|unrelated` 建议。建议不代表自动合并。

状态更新请求：

```json
{
  "status": "investigating",
  "expected_version": 1,
  "reason": "Start investigation"
}
```

状态机：

```text
open -> investigating | closed | false_positive
investigating -> open | contained | closed | false_positive
contained -> investigating | closed
closed | false_positive | suppressed -> open
```

版本冲突返回 409；非法状态转换返回 422。每次成功更新产生不可变 transition ledger 条目。

转案响应：

```json
{
  "case": {},
  "campaign_id": "campaign_...",
  "created": true
}
```

`created=false` 表示案件已存在，前端应导航到同一案件而不是提示失败。只有 `open`
Campaign 可以转案；API 使用确定性 Case ID 保证重试幂等。

## 2. Detections 页面结构

现有 Findings / Case Drafts 区域增加一个 `Campaigns` 分段视图，使用同一页面级筛选栏：

- Status：All / Open / Closed / Suppressed。
- Severity：All / Critical / High / Medium / Low。
- Entity：文本搜索，250 ms 去抖。
- Technique：按 ATT&CK ID 过滤。
- Limit：默认 100，最大 500。

桌面端使用紧凑表格，移动端改为纵向条目。不得使用嵌套卡片。

## 3. Campaign 列表

默认列：

| 列 | 要求 |
|---|---|
| Campaign | `name`，辅助显示稳定 campaign ID 的短哈希 |
| Severity | 图标 + 文本，不只依赖颜色 |
| Activity window | `first_seen` 到 `last_seen`，显示持续小时/天 |
| Findings | `finding_ids.length` |
| Techniques | 最多三个 ATT&CK badge，其余显示 `+N` |
| Entities | 最多两个实体，其余显示 `+N` |
| Confidence | 百分比；不得显示成攻击成功概率 |

默认排序：severity 降序、`last_seen` 降序、campaign ID 升序。

## 4. Campaign 详情

点击条目打开右侧只读抽屉：

- 名称、严重度、状态、置信度、租户范围。
- 首次/最后观测时间和持续时长。
- 阶段摘要：Finding 按时间排序，显示规则 ID、ATT&CK 技术、证据数。
- 实体列表：用户、资产、设备、网络对象，点击可打开现有实体抽屉。
- 数据源和证据事件 ID；不显示原始日志正文。
- 关联 Finding 列表，可以从 Finding 打开已有详情。
- 一跳关系图：节点按实体类型区分，边显示 relation、direction、confidence 和 last_seen。
- 共享实体 Campaign 列表；点击只能导航到已有 Campaign，不自动合并。
- 时间线按事件时间展示，不放大的重复 Finding 证据；同一 Evidence 只显示一次。
- `Find graph path` 允许选择 Campaign 实体作为源、任意同租户实体作为目标；默认深度 3。
- `Threat intel` 区域展示命中指标、来源、置信度、严重度、有效期和命中实体。
- `Asset vulnerabilities` 区域按资产展示开放漏洞、CVSS、利用可用性和补丁状态。
- `Compare campaign` 以并排只读摘要展示共享实体、技术、时间关系和合并建议。
- analyst 可执行状态转换，但必须填写原因；成功后刷新版本和 transition ledger。
- 关联 Case Draft 若存在，可从 Finding ID 推导跳转；不得自动批准案件。

详情中可以提供 `Promote to case`，但只对 analyst 及以上角色可见，并且必须在二次确认中
显示 Finding 数、实体数和 ATT&CK 技术数。详情中不得提供“合并战役”“修改严重度”、
“关闭”或“自动响应”按钮；这些动作需要独立治理与审计。

## 5. 状态与交互

- 首次加载显示 skeleton。
- 成功后每 30 秒刷新；页面不可见时暂停。
- 提供 Refresh 图标按钮，请求中禁用。
- 刷新失败保留旧数据并显示过期时间；首次失败显示完整错误状态。
- 网络错误、403 和空列表使用不同文案。
- 筛选无结果与系统确实没有 campaign 使用不同空状态。
- Campaign 详情不得根据 Finding 数量在客户端重新计算严重度。

## 6. 可访问性与国际化

- 英文为契约，中文语言包必须覆盖全部 key。
- 严重度、状态、ATT&CK 技术必须同时显示文本。
- 抽屉支持 Esc 关闭并将焦点还给触发行。
- 表格支持键盘导航。
- 320 px、768 px、1440 px 均不得出现横向溢出、文本遮挡或不可读按钮。
- 所有时间显示本地时区，同时可查看 UTC 绝对时间。

## 7. 验收用例

1. Campaign 列表按严重度、最后观测时间排序。
2. severity、status、entity、technique 筛选组合正确。
3. Campaign 详情按时间展示 findings，并能打开实体和 Finding 详情。
4. 关联 Finding 跨越多天时，持续时间计算正确。
5. 列表刷新失败保留旧数据并显示过期标记。
6. viewer 可读；任何不存在的修改按钮都不得出现。
7. 跨租户 campaign 不可见。
8. 中英文切换后状态、严重度、表头和空状态完整翻译。
9. 320 px、768 px、1440 px 无横向溢出。
10. API 返回未知 technique/tactic 时保留原始 ID，不静默丢弃。
11. `missing_entity_ids` 非空时显示上下文缺口，不能静默隐藏。
12. 关系图达到节点/邻居上限时显示明确的“结果已截断”提示。
13. analyst 转案成功后进入生成的 triage 案件；重复点击不会创建第二个案件。
14. viewer 看不到转案按钮；直接调用 API 返回 403。
15. 非 open Campaign 的转案请求显示可操作错误，不进入 loading 死循环。
16. 相同 Evidence 在时间线中只出现一次并列出全部关联 Finding。
17. 路径超过深度、邻居或扩展预算时显示“未找到/已截断”，不得无限加载。
18. 情报库未配置时显示“未配置”，不显示空命中或绿色健康结论。
19. 过期指标不得显示；相同指标在多个实体命中时展示全部实体。
20. 漏洞库未配置时显示“未配置”，不得伪装为零漏洞。
21. 可利用漏洞和不带补丁的漏洞必须使用文本 + 图标提示。
22. Compare 不建议相同 Campaign 比较；同 ID 显示校验错误。
23. 合并建议必须显示“只读建议”，不得在客户端直接合并。
24. 状态按钮只展示当前状态允许的目标；不允许客户端自行跳转。
25. 版本冲突后刷新 Campaign 并要求操作员基于新版本重新确认。
26. 状态原因必填，ledger 显示操作者、角色、前后状态和时间。

## 8. 非目标

- 不新增一级导航或营销式仪表盘。
- 不在浏览器重算 campaign 关联关系。
- 不提供 campaign 合并、拆分、关闭和响应动作；只提供受审计的幂等转案。
- 不从 fixture 伪造 campaign；没有真实数据时显示真实空状态。
- 不把高置信度解释为已确认 APT 归因。
