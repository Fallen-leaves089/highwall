# HighWall APT Workbench 产品需求

- 文档状态：Approved for implementation，v0.1。
- 产品名称：HighWall APT Workbench。
- 产品定位：面向 APT 告警分诊、实体关联、事件狩猎和响应审批的 Case & Entity Workbench。
- 目标实现者：MiniMax M3.1 或其他代码 Agent。
- 技术实现约束见 [APT-WORKBENCH-IMPLEMENTATION-SPEC.md](APT-WORKBENCH-IMPLEMENTATION-SPEC.md)。
- 当前状态：v0.1 已实现，交付说明见 [APT-WORKBENCH-DELIVERY.md](APT-WORKBENCH-DELIVERY.md)。

## 1. 使用规则

本文使用以下关键词：

- **MUST**：v0.1 必须实现，缺失即不通过验收。
- **SHOULD**：除非有明确技术阻塞，否则应实现。
- **MAY**：可选增强，不得影响 v0.1 验收。
- **MUST NOT**：禁止实现或禁止表现出的行为。

实现者必须逐项满足需求 ID。任何未实现项必须在交付说明中列出原因、影响和替代方案。

## 2. 产品目标

Workbench 不是展示型大屏，而是安全分析人员完成工作的操作界面。

v0.1 必须支持以下闭环：

1. 从案件队列找到待处理案件。
2. 查看案件时间线、证据和涉及实体。
3. 从案件跳转到实体关系和历史事件查询。
4. 基于结构化条件执行狩猎并预览回放。
5. 审批或拒绝已有类型化响应计划。
6. 查看关键数据源和平台服务健康状态。

## 3. 用户与权限

| 角色 | 主要职责 | v0.1 权限 |
|---|---|---|
| Viewer | 只读观察 | 查看案件、实体、查询结果、健康状态 |
| Analyst | L1/L2 分析与分诊 | Viewer + 修改案件状态/负责人 + 保存查询 |
| Responder | 处置和审批 | Analyst + 审批/拒绝响应计划 |
| Admin | 平台管理 | Responder + 查看全部审计和数据源配置摘要 |

MVP 可以有演示模式，但不得把演示身份伪装成真实企业认证。

## 4. v0.1 范围

### 4.1 包含

- 案件队列。
- 案件详情和时间线。
- 实体摘要与一跳关系。
- 结构化事件狩猎。
- 回放预演。
- 响应审批队列。
- 平台健康页面。
- 演示数据和测试。

### 4.2 不包含

- 完整 SIEM 查询语言。
- 任意 SQL 编辑器。
- 自研图数据库。
- 3D 星座图或装饰性大屏。
- 自动执行未经审批的封禁、隔离或会话撤销。
- 任意 shell、脚本或插件执行。
- LLM 自动研判、自动批准或自动处置。
- 邮件、聊天、工单、报表中心的完整产品化。
- 多租户计费和 SaaS 运营后台。
- 移动端完整调查操作；移动端只要求关键信息可读。

## 5. 信息架构

主导航 MUST 包含：

- Cases
- Hunt
- Approvals
- System Health

默认落地页 MUST 是 Cases，不是统计首页。

建议路由：

```text
/cases
/cases/:caseId
/hunt
/approvals
/system
```

实体详情可以作为右侧抽屉或独立页面，但 MUST 支持从案件、时间线和查询结果直接打开。

## 6. 通用交互要求

- `WB-UX-001` MUST：所有异步视图提供 loading、empty、error 和 success 状态。
- `WB-UX-002` MUST：错误状态展示可执行的重试动作，不展示堆栈或内部路径。
- `WB-UX-003` MUST：所有列表有稳定布局，数据刷新或标签变化不得导致整页跳动。
- `WB-UX-004` MUST：危险动作、审批和真正回放必须有二次确认和明确影响范围。
- `WB-UX-005` MUST：时间统一显示为本地时区，并允许查看 UTC；API 始终使用 UTC。
- `WB-UX-006` MUST：支持键盘聚焦、可见焦点、Esc 关闭抽屉/弹窗。
- `WB-UX-007` SHOULD：记住最近使用的实体抽屉宽度、列显示和筛选条件。
- `WB-UX-008` MUST：在 1440×900、1280×800 和 390×844 视口中不得出现文字遮挡或不可操作的横向溢出。
- `WB-UX-009` MUST：颜色不是严重度、状态或风险的唯一表达方式，必须同时有文字或图标。
- `WB-UX-010` MUST：所有加载、空状态和错误页面保持明确产品导航，不出现空白页。

## 7. Cases 模块

### 7.1 案件队列

- `WB-CASE-001` MUST：默认按最近更新时间倒序展示。
- `WB-CASE-002` MUST：列至少包含严重度、标题、状态、负责人、涉及实体数、证据数和更新时间。
- `WB-CASE-003` MUST：支持按严重度、状态、负责人和时间范围筛选。
- `WB-CASE-004` MUST：支持标题/案件 ID/实体名称的文本搜索。
- `WB-CASE-005` MUST：支持分页或有界加载，每页默认 25 条。
- `WB-CASE-006` MUST：点击整行或明确入口打开案件详情。
- `WB-CASE-007` SHOULD：支持保存当前筛选视图。
- `WB-CASE-008` MUST NOT：把案件队列做成卡片瀑布流或统计图表集合。

严重度：

```text
critical | high | medium | low | informational
```

状态：

```text
open | triage | contained | closed | false_positive
```

### 7.2 案件详情

- `WB-CASE-010` MUST：顶部摘要展示标题、案件 ID、严重度、状态、负责人和最后更新时间。
- `WB-CASE-011` MUST：展示案件摘要和处置建议，但必须明确建议不是自动结论。
- `WB-CASE-012` MUST：提供时间线，按时间排序，并可按角色/数据源/事件类型筛选。
- `WB-CASE-013` MUST：时间线节点至少展示时间、来源、动作、结果、规则 ID 和证据链接。
- `WB-CASE-014` MUST：提供涉及实体列表；点击实体打开实体抽屉或页面。
- `WB-CASE-015` MUST：提供证据面板，至少展示 event ID、来源、规则、时间、完整性摘要和脱敏说明。
- `WB-CASE-016` SHOULD：Analyst 可以修改状态和负责人，并记录审计。
- `WB-CASE-017` SHOULD：提供“在 Hunt 中打开”入口，并带入租户、时间范围和实体条件。
- `WB-CASE-018` MUST NOT：在时间线中直接输出 Cookie、Authorization、请求体、响应体或明文凭据。

### 7.3 实体抽屉

- `WB-CASE-020` MUST：展示实体类型、稳定 ID、显示名、首次出现和最后出现时间。
- `WB-CASE-021` MUST：展示别名、关键属性和数据来源。
- `WB-CASE-022` MUST：展示一跳关系列表，包含关系、方向、置信度和最近出现时间。
- `WB-CASE-023` SHOULD：展示与该实体相关的案件列表。
- `WB-CASE-024` MAY：展示简化的一跳关系图；不得阻塞表格关系列表交付。
- `WB-CASE-025` MUST：同名实体不得自动合并；必须显示实体 ID 和来源。

## 8. Hunt 模块

- `WB-HUNT-001` MUST：提供结构化查询表单，不允许用户输入原始 SQL。
- `WB-HUNT-002` MUST：查询条件至少包含租户、时间范围、数据源、事件类型、实体 ID 和关键字。
- `WB-HUNT-003` MUST：查询有上限、超时和结果数量预算。
- `WB-HUNT-004` MUST：结果表展示时间、事件类型、来源、实体、决策和事件 ID。
- `WB-HUNT-005` MUST：点击结果打开事件详情抽屉，展示规范化字段和证据摘要。
- `WB-HUNT-006` SHOULD：支持保存带名称的查询，并记录创建者和更新时间。
- `WB-HUNT-007` SHOULD：支持导出受控 JSONL，导出必须有权限和审计。
- `WB-HUNT-008` MUST：回放默认只做 dry-run，展示匹配数量、时间范围和目标。
- `WB-HUNT-009` MUST：真正回放必须要求 Responder 权限、明确确认和审计。
- `WB-HUNT-010` MUST NOT：一次回放无界全库事件或绕过结果上限。

## 9. Approvals 模块

- `WB-APP-001` MUST：只展示已经生成的结构化响应计划，不接受任意 shell 或自由文本命令。
- `WB-APP-002` MUST：每项至少展示动作类型、风险等级、目标、请求者、原因、计划哈希、创建时间和 TTL。
- `WB-APP-003` MUST：目标以稳定 ID 和规范化值展示，不能只显示名称。
- `WB-APP-004` MUST：审批前展示影响范围和不可逆风险。
- `WB-APP-005` MUST：Approver 可以批准或拒绝，并填写可审计的决策说明。
- `WB-APP-006` MUST：批准不等于执行成功；界面必须分别表示审批状态和执行状态。
- `WB-APP-007` MUST：v0.1 可以只记录审批决定，不启用执行器。
- `WB-APP-008` MUST NOT：允许 LLM、网页内容或普通用户文本直接批准动作。
- `WB-APP-009` MUST：所有审批写入不可被普通 UI 用户修改的审计记录。

响应执行要求：

- `WB-EXEC-001` MUST：只允许执行已批准、未过期且计划哈希匹配的类型化动作。
- `WB-EXEC-002` MUST：动作类型必须来自服务端白名单，执行器不得接收 shell、SQL 或自由文本命令。
- `WB-EXEC-003` MUST：Responder 才能执行；R3 动作还要求 Admin 和显式不可逆风险确认。
- `WB-EXEC-004` MUST：执行前先把稳定 `execution_id`、`queued` 状态和审计义务持久化。
- `WB-EXEC-005` MUST：同一审批的重试复用同一 `execution_id`；适配器必须以该 ID 保证幂等。
- `WB-EXEC-006` MUST：执行成功或失败结果、尝试次数和错误码必须持久化并审计。
- `WB-EXEC-007` MUST：执行器不可用、审批状态不匹配或计划变化时拒绝执行，不得伪造成功。
- `WB-EXEC-008` MUST：进程在外部副作用后中断时，状态保持 `queued`；适配器异常导致结果不可确认时记为 `unknown`。两者都只能通过同一幂等执行 ID 重试或人工处理，不得自动假定成功或安全。

动作风险：

```text
R0 read_only
R1 reversible_low
R2 destructive_reversible
R3 destructive_irreversible
```

## 10. System Health

- `WB-SYS-001` MUST：展示 Edge、Collector、Kafka/Redpanda、ClickHouse、PostgreSQL 和 Console API 的状态。
- `WB-SYS-002` MUST：展示数据源最后成功时间、延迟、错误计数和积压状态。
- `WB-SYS-003` MUST：区分 healthy、degraded、stale、broken、disabled。
- `WB-SYS-004` MUST：只显示配置摘要，不显示密码、token、DSN 明文或私钥。
- `WB-SYS-005` SHOULD：提供“复制诊断摘要”按钮，复制前必须脱敏。
- `WB-SYS-006` MUST NOT：从 UI 直接修改防火墙、服务、证书或数据存储。

## 11. 视觉与内容要求

- 产品风格 MUST 安静、紧凑、工作导向，适合长时间分析。
- 页面不得由层层嵌套卡片组成。
- 案件详情以摘要、时间线和实体侧栏为主，不使用装饰性 hero 区。
- 图标按钮使用 Lucide 或现有图标库，必须有 tooltip 和无障碍名称。
- 严重度颜色建议：

```text
critical: red
high: orange
medium: amber
low: blue/gray
information: gray
```

- 不使用负字母间距、超大营销标题或多种渐变作为主视觉。
- 字体、表格行高、筛选栏和按钮尺寸必须稳定，不随数据长度跳动。

## 12. 演示数据

MiniMax M3.1 MUST 提供无需外部数据库即可启动的演示模式，至少包含：

- 6 个案件，覆盖全部主要状态和严重度。
- 3 个实体类型以上，例如 asset、user、ip、device。
- 2 个待审批响应计划，分别属于 R1 和 R2。
- 1 个数据源 degraded、1 个 stale。
- 30 条以上时间线事件，覆盖 detection、identity、network、endpoint、response。
- 查询结果中至少包含 1 条被阻断事件和 1 条正常事件。

所有演示数据 MUST 是合成数据，不得包含真实姓名、IP、域名、token 或内部路径。

## 13. 验收场景

### AC-01：案件分诊

Analyst 打开 `/cases`，筛选 `high + open`，进入一个案件，查看时间线和实体，修改负责人，刷新后仍保留。

### AC-02：实体关联

Analyst 从案件时间线打开实体，查看别名和一跳关系，并跳转到相关案件。

### AC-03：事件狩猎

Analyst 在 `/hunt` 按时间、来源和实体查询，打开事件详情，保存查询。

### AC-04：回放保护

Viewer 只能做 dry-run；Responder 才能提交真实回放。超限查询必须被 API 拒绝。

### AC-05：审批

Responder 查看 R2 动作、影响范围和计划哈希，填写说明后拒绝；刷新后审批状态和审计记录仍存在。

### AC-06：健康降级

当 Kafka 或 ClickHouse 不可用时，System Health 显示 degraded/broken，其他案件只读页面仍可用。

### AC-07：安全边界

Cookie、Authorization、请求体、密码、token、DSN 和私钥不得出现在页面、导出、日志或浏览器持久存储中。

### AC-08：响应式

在 1440×900、1280×800 和 390×844 视口中，导航、表格、抽屉和审批弹窗无重叠、无不可达操作。

## 14. Definition of Done

只有同时满足以下条件，v0.1 才算完成：

- 所有 MUST 需求有对应实现和测试。
- 演示模式一条命令启动。
- 前后端 API 契约通过自动测试。
- Playwright 覆盖 AC-01 至 AC-06，并保存桌面和移动端截图。
- 后端单元测试和前端单元测试通过。
- lint、类型检查和生产构建通过。
- 不存在未脱敏秘密、数据库文件、构建产物或临时截图进入交付目录。
- 文档说明生产模式、演示模式、权限、数据源和已知限制。
- 交付说明逐项列出已实现、未实现和残余风险。

## 15. MiniMax M3.1 执行顺序

1. 阅读本文和 [APT-WORKBENCH-IMPLEMENTATION-SPEC.md](APT-WORKBENCH-IMPLEMENTATION-SPEC.md)。
2. 先完成 API 契约、演示数据和后端测试。
3. 再完成 Cases、Case Detail、Entity Drawer。
4. 完成 Hunt、Approvals、System Health。
5. 最后补 Playwright、截图、无障碍和生产构建。
6. 不得先做装饰性首页或图表大屏。
