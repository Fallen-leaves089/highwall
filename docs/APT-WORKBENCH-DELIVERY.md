# HighWall APT Workbench v0.1 交付说明

- 文档状态：v0.1 实现完成记录。
- 定位说明：这是**工作台 v0.1 演示版与平台骨架**，不是完整 APT 平台。Live 已经接入
  ClickHouse 遥测、PostgreSQL 实体/控制面、适配器 deadline、同事务 PostgreSQL 审计和
  类型化响应动作网关；下一步是生产适配器、自动对账与不可篡改审计外送。
- 需求基线：[APT-WORKBENCH-REQUIREMENTS.md](APT-WORKBENCH-REQUIREMENTS.md)。
- 技术基线：[APT-WORKBENCH-IMPLEMENTATION-SPEC.md](APT-WORKBENCH-IMPLEMENTATION-SPEC.md)。
- 代码位置：`subprojects/platform/console-api/`、`subprojects/platform/console/`、`subprojects/platform/fixtures/workbench/`。

## 1. 交付内容

### 后端

`subprojects/platform/console-api` 是 FastAPI + Pydantic 实现，依赖 FastAPI、Pydantic、Uvicorn。

- `app.py`：应用工厂、请求 ID、CSP 等安全响应头、请求体预算、错误信封。
- `auth.py`：viewer / analyst / responder / admin 角色模型。演示模式读取 `X-Workbench-Role`，
  生产模式只信任反向代理注入的身份头，角色不来自请求体或查询参数。
- `models.py`：案件、时间线、实体、实体关系、审批、健康、查询与保存查询的数据模型和请求契约。
- `repositories/`：仓库协议与 fixture 实现，fixture 是默认实现，PostgreSQL/ClickHouse
  实现可以按协议替换。
- `repositories/live_adapters.py`：把平台 `ClickHouseEventSink`、`PostgresEntityStore`
  接到 Workbench live 仓库；`repositories/control_postgres.py` 提供案件、审批和保存查询的
  PostgreSQL schema 与持久化实现。
- `services.py`：查询窗口、结果预算、超时、回放预演与真实回放、审批决策和响应执行服务层。
- `detection_repository.py`：把平台 SQLite 的 Finding / 案件草案接入 Workbench，按租户过滤；
  分析师可幂等转案。
- `detection_runner.py`：持续检测运行器，持久化租户 checkpoint，使用超过最大规则窗口的
  lookback 处理迟到事件，批量有界并幂等 upsert。
- `canonical_connector.py`：canonical JSONL 数据源连接器，持久化文件 identity/offset 游标，
  先写事件库和 DLQ 再推进游标，支持中断恢复。
- `connector_health.py`：持久化连接器最后尝试/成功时间、积压字节、重复、schema/JSON
  错误与连续失败；`source-status` 和采集器 `/healthz` 统一使用
  `healthy/running/degraded/stale/broken/disabled` 判定。
- `connector_runtime.py`：严格 `highwall.connector-manifest.v1` 解析、多源顺序监管、
  单源失败隔离和独立指数退避；示例清单位于 `subprojects/platform/config/connectors.example.json`。
- `http_pull.py`：受限 HTTP JSON GET、主机白名单、TLS、环境变量 Bearer 凭据、
  响应预算、checkpoint、分页和 429/5xx 可重试语义。
- `campaign.py`：跨天 Finding 关联、共享实体约束、阶段间隔限制、稳定 Campaign ID、
  ATT&CK/证据聚合；DetectionStore 持久化，Console API 提供租户隔离只读接口。
- `campaign_investigation.py`：把 Campaign Finding、实体快照、一跳关系图、共享实体
  Campaign 和证据事件组合为有界只读调查载荷。
- 响应执行：批准计划通过显式确认进入持久化 `queued` 状态，再调用白名单适配器；执行 ID
  由租户、审批和计划哈希确定性生成，重试复用同一幂等键。
- `plans.py`：响应计划与回放计划的确定性 `sha256:` 摘要，服务端重算后再比较。
- `audit.py`：只追加的审计记录，包含操作者、角色、动作、对象、旧值摘要、新值摘要、结果和时间。
- `audit_postgres.py`：Live 模式的 PostgreSQL 审计实现，自动创建
  `workbench_audit_log`，写入前统一脱敏，读取仅暴露给 admin；控制面变更使用同一事务
  写入业务行和审计行。
- `redaction.py`：Cookie、Authorization、请求体、响应体、密码、token、DSN、私钥的脱敏。

### 前端

`subprojects/platform/console` 是 React 19 + TypeScript + Vite 实现，使用 React Router、
TanStack Query 和 Lucide 图标，样式为单一 CSS 主题。

- `src/app/App.tsx`：路由外壳，默认落地页为 `/cases`。
- `src/components/`：应用外壳、状态块（loading/empty/error）、徽章、抽屉、二次确认、分页。
- `src/features/cases/`：案件队列与案件详情（摘要、建议、时间线、实体、证据、编辑）。
- `src/features/entities/`：实体抽屉（身份、别名、属性、一跳关系、相关案件）。
- `src/features/hunt/`：结构化查询表单、结果表、事件详情抽屉、保存查询、受控导出、回放预演。
- `src/features/approvals/`：审批队列、影响范围、不可逆风险、计划哈希、审批决定。
- `src/features/detections/`：检测 Finding、案件草案、证据范围和分析师转案。
- `src/features/system/`：组件健康状态、配置摘要、复制诊断摘要。
- `src/state/`：角色与时区上下文。

### 演示数据

`subprojects/platform/fixtures/workbench` 由
`subprojects/platform/scripts/build_workbench_fixtures.py` 确定性生成，`--check` 可验证
仓库中的文件与生成结果一致。

- 12 个案件，覆盖 open / triage / contained / closed / false_positive 五种状态和
  critical / high / medium / low / informational 五种严重度。
- 18 个实体，覆盖 asset、user、ip、device 四种类型，16 条一跳关系。
- 37 条时间线事件，覆盖 detection、identity、network、endpoint、response、access、policy。
- 3 个响应计划：R2 待审批、R1 待审批、1 个已审批的 R1 计划（执行状态与审批状态分离）。
- 8 个健康组件：healthy、degraded、stale、broken、disabled 各有覆盖。
- 全部使用文档保留 IP 段（192.0.2.0/24、198.51.100.0/24、203.0.113.0/24）和
  `.example.test` 域名，不含真实姓名、地址、令牌或内部路径。

## 2. 运行模式与权限

| 项目 | 演示模式 | 生产模式 |
|---|---|---|
| 依赖 | 无数据库、无消息总线、无容器 | 必须配置外部依赖，缺失时拒绝启动 |
| 监听地址 | 只允许回环 | 由部署决定 |
| 身份 | `X-Workbench-Role` 演示角色，前端显示 `DEMO MODE` | 反向代理或 OIDC 注入的身份 |
| 租户范围 | 演示租户 | 来自受信任的租户头，逐个对象校验 |
| 演示数据 | 只在 demo 模式加载 | **永不加载**；live 使用已配置的 ClickHouse/PostgreSQL 控制面，存储不可用时返回 `live_store_unavailable` |
| 会话 | 无 | 由 BFF 负责签发 HttpOnly、Secure、SameSite=Strict Cookie |
| 回放 | 只允许 dry-run | 没有执行器时一律拒绝，不会返回假成功 |
| 审计 | 进程内，重启清空 | PostgreSQL 追加写；业务行与审计行同事务提交或回滚 |
| 响应执行 | 可选 `simulated`，无外部副作用 | 默认关闭；必须注入幂等类型化适配器 |
| 检测结果 | `WORKBENCH_DETECTION_DATABASE` 可选 | 可选平台 detection SQLite；未配置时返回空队列 |

角色能力：viewer 只读；analyst 可改案件状态与负责人、保存查询、导出 JSONL；responder 可审批
或拒绝响应计划；admin 可查看审计与数据源配置摘要。所有权限都由服务端判断，前端不隐藏按钮
来代替服务端授权。

数据源：Edge、Collector、Kafka/Redpanda、ClickHouse、PostgreSQL、Console API。健康页只显示
配置摘要，密码、token、DSN 与私钥一律脱敏，且不能从界面修改防火墙、服务、证书或存储。

## 2.1 评审问题的修复记录

| 编号 | 问题 | 处理 |
|---|---|---|
| 1 | live 模式仍会加载 fixture | `create_app()` 按模式选择仓库：live 使用 `LiveWorkbenchRepository`，不读取 fixture 目录，调用返回 503 `live_store_unavailable`；新增 2 条用例 |
| 2 | chunked 请求绕过请求体上限 | 中间件在读取请求体的同时累计实际字节数，超限返回 413 `payload_too_large`；新增 2 条用例 |
| 3 | 真实 replay 假成功 | 真实回放必须有执行器，否则返回 409 `replay_executor_unavailable`；只有执行器真正回放后才写 `replay.executed`，拒绝写 `replay.refused`；`WORKBENCH_REPLAY_ENABLED=true` 直接拒绝启动 |
| 4 | 审批审计缺失与 `approval.rejectd` 拼写 | 成功写 `approval.approved` / `approval.rejected`，哈希不匹配、重复决策、过期、越权一律写 `approval.refused` 并记录原因；新增 4 条用例 |
| 5 | 查询超时只是事后检查 | 查询在有界线程池中执行并带真实 deadline，超时返回 503 `query_timeout`；新增 1 条用例 |
| 6 | 租户范围未绑定身份 | `Principal` 携带租户范围，案件、实体、审批、狩猎、保存查询逐项校验，越权返回 403 `tenant_not_allowed`；新增 5 条用例 |
| 7 | live 身份与审计字段未接上 | 拒绝审计只使用受信任身份头，不再使用可伪造的 `x-workbench-subject`；`WORKBENCH_SESSION_SECRET` 移除（会话由 BFF 负责）；`WORKBENCH_ALLOWED_ORIGINS` 由 CORS 中间件消费，禁止通配符；新增 3 条用例 |
| 8 | jsdom 的 Node 版本边界 | 固定 `jsdom@^29`，与 Node 24.13 兼容，`npm ci` 不再产生引擎告警 |
| 9 | 未知 `/api/v1/*` 被 SPA fallback 吞成 200 HTML | fallback 只对明确的客户端路由前缀生效（`/cases`、`/hunt`、`/approvals`、`/system`），`/api` 命名空间与其他路径一律返回 JSON 404；新增 4 条用例 |
| 10 | 请求体限额读完整个 chunked body 才拒绝 | 累计字节数刚超过预算即停止读取并返回 413，不再缓存后续分块；新增 1 条用例（断言读取的分块数 ≤ 10/64） |
| 11 | 查询超时不能取消阻塞适配器、任务队列无上限 | 引入准入信号量（运行中 + 排队 ≤ 8），槽位由适配器返回时释放；饱和时立即返回 503 `query_capacity`，并记录容量告警日志；deadline 继续下沉到适配器；新增 1 条用例 |
| 12 | 审批决策说明未进入审计条目 | 成功与拒绝的 `new_summary` 都带上限 500 字符的决策说明（经审计层脱敏）；新增 1 条用例 |
| 13 | 日志脱敏 Filter 未接线 | `install_redaction_filter()` 注册到包 logger、根 logger 及其 handler、uvicorn 各 logger；新增 2 条用例 |
| 14 | 配置测试仍引用已移除的 `WORKBENCH_SESSION_SECRET` | 测试改为断言真实契约：会话由 BFF 负责、本服务不读取该变量；补充通配符来源与来源列表解析用例 |
| 15 | 查询准入信号量泄漏（排队中被 cancel 的 Future 永不释放槽位） | 槽位释放改到 `future.add_done_callback()`，完成、异常、排队取消三种情况都只释放一次；`/api/v1/session` 与健康接口暴露 `query_capacity`；新增 4 条回归用例（含「容量必须恢复」「恢复后再次查询必须 200」） |
| 16 | 容量/安全测试未断言查询成功，掩盖了污染 | 新增 `QueryResponseTests`：查询、导出、回放预演必须返回 200 与数据行；容量用例改为断言饱和拒绝后**必须恢复**并可再次成功查询 |
| 17 | 前端会话契约落后于后端 | 会话载荷新增租户范围与查询容量；外壳显示租户范围，Hunt 页显示查询预算并在被限流/超时后提供**Retry** 操作；新增 3 条前端用例 |
| 18 | Hunt 硬编码 `tenant-demo` | 租户改为取自会话作用域（`session.tenants[0]`），操作员显式输入或 URL 指定的租户优先；作用域未知时禁用提交并提示；空租户不会被静默回退；新增 3 条用例 |
| 19 | 会话请求失败时退回演示 UI | `isDemo` 只在会话明确为 demo 时成立；会话缺失显示 `loading…`，失败显示 `unavailable` 与横幅，且**不出现 DEMO MODE 徽标与角色切换器**；新增 2 条用例 |
| 20 | 类型契约缺口与可重复提交 | `HealthPayload.api.query_capacity`、`ReplayPreview.replayed/duplicates` 补齐；系统健康页展示查询预算；Hunt 的 Retry 在查询进行中禁用，避免重复提交；新增 1 条用例 |
| 21 | 重启命令写错文件名 | 新增 `scripts/stop_workbench_demo.ps1` 与 `.sh`：先判断监听进程是否存在再停止，端口可指定；启动脚本为 `start_workbench_demo.ps1` |
| 22 | Live 模式界面权限按本地角色计算 | 能力判断改用「会话生效角色」：demo 用本地角色，live 用 `session.role`，会话未知时按最低权限 viewer；新增 4 条 Live viewer 回归用例（案件编辑、审批决策、导出按钮均不可用） |
| 23 | 刷新失败仍显示旧身份 | 会话刷新失败时显式清空会话对象，界面退回「安全模式未知」，不再显示旧租户、旧角色与 DEMO MODE 徽标；新增 1 条「先成功后刷新失败」用例 |
| 24 | Retry 重复提交错误的动作 | 记录失败来源（查询 / 预演 / 回放），Retry 按来源重试对应动作并显示区分标签；新增 2 条用例 |
| 25 | Hunt 的 Admin 宽时间窗仍用本地角色 | Hunt 的宽窗口确认框与 7 天窗口校验改用会话生效角色：Live admin 可用宽窗口，Live viewer 即使本地残留 admin 角色也不会看到该控件且请求被客户端拒绝；新增 3 条用例（Live admin 宽窗口、Live viewer 残留 admin、demo admin 保留能力） |
| 26 | 前端缺少语言包 | 新增 `src/i18n/`：英文为契约、中文包必须覆盖全部 key（缺失即编译失败）；头部新增语言切换器并持久化到 `localStorage`；全部界面文案、无障碍标签、时间戳区域格式随之切换；新增 5 条用例（英文默认、切中文、列表翻译、偏好持久化、文档 lang 属性） |
| 27 | 负责人筛选用的是 datalist 输入框，弹层样式与其它筛选器不一致 | 改为与 Severity/Status 相同的 `<select>`；选项来自新增的 `GET /api/v1/cases/owners`（租户作用域内的去重负责人），不再硬编码；保留「全部负责人」与「只看我的」两个固定项；新增 4 条后端用例与 3 条前端用例 |
| 28 | 宿主动态端口保留导致 18093 无法绑定 | 工作台 API 默认端口改为 14093（Windows 保留段 15867-18786），端口仍可用 `WORKBENCH_API_PORT` 覆盖；启动、停止、E2E、文档同步更新 |
| 50 | M4 前端：动作目录、策略校验与计划创建 | Approvals 页面新增只读动作目录抽屉、策略结论面板（valid / violation / unavailable 三态）、受策略约束的 Approve/Reject、执行前检查面板，以及 analyst 及以上可见的 `New response plan` 抽屉（选动作 → 结构化目标列表 → 原因/TTL/影响/不可逆风险 → Preview → Submit）。全部文案与 9 类 violation code 中英双语覆盖；新增 30 条前端单测与 6 个 E2E 场景（3 个视口共 18 次执行） |
| 51 | 计划请求 ID 生命周期不安全 | 提交体在提交时冻结并保存在快照中；请求 ID 与冻结体在**发出请求之前**写入 sessionStorage，刷新或崩溃不会换 ID 再建一份计划；持久化按租户与可信主体分区，恢复前核对当前会话，身份或租户不匹配既不展示内容也不能重试；网络超时/5xx 视为「结果未知」，锁定草稿、禁用 Submit，只能用同一 ID 重试冻结快照或经确认放弃；409 冲突后 Submit 禁用并保留冲突状态；422 视为未创建，清除持久化并重新拉取策略展示具体违规；抽屉关闭与新建草稿走同一条保护路径；租户取自会话作用域而非硬编码 |
| 32 | Live 审计仍是进程内状态且业务写入与审计非原子 | Live 使用 PostgreSQL `workbench_audit_log`；案件修改、审批和保存查询在同一事务中写业务行与审计行，任一写入失败全部回滚。导出、预演和回放仍需审计可用；真实回放在执行器运行前检查。`WORKBENCH_AUDIT_DSN` 必须与控制面 DSN 一致；新增强制审计失败回滚、审批拒绝审计和持久化行映射测试 |
| 33 | 审批后没有类型化响应执行器 | 新增 `/approvals/{id}/execute`：仅执行已批准且未过期计划，校验服务端计划哈希和确定性确认串；Responder 可执行，R3 还要求 Admin 与不可逆风险确认；先原子持久化 `queued` 与审计，再调用适配器；成功/失败/尝试次数和错误码持久化，重试复用同一 `execution_id`。Demo 提供无副作用模拟器，Live 默认关闭 |
| 34 | 检测 Finding 只能通过 CLI 查看，无法进入工作台 | 新增租户隔离的 `/findings`、`/case-drafts` 和分析师 `promote` 接口；草案转正式 `triage` 案件，使用确定性 case ID 保持幂等，首次创建写 `case.created` 审计；前端新增 Detections 页面展示规则版本、ATT&CK、证据、实体和草案，不自动执行响应 |
| 29 | 检测只能一次性运行，进程重启会重复或漏处理 | 新增 `DetectionRunner` 和 `detect --watch`；checkpoint 持久化在 detection SQLite，按最大规则窗口回看迟到事件，先幂等 upsert Finding/草案再推进水位；新增 3 条运行器测试 |
| 30 | 只有事件信封，没有多源接入的受控字段边界 | 新增 IdP、EDR、网络和云审计 canonical adapters；拒绝未知字段和自由命令，统一映射实体、事件类别、证据引用和 ATT&CK 候选；新增 `normalize-source` CLI 与首条跨源攻击链测试 |
| 31 | canonical 源只能一次性导入，进程重启会重复或丢数据 | 新增 `connect-source` JSONL connector：完整行读取、文件 identity/offset 游标、事件库幂等写入、坏记录 DLQ、失败不推进游标；新增 4 条连接器测试和 1 条 CLI 测试 |
| 35 | 连接器没有可运营的源健康状态 | 新增持久化 `highwall.connector-health.v1`：最后成功时间、游标积压、重复、schema/JSON 错误、DLQ 拒绝和连续失败；新增 `source-status` 与采集器 `/healthz.connectors`，状态查询使用 SQLite 只读连接；新增 10 条平台回归测试 |
| 36 | 多个 canonical 源只能各自启动独立进程，没有统一配置和失败隔离 | 新增严格 JSON connector manifest 与 `run-connectors`：拒绝未知字段、重复 ID 和重复目标；顺序执行多源，缺源/单源异常不阻断后续源；失败源独立指数退避；新增 10 条清单、监管器和 CLI 用例 |
| 37 | 长时间运行时缺少单实例保护、持久退避、运行中断识别和 DLQ 幂等 | 新增 SQLite worker lease；连续失败数跨重启恢复；运行开始/结束和超时中断可观测；禁用源进入健康状态；DLQ 使用稳定 ID 去重；多源启动确定性错峰；`--summary-only` 移除完整路径健康对象 |
| 38 | 没有安全的通用 HTTP API 拉取路径 | 新增 `pull-http`：主机白名单、非回环 HTTPS、禁止重定向和内嵌凭据、TLS 默认校验、响应大小/超时/页数预算、环境变量 Bearer token、checkpoint、幂等 DLQ 和 429/5xx 可重试语义；新增 10 条 HTTP 契约测试 |
| 39 | Finding 只做 24 小时案件草案，无法形成跨天/跨周战役 | 新增 M3.1 `CampaignCorrelator`：默认 7 天窗口、72 小时阶段间隔、至少两个不同规则且共享实体；Campaign 持久化到 detection SQLite，`detect`/watch 自动重算；新增 `campaign`、`campaigns` CLI 与 `/api/v1/campaigns` 只读接口；新增 6 条 campaign 平台用例和 1 条 Console API 租户隔离用例 |
| 40 | Campaign 列表无法直接支撑实体关联调查 | 新增 `/api/v1/campaigns/{id}/investigation`：按 ID 读取 Finding，使用现有实体仓库组装实体快照和一跳图，列出共享实体 Campaign；图节点硬上限 201、每实体邻居上限 50；新增 1 条 Console API 图调查用例 |
| 41 | Campaign 无法进入正式案件治理流程 | 新增 `/api/v1/campaigns/{id}/promote`：仅 analyst 及以上、仅 open 状态；确定性 Case ID、幂等创建、Finding 证据数、实体范围和 ATT&CK 摘要进入案件；首次创建写 `case.created` 审计；新增 3 条权限/幂等/状态用例 |
| 42 | Campaign 证据无法按统一事件时间线回看 | 新增 `/campaigns/{id}/timeline`：Finding Evidence 去重排序，关联规则、技术、战术、来源和最大阶段间隔；新增 1 条 Console API 用例 |
| 43 | 调查图只能看一跳，无法回答“两个实体如何连接” | 新增 `/campaigns/{id}/graph/paths`：源实体必须属于 Campaign，最大深度 3、邻居≤50、扩展≤200；返回节点、边、长度和截断状态；新增 1 条路径用例 |
| 44 | Campaign 调查没有威胁情报上下文 | 新增平台 `IntelStore` 和 `intel-import`：支持 IP/domain/SHA-256、租户隔离、规范化、过期过滤和幂等 upsert；新增 `/campaigns/{id}/intel` 把指标映射回实体别名；新增 3 条平台情报用例、1 条 Console API 命中用例和配置用例 |
| 45 | Campaign 调查没有资产漏洞上下文 | 新增 `VulnerabilityStore` 和 `vulnerability-import`：按租户/资产保存 CVE、CVSS、状态、exploit/patch 标记；新增 `/campaigns/{id}/vulnerabilities`，只匹配 Campaign 的 asset/device 实体并按资产分组；新增 3 条平台漏洞用例、1 条 API 用例和配置用例 |
| 46 | 分析师无法判断两个 Campaign 是否应合并 | 新增 `/campaigns/{id}/compare/{other}`：计算实体/技术 Jaccard、时间相似度与稳定合并分，返回共享/独有上下文和 `likely_merge|related|unrelated` 只读建议；新增 1 条比较用例 |
| 47 | Campaign 只能静态 open/closed，无法安全推进调查生命周期 | 新增版本化状态机、PATCH 状态接口和 append-only transition ledger；业务状态/版本/ledger 在同一 SQLite 事务提交；冲突 409、非法转换 422；检测器重算保留人工状态；新增平台事务/冲突用例和 Console API 权限/版本用例 |
| 48 | 响应动作有执行白名单，但没有统一目录和审批前策略校验 | 新增 `highwall.response-action-catalog.v1`、`/action-catalog`、`/approvals/{id}/policy`；校验 action、目标类型、最大目标数、最低风险、TTL、不可逆风险；审批和执行均 fail closed，违规审批写 `approval.refused`；新增 3 条目录/策略/审计用例 |
| 52 | Preview 失败没有任何反馈，创建成功提示长期残留 | Preview 失败显示服务端返回的原因并提供「重试预览」入口，422 自动刷新预览失败时错误同样可见；创建成功提示在切换审批、切换状态筛选和新建草稿时清除，不再把上一条计划当成当前选中项 |
| 53 | 端到端测试复用运行中的演示实例，验收结果受运行环境影响 | Playwright 改用专用端口（API 14094、控制台 5181），`reuseExistingServer` 关闭，测试前先重建产物；演示实例与测试后端生命周期分离，同一条命令在有无演示实例时结果一致 |
| 54 | Agent 审计只能调查，无法识别策略阻断后的工具绕路 | 新增两条确定性规则：固定策略阻止同一会话的高风险资源动作后，不同工具/操作得到 allow 生成 P0，替代路径仍被阻断生成 P1；仅关联同租户、Agent、会话、策略哈希和资源哈希，5 分钟窗口；被阻断动作详情进入 Finding/CaseDraft/Campaign 证据链。新增正例、同路径、换策略、超窗和低风险反例 |
| 55 | L7 DDoS 只告警，持续过载仍会继续消耗限速器与上游预算 | 新增可配置的有界主动减载：五信号持续触发并按预算进入 shedding，在限速器和上游前拒绝非探测请求，返回 `503 + Retry-After`，写 `ddos_shed`/`HW-DDOS-1002` 审计和指标；按固定间隔放行单路恢复探测，信号恢复后自动退出。示例与 standard 配置启用；不虚假声明带宽清洗能力 |
| 54 | 持久化键直接拼接租户与主体，含分隔符的标识可能撞键 | 键的两段分别做百分号编码并转义分隔符，读取时再校验归属；新增「租户 ID 含分隔符」用例，断言不误恢复其它作用域的草稿 |
| 49 | 响应计划只能来自 fixture 或检测器，操作员无法受控创建 | 新增 `/approvals/plans/preview` 与幂等 `POST /approvals`；服务端从目录计算最低风险、规范目标、TTL、脱敏文本和最终计划哈希；同一请求 ID 同计划幂等、不同计划 409；创建写 `approval.created` 审计；新增 2 条预览/幂等/无效计划用例 |

## 3. 已知限制

- 演示模式下的案件修改、保存查询和审计日志仍保存在内存中，重启后回到初始状态。
- 2A 已加入 ClickHouse 遥测与 PostgreSQL 实体/控制面适配器；本机已用一次性
  PostgreSQL/ClickHouse 容器完成真实 schema、读路径、案件更新、保存查询和审批决策
  smoke。该验证不代表生产规模或故障演练通过。
- 2B 已把 deadline 下沉到 ClickHouse HTTP 请求和 `max_execution_time`；数据库连接层仍受
  服务端和网络栈的超时语义约束，尚未完成故障注入和长时间运行验证。
- Live 时间线当前要求归一化事件在 `extensions.case_id` 或
  `extensions.workbench_case_id` 中带案件关联；事件到案件的独立关联表和写入流程仍未实现。
- 仓库没有内置生产 EDR、IdP、防火墙或凭据轮换适配器。Live 响应执行必须由部署注入符合
  `ResponseExecutor` 协议、支持稳定执行 ID 幂等语义的适配器。
- 外部副作用完成后若进程中断或完成审计失败，执行保持 `queued`；适配器异常时记为
  `unknown`。当前在五分钟租约后允许使用同一执行 ID 重试，但尚无自动对账器和人工关闭流程。
- 移动端只保证关键信息可读，不提供完整调查操作。
- 演示模式审计仍在进程内；Live 已使用 PostgreSQL，但当前只是应用层 append-only。
  数据库管理员仍可改写记录，哈希链、WORM、独立外送和保留策略尚未实现。
- 原子管理写要求审计与控制面位于同一个 PostgreSQL 数据库，因此当前不允许独立审计 DSN。
  独立审计存储、哈希链和 WORM 需要后续通过受审计的复制/导出链路实现。
- 检测队列默认是空的；只有配置 `WORKBENCH_DETECTION_DATABASE` 并写入平台 detection
  SQLite 后才会显示 Finding。当前内置 7 条规则，包括 M2.1 的 5 条初始规则和 M7.4
  的两条 Agent 工具绕路规则；后两者只覆盖 Gateway 权威审计能够证明的窄场景，不包含
  提示注入、记忆投毒或完整 Agent 行为关联。
- 持续检测目前基于 SQLite QueryService；ClickHouse 生产源可复用 `EventQueryService` 接口，
  但尚未完成跨源 connector、调度 HA、死信重试和检测 SLO 演练。
- 连接器健康状态当前保存在本地 SQLite，尚未复制到 PostgreSQL/ClickHouse，也没有外部告警
  路由、凭据到期指标或集中连接器调度；采集器只提供只读状态汇总。
- M2.6 监管器是单进程顺序执行，不提供租约、主备选举、热加载或跨节点 HA；清单更新后需
  重启监管进程。租约已在 M2.7 修订中补齐，但跨节点主备选举和热加载仍未实现。
- M2.7 HTTP pull 不绑定 DNS 解析结果；生产部署仍需通过可信 DNS、出站防火墙和代理固定
  目标，防止白名单主机解析漂移。厂商专用字段映射、OAuth 刷新和 API 限流配额仍未实现。
- M3.1 Campaign 仍是基于 Finding、实体和有限时间间隔的关联快照，不包含人工确认、
  战役合并/拆分、跨组织归因、长期状态机或情报驱动评分；前端只提供了需求文档，尚未实施。
- M3.2 调查图是单次查询的有界快照，不提供图数据库多跳寻路、时间切片、实体合并或
  写回；图节点超过上限时按实体 ID 稳定截断，前端必须显示截断状态。
- M3.3 转案只创建 `triage` 案件，不自动确认 APT 归因、不改变 Campaign 状态，也不执行
  响应动作。Campaign 与 Case 的双向状态同步和人工合并仍是后续阶段。
- M3.4/3.5 时间线与路径是只读快照，不包含跨存储事务、多路径排序、图算法服务或
  时间切片；路径预算耗尽时只返回稳定截断结果。
- M3.6 只支持本地 IP、域名和 SHA-256 指标，不包含 STIX/TAXII、MISP、情报生命周期审批、
  自动归因或单独触发响应；情报过期依赖查询时过滤，尚无后台清理任务。
- M3.7 只提供漏洞快照上下文，不计算业务暴露分、不自动创建响应计划，也不代替漏洞管理
  系统的生命周期；漏洞数据需要外部扫描器或 CMDB 定期导入。
- M3.8 合并建议是确定性相似度，不包含人工确认、反事实分析或跨租户比较；API 不提供
  Campaign 合并写操作。
- M3.9 生命周期审计保存在 detection SQLite 的 campaign ledger，不是中央 WORM 审计；
  跨节点事务、Campaign/Case 双向状态同步和通知工作流仍未实现。
- M4.1 只实现固定动作目录和计划校验；双人审批、break-glass、自动回滚和真实厂商响应
  适配器仍未实现。M4.2 已补响应计划预览与创建，但计划编辑仍不支持。前端规划要求见
  [`APT-WORKBENCH-M4-RESPONSE-REQUIREMENTS.md`](APT-WORKBENCH-M4-RESPONSE-REQUIREMENTS.md)。
- 演示模式单租户；多租户范围校验已实现，但只有 live 模式才有多租户身份来源。

## 4. 验证命令与结果

```powershell
# 后端
cd subprojects/platform/console-api
python -m unittest discover -s tests -v      # 228 passed, 6 skipped
$env:WORKBENCH_TEST_POSTGRES_DSN = "postgresql://..."
python -m unittest tests.test_atomic_audit_postgres -v  # 6 passed against PostgreSQL
# Full suite with that DSN and the console bundle built: 234 tests run
python -m ruff check highwall_console_api tests   # All checks passed
python -m mypy highwall_console_api                 # Success: 39 source files

# 演示数据一致性
cd subprojects/platform
python scripts/build_workbench_fixtures.py --check  # fixtures are up to date

# 平台原有实现未受影响
cd subprojects/platform
python -m unittest discover -s tests -v      # 161 passed
python -m ruff check highwall_platform tests # All checks passed
python -m mypy                               # Success: 29 source files

# 前端
cd subprojects/platform/console
npm ci
npm run lint            # eslint . 无告警
npm run typecheck       # tsc --noEmit 无错误
npm run test            # 14 个文件 / 82 个用例全部通过
npm run build           # vite build 成功
npm run test:e2e        # 48 个用例全部通过（16 个场景 x 3 个视口；自带 14094/5181 专用后端，不复用演示实例）
```

Playwright 截图输出目录：`subprojects/platform/console/playwright-artifacts/screenshots/`。
该目录已被 `.gitignore` 忽略，不会进入仓库。

演示模式一条命令启动：

```powershell
pwsh subprojects/platform/scripts/start_workbench_demo.ps1
```

该脚本在没有 `console/dist` 时先执行 `npm ci && npm run build`，然后由同一个进程在
`http://127.0.0.1:14093/` 提供控制台页面和 `/api/v1` 接口。

## 5. 相关文档

- [`../subprojects/platform/console-api/README.md`](../subprojects/platform/console-api/README.md)
- [`../subprojects/platform/console/README.md`](../subprojects/platform/console/README.md)
- [`APT-M1-SERVICE-BOUNDARIES.md`](APT-M1-SERVICE-BOUNDARIES.md)
- [`APT-WORKBENCH-SOURCE-HEALTH-REQUIREMENTS.md`](APT-WORKBENCH-SOURCE-HEALTH-REQUIREMENTS.md)
- [`APT-WORKBENCH-M3-CAMPAIGN-REQUIREMENTS.md`](APT-WORKBENCH-M3-CAMPAIGN-REQUIREMENTS.md)
- [`APT-WORKBENCH-M4-RESPONSE-REQUIREMENTS.md`](APT-WORKBENCH-M4-RESPONSE-REQUIREMENTS.md)
