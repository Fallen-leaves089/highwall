# HighWall M6.1 厂商侧模块兼容性验证

## 1. 本轮结论

Linux 与 Windows 传感器分别在不共享故障域的隔离环境中，以普通用户独立运行，并完成
`JSONL -> canonical connector -> ClickHouse -> Workbench query` 闭环。厂商主机不需要
安装 HighWall 平台、Python、Docker、Node、ClickHouse、PostgreSQL 或消息总线。

Linux 证据来自无平台组件的隔离 Ubuntu rootfs；Windows 证据来自微软官方评估镜像安装的
干净 VMware 虚拟机。两者结论不能互相替代。

## 2. 测试环境

### 2.1 Linux

- D 盘独立的 `highwall-vendor-ubuntu` WSL2 发行版，由基础 `ubuntu:24.04` rootfs 导入。
- 基础镜像没有 Docker、Python、Node、PowerShell、Git 和 curl。
- 运行用户为普通用户 `vendor`，不是 root。
- 厂商侧只有 `/opt/highwall/linux-sensor/poll-processes.sh`。
- 运行依赖为 Bash、`/proc`、awk、GNU coreutils；输出为本地 JSONL 和状态键文件。

### 2.2 Windows

- 镜像使用微软官方 Windows 11 Enterprise Evaluation 26H2 en-US 评估 ISO，大小
  7.66 GiB；下载后 SHA-256 与微软公布值一致。
- VMware Workstation 17.6.1 中新建 4 vCPU、4 GiB 内存、NAT 网卡的独立 VM，并安装到
  全新的 75 GiB 稀疏虚拟盘。镜像与 VM 只保留在 D 盘运行目录，不属于源码或发布包。
- 测试用户为 `HIGHWALLVENDOR\vendor`，摘要记录 `is_admin=false`；管理员账户只用于
  OOBE 后的本地编排。
- 产品源码位于可独立公开为仓库的 `deploy/windows-sensor/` 项目。固定安全核心与可替换的
  Win32 采集适配器分离，发布脚本生成一个自包含快照发布件和一个可选高权限事件发布件；
  临时测试器不是传感器或发布包的一部分。
- 环境清点未发现 Python、Python 3、Node、Docker、Git、`psql`、`clickhouse-client`
  或 PowerShell 7；未发现 Docker、ClickHouse 或 PostgreSQL 服务。Windows 11 自带的
  `curl.exe` 和 `wsl.exe` 启动器入口仍存在，但没有安装或运行 HighWall 平台组件。

## 3. 验证结果

### 3.1 Linux

1. 首次基线运行：`emitted=0 remaining_new=0 state_keys=7`。
2. 第二次增量运行：`emitted=2 remaining_new=0`。
3. 两个事件包含经过截断摘要的设备、用户和命令行标识，以及清理后的进程和父进程名。
4. 平台侧 ClickHouse connector：`accepted=2 duplicate=0 dead_letters=0 state=healthy`。
5. Workbench 查询：`source_id=linux-process`、`tenant_id=tenant-demo`、
   `event_class=process_activity` 查回 2 条事件。

### 3.2 Windows

1. 0.1.1 基线运行退出码 0，耗时 7.62 秒，峰值工作集 117,956,608 字节（112.49 MiB）。
2. 增量运行退出码 0，耗时 4.59 秒，峰值工作集 129,687,552 字节（123.68 MiB）。
3. 测试器创建的 `cmd.exe` PID 9608 被传感器实际采集到；摘要
   `created_child_seen=true`，输出 11 条事件、4,270 字节。
4. 事件包含哈希化设备、用户、父进程名、进程名和命令行摘要，不包含原始命令行。
5. 平台侧独立 source `windows-process-vm` 导入结果：
   `accepted=10 duplicate=0 dead_letters=0 schema_errors=0 backlog=0`。
6. ClickHouse 中按该 source 查回 10 条；Workbench
   `source_id=windows-process-vm`、`event_class=process_activity` 同样匹配 10 条，并包含
   `cmd.exe` 事件 `evt_3068c932fb059924ffc9221c9ef5c5dd`。
7. 历史事件在次日导出验证时显示 connector `stale`，原因是事件时间距导入时间约 24.7 小时；
   游标在文件末尾、积压为 0，导入和查询本身成功。
8. 0.1.1 在另一台全新 Windows 11 VM 中再次通过非管理员快照测试，并验证可选的高权限
   事件模式：`Win32_ProcessStartTrace` 捕获了立即退出的唯一探针进程，输出 5 条契约事件，
   输出上限耗尽时失败关闭。事件模式不给普通用户自动赋权。

## 4. 资源与失败边界

- 传感器输出文件默认 50 MiB 硬上限，达到上限时失败关闭且不推进状态；状态文件只保留
  当前/已选进程身份键，不连接平台数据库或网络。
- Windows 传感器是进程快照轮询，不是内核 EDR 驱动。每次轮询启动内置 PowerShell 5.1，
  本次 VM 实测峰值为 112.49-123.68 MiB，高于模块默认 100 MiB 目标。它满足单脚本、
  零额外运行时安装的兼容目标，但资源目标仍有优化空间。
- 0.1.1 将所有者查询限制到选出的新事件，高进程数开发机单轮从约 40-60 秒降到
  0.6-1.4 秒；可选事件模式补足短寿命启动覆盖，但需要受控管理员或委派 WMI 事件权限，
  且进程已退出时无法伪造用户和命令行哈希。
- 该实现没有常驻服务、端口、内核驱动或系统日志配置写入，失败时不会把模拟数据冒充真实数据。
- 当前只验证一次首次登录中的基线和增量采集，未覆盖长时间运行、高进程 churn 或时钟回拨。

## 5. 尚未证明

- WSL2 与 Windows 共享内核，不是独立 Linux 虚拟机，不能替代内核、systemd、企业 GPO、
  安全基线、真实网卡和企业 EDR 冲突测试。
- VMware 单机验证不代表物理 OEM 设备、域策略、不同 Windows 补丁级别或企业安全软件兼容。
- Windows 快照轮询峰值仍超过 100 MiB 目标，因此暂不能把它宣称为满足低资源预算的最终
  生产传感器；需要继续评估事件订阅或原生轻量采集实现。
- 这不证明跨主机高可用、自动升级、回滚或生产发布准入。

## 6. 对模块化目标的含义

厂商侧可以只部署单个传感器文件并输出标准事件，平台侧决定直接写 ClickHouse、转发到
对象存储还是离线导入。手机、ClickHouse、消息总线和控制台都不是 Linux/Windows 厂商
传感器的运行前置条件。公开项目允许厂商替换采集适配器，但正式部署仍必须使用签名、
校验和固定的单文件发布件、只读安装目录、低权限账户、受保护的数据 ACL、代码完整性
策略和失败告警；Windows 端仍需在后续版本解决实测峰值高于 100 MiB 的资源差距。
