# HighWall M6.1 厂商侧模块兼容性验证

## 1. 本轮结论

Linux 轻量传感器已在隔离 Ubuntu 24.04.5 环境中以非 root 用户独立运行，并完成
`JSONL -> canonical connector -> ClickHouse -> Workbench query` 闭环。厂商主机不需要
安装 Python、Docker、Node、PowerShell、ClickHouse、PostgreSQL 或平台核心。

## 2. 测试环境

- 发行版：D 盘独立的 `highwall-vendor-ubuntu` WSL2 发行版，由基础
  `ubuntu:24.04` rootfs 导入。
- 基础镜像检查：没有 Docker、Python、Node、PowerShell、Git 和 curl。
- 运行用户：普通用户 `vendor`，不是 root。
- 厂商侧安装：只有 `/opt/highwall/linux-sensor/poll-processes.sh`。
- 运行依赖：Bash、`/proc`、awk、GNU coreutils。
- 数据输出：`/home/vendor/highwall/linux-edr.jsonl` 和本地状态键文件。

## 3. 验证结果

1. 首次基线运行：`emitted=0 remaining_new=0 state_keys=7`。
2. 第二次增量运行：`emitted=2 remaining_new=0`。
3. 两个事件包含经过截断摘要的设备、用户和命令行标识，以及清理后的进程和父进程名。
4. 平台侧 ClickHouse connector：`accepted=2 duplicate=0 dead_letters=0 state=healthy`。
5. Workbench 查询：`source_id=linux-process`、`tenant_id=tenant-demo`、
   `event_class=process_activity` 查回 2 条事件。

## 4. 资源与失败边界

- 传感器输出文件默认 50 MiB 硬上限，达到上限时失败关闭且不推进状态。
- 状态文件只保留当前/已选进程身份键，不使用平台数据库或网络连接。
- Windows 版本已实测输出上限保护；Linux 版本使用同一限制逻辑，仍需在 Linux 大流量条件
  下补充压力测试。

## 5. 尚未证明

- WSL2 与 Windows 共享内核，不是独立 Linux 虚拟机，不能替代内核、systemd、企业 GPO、
  安全基线、真实网卡和企业 EDR 冲突测试。
- Windows 传感器仍必须在干净 Windows 虚拟机中复验；当前没有 Windows ISO，尚未创建该 VM。
- 这不证明跨主机高可用或生产发布准入。

## 6. 对模块化目标的含义

厂商侧可以只部署单个传感器文件并输出标准事件，平台侧决定直接写 ClickHouse、转发到
对象存储还是离线导入。手机、ClickHouse、消息总线和控制台都不是 Linux/Windows 厂商
传感器的运行前置条件。
