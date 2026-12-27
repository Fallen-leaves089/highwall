# HighWall Windows 进程传感器

本目录本身即可作为独立公开仓库的根目录。它轮询有界 Windows 进程快照，并输出
`highwall.apt.source.edr.v1` JSONL 事件。运行只依赖 Windows 自带 PowerShell 5.1 和
CIM `Win32_Process`，不需要 HighWall 平台、Python、Docker、Node、ClickHouse、
PostgreSQL、网络、管理员权限或内核驱动。

> 该模块提供进程可见性，不等同于杀毒引擎、EDR 驱动或阻断控制。部署时必须同时落实
> [部署加固清单](docs/DEPLOYMENT-HARDENING.md)。

## 独立项目结构

- `sensor.json`：项目、入口、依赖、限制和参考测量值。
- `poll-processes.ps1`：兼容旧调用路径的入口。
- `src/HighWall.ProcessSensor.ps1`：固定的归一化、脱敏、输出和状态核心。
- `src/adapters/Win32Process.psm1`：厂商可替换的采集适配器。
- `schema/process-event.schema.json`：公开事件契约。
- `scripts/build-release.ps1`：可复现的单文件发布构建。
- `examples/`：示例事件和可选的平台侧连接器清单。
- `tests/verify-sensor.ps1`：不依赖第三方模块的契约与安全回归。
- `docs/`：输出契约、改造指南、部署加固和验证边界。

## 快速运行

默认数据位于 `%LOCALAPPDATA%\HighWall\WindowsProcessSensor`。

```powershell
# 首次基线，不输出已有进程
powershell -NoProfile -ExecutionPolicy Bypass -File .\poll-processes.ps1

# 指定有界数据路径，一次性验证
powershell -NoProfile -ExecutionPolicy Bypass -File .\poll-processes.ps1 `
  -Output .\runtime\windows-edr.jsonl `
  -StateFile .\runtime\windows-process-state.json `
  -IncludeExisting -MaxEvents 20
```

厂商改造完成后生成单文件部署件：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-release.ps1
```

输出为 `dist\HighWall.ProcessSensor.ps1`，但该构建产物不入库。生产环境只部署签名后的
单文件，不直接运行可被运行时账户修改的源码目录。

## 厂商改造与发布门禁

厂商应只替换 `src/adapters/Win32Process.psm1`，保留协议投影、原始命令行不落盘、输出上限、
失败关闭和原子状态推进。改完必须运行：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\verify-sensor.ps1
```

不产生真实持久化和外部破坏的对抗模拟：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\adversary-simulation.ps1 `
  -ReleasePath .\dist\HighWall.ProcessSensor.ps1
```

它覆盖长/短寿命侦察、注册表变更可见性、进程突发、输出耗尽、损坏状态和发布文件篡改；
不会窃取真实凭据、连接外部目标或实施横向移动。

正式部署还必须满足：签名且不可由运行时账户修改的代码、只读安装目录、独立低权限账户、
输出/状态 ACL、WDAC/AppLocker 或等价完整性策略、即时采集以及失败/积压/陈旧告警。
详见 [厂商改造指南](docs/VENDOR-ADAPTATION.md) 和
[部署加固清单](docs/DEPLOYMENT-HARDENING.md)。

## 已验证边界

参考版在干净 Windows 11 Enterprise Evaluation VM 中以非管理员 `vendor` 用户运行，成功
采集创建的 `cmd.exe` 子进程并输出 10 条事件。基线和增量轮询峰值分别为 111.62 MiB、
115.34 MiB，高于 100 MiB 模块目标；它满足单脚本、无全家桶依赖，但资源占用仍需后续优化。

许可证为 Apache-2.0，见 `LICENSE` 和 `NOTICE`。
