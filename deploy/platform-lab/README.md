# HighWall Platform Lab

本目录是本机生产演练环境，不是生产 HA 声明。所有持久数据、日志和备份默认保存在
`D:\highwall-runtime\platform-lab`，不在源码仓库或 Docker 系统盘卷中。

## Profiles

- `core`：HAProxy、双 Console API、PostgreSQL 主备、ClickHouse。
- `observability`：Prometheus 和 Alertmanager。

只启动核心环境：

```powershell
docker compose -f deploy/platform-lab/compose.yaml --profile core up -d --build
```

再启动观测：

```powershell
docker compose -f deploy/platform-lab/compose.yaml --profile observability up -d
```

默认入口：

| 服务 | 地址 |
|---|---|
| Console API 网关 | `http://127.0.0.1:18080/` |
| Prometheus | `http://127.0.0.1:19090/` |
| Alertmanager | `http://127.0.0.1:19093/` |
| PostgreSQL 主库 | `127.0.0.1:55433` |
| ClickHouse | `http://127.0.0.1:18124/` |

HAProxy 在本机演练环境注入固定的 live 身份和演示租户。该配置只允许绑定回环端口，
不得用于真实生产入口。

## Storage

可通过 `HIGHWALL_LAB_ROOT` 修改根目录，但默认且推荐保持在 D 盘：

```text
D:\highwall-runtime\platform-lab\
  postgres-primary\
  postgres-replica\
  clickhouse-data\
  clickhouse-logs\
  backups\postgres\
  backups\clickhouse\
  prometheus\
  alertmanager\
```

PostgreSQL 副本和本机备份不能替代异机备份。生产演练必须把加密备份定期复制到移动硬盘、
NAS 或对象存储。

## Operations

```powershell
# 状态与日志
docker compose -f deploy/platform-lab/compose.yaml ps
docker compose -f deploy/platform-lab/compose.yaml logs --tail 100 console-api-1

# 完整环境核验
powershell -NoProfile -ExecutionPolicy Bypass -File deploy/platform-lab/scripts/verify-lab.ps1

# 控制面备份恢复演练
powershell -NoProfile -ExecutionPolicy Bypass -File deploy/platform-lab/scripts/drill-backup-restore.ps1

# 双 API 实例故障转移演练
powershell -NoProfile -ExecutionPolicy Bypass -File deploy/platform-lab/scripts/drill-api-failover.ps1

# 逐实例重建升级（失败自动回退）
powershell -NoProfile -ExecutionPolicy Bypass -File deploy/platform-lab/scripts/rolling-upgrade.ps1 -Mode Rebuild

# 按保存的上一版镜像显式回退
powershell -NoProfile -ExecutionPolicy Bypass -File deploy/platform-lab/scripts/rolling-upgrade.ps1 -Mode Rollback

# 停止服务但保留 D 盘数据
docker compose -f deploy/platform-lab/compose.yaml down
```

禁止使用 `docker compose down -v`，否则会删除本机持久化卷。升级状态文件保存在
`D:\highwall-runtime\platform-lab\releases\previous-images.json`。

浏览器或命令行访问网关时会由 HAProxy 注入 `x-live-user`、`x-forwarded-role` 和
`x-forwarded-tenant`。不要从外部网络发布这些端口。

可选的安卓旁路探针见 `deploy/android-probe/`。它使用独立的本机只读代理和防火墙规则，
不要把 `18080` 管理入口绑定到局域网。

Alertmanager 的 Webhook 接收端是可选的安卓手机。复制 `.env.example` 为 `.env`，把
`HIGHWALL_PHONE_ADDRESS` 设为受信任局域网内的手机地址；Token 文件放在
`<HIGHWALL_LAB_ROOT>\alertmanager\phone-webhook-token`，并同步到手机 Termux 的私有目录。
`.env` 和 Token 均不进入 Git。

网关混合负载测试：

```powershell
# 1 分钟快速验证
powershell -NoProfile -ExecutionPolicy Bypass -File deploy/platform-lab/scripts/soak-gateway.ps1 `
  -DurationMinutes 1 -IntervalMilliseconds 250

# 8 小时稳定性测试
powershell -NoProfile -ExecutionPolicy Bypass -File deploy/platform-lab/scripts/soak-gateway.ps1 `
  -DurationMinutes 480 -IntervalMilliseconds 1000
```

结果写入 `<HIGHWALL_LAB_ROOT>\drills\gateway-soak-*.json`。

网关对后端禁用连接复用，使用 1 秒连接超时、1 秒健康检查、连续 2 次失败摘除和跨实例重试。
修改这些参数后必须重新运行 `drill-api-failover.ps1`。

## Boundaries

本地 PostgreSQL 副本用于验证复制与恢复逻辑，不能证明主机断电或磁盘损坏下的自动故障切换。
ClickHouse 和消息总线三节点演练应在内存允许时单独启用，不与全部观测组件长期同时运行。
当前 Alertmanager receiver 是无通知对象的本地 sink，Grafana 面板也未包含在本机 lab 中。
