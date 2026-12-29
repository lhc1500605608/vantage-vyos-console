# Go 本机化后端、Guardd 与应急 TUI

日期：2026-12-28。执行《Vantage 后端 Go 本机化重构执行文档》Phase 0–4。React 前端与样式零修改：Go `vantage-api` 直接托管现有生产 `dist/`，在全新数据库上用 Chromium 完整通过既有 18 步 E2E。Node 后端保留为旧参考实现与回归基线，不再属于目标机运行栈，也不与 Go 并行写路由器。

## 1. 交付物

| 产物 | 源码 | 构建结果（gitignored 本地产物） |
| --- | --- | --- |
| `vantage-guardd` | `go/cmd/vantage-guardd`、`internal/{guard,ipc,vyos,rescue}` | 静态 Linux amd64 ELF（`CGO_ENABLED=0`、trimpath、`-s -w`） |
| `vantage-ctl` | `go/cmd/vantage-ctl` 及 guardd 共享纯逻辑包 | 静态 Linux amd64，纯英文 ASCII TUI/CLI |
| `vantage-api` | `go/cmd/vantage-api`、`internal/{config,store,model,auth,httpapi,router,changes,redact,telemetry,containers,compose,apps,ops}` | 静态 Linux amd64 + 本地 Windows amd64（仅 E2E，不部署路由器） |

- 一键构建：Linux 下 `sh go/build.sh`；本开发工作区 PowerShell `./go/build.ps1`。脚本输出到 `go/bin/linux-amd64/`，并额外产出 Windows API 供 Playwright 使用；二进制不入 Git。
- Go 模块 `module vantage`，依赖固定于 `go/go.mod`/`go.sum`：`modernc.org/sqlite`（纯 Go、无 CGO）、`golang.org/x/crypto`、`x/sys`、`x/term`、`go-webauthn/webauthn`、`yaml.v3`。
- 50 余个 Go 源/测试文件合计约 5.7 万行；涵盖 SQLite 核心表与旧数据兼容、scrypt 密码、Cookie/CSRF/分层限流、RBAC、TOTP/恢复码/WebAuthn/step-up、AES-256-GCM Vault、OIDC PKCE、所有原有 HTTP API、NetFlow/遥测、Podman 引擎、7 个声明式应用模板、Compose 编排、诊断、WoL、Tailscale 与 SPA 静态托管。
- 部署资产：[vantage-guardd.service](../deploy/go/vantage-guardd.service)、[vantage-api.service](../deploy/go/vantage-api.service)、[api.env.example](../deploy/go/api.env.example)、[install-on-vyos.sh](../deploy/go/install-on-vyos.sh)。

## 2. Guardd 事务安全模型

### 2.1 持久状态机与双层兜底

- 状态：`IDLE → PREPARED → APPLIED → PROBATION → COMMITTED | ROLLED_BACK | RESCUE_HOLD`。改配置前先落盘 `journal.json`：事务 ID、bootId、前后/基线指纹、操作摘要、origin、截止时间、重试计数、错误等；写临时文件 → `fsync` → 原子 rename。目录 `0700 root:root`，文件 `0600`，不存完整配置明文。
- 每次 API 下发启用 VyOS 原生 `commit-confirm <N> no-prompt`（默认整 2 分钟）。本地同时运行 PROBATION 探针：管理接口链路、IP、非 loopback 管理监听端口；仅当变更前正常才约束。默认每 3 秒，连续失败 5 次或截止前 10 秒未确认即回滚。公网单目标抖动不参与判定。
- Fatal/手动回滚：用固定 `/usr/bin/vbash -s` 从 stdin 执行脚本，无宿主 shell 插值；加载事务前原生 `.boot` 快照并 commit，核对运行配置规范化指纹等于 `preFingerprint` 后才执行原生 `confirm` 取消挂起的重启定时器。重试上限 2 次；仍失败则**不发 confirm**、写 `RESCUE_HOLD`，交给 VyOS 原生 commit-confirm 到期兜底并防止死循环。
- **真实 VyOS 兼容修复**：`show configuration commands` 文本不能被 `load`；快照改为从 `save /dev/stdout` 获取完整未掩码原生配置，落盘为 `.boot`，供差异展示的命令文本放仅 root 可读 `.boot.commands` sidecar。真实机上验证 `load_rc=0`。
- 正常确认：指纹核对后原生 confirm/save，滚动写 `lkg-<ts>-<tx>.boot` + sidecar/manifest，原子更新 `lkg.boot` 软链，仅保留最近 10 份。首次变更前确保有不可变 `tx-pre` 基线。
- 启动对账：同 bootId 的 APPLIED/PROBATION/WAL 继续观察或按指纹分类；跨重启只读核对当前配置与 pre 指纹，一致标 `ROLLED_BACK`，不一致标 `RESCUE_HOLD` 并告警，不覆盖串口人工救援修改。SIGTERM 绝不自动确认。
- API 侧对 `change.reverted` 误报修复：正常停服导致的 context cancellation 仅记信息日志，不写虚假的救援失败审计。

### 2.2 IPC 与最小权限

`/run/vantage/` 两个 AF_UNIX newline-JSON socket，行长度与请求大小有界；Linux `SO_PEERCRED`：

| Socket | 属主/模式 | 允许操作 |
| --- | --- | --- |
| `guardd-admin.sock` | `root:vyos` 或回退到 `vyos` 主组，`0660` | `status/journal/snapshots/diff/confirm/rollback/restore-lkg/adopt-baseline/rescue-allow-mgmt/rescue-close/restart-service` |
| `guardd-api.sock` | `root:vantage-api`，`0660` | `apply`；以及仅 origin=`api` 的活动事务 `confirm`/`rollback`。root 默认不在 API 白名单，除非显式覆盖 |

- 结构化白名单：`{op:"apply",summary,changes:[{action:"set"|"delete",path:[...],value?}]}`，最多 512 项。路径 token、值严格校验；省略 value 用于 `log`/`disable` 等无值 flag。硬拒绝 `system/service ssh/service https/pki/container` 等危险节点。Go API 写入前由 changes 引擎生成规范化操作，实时模式只通过 API socket 应用到 guardd。
- Go router 给 guardd 的事务摘要使用纯 ASCII 技术文本（如 `Vantage API change interface.description.set (1 ops)`），不把中文 UI 标题写入串口日志造成 `????`。
- 观察到的 socket 权限回退：精简 VyOS 无 `vyos` 组，guardd 自动使用 `vyos` 用户主组并记录 `socket_group_fallback`。部署必须创建 `vantage-api` 系统用户；可通过 `VANTAGE_GUARD_ADMIN_UIDS`/`VANTAGE_GUARD_API_UIDS` 在隔离测试覆盖。

### 2.3 常驻与升级持久化

- `vantage-guardd.service`：`Type=notify`、`WatchdogSec=15`、`Restart=always`、`RestartSec=2`、`StartLimitIntervalSec=0`、`OOMScoreAdjust=-900`、`GOMEMLIMIT=20MiB`。Go 主循环真实更新心跳，sd_notify 线程仅在主循环健康时每 5 秒发 `WATCHDOG=1`；启动 READY，停止 STOPPING。
- 站点相关参数不再硬编码在 unit：`EnvironmentFile=/config/vantage/env/guardd.env` 必须提供真实管理接口、管理 IP 与监听端口。`deploy/go/guardd.env.example` 给出面向生产桥接 LAN 的 `br0 / 10.233.0.1 / 22,80` 配置，安装脚本要求 staging 同时含 `env/api.env` 与 `env/guardd.env`；不要假设 `eth0` 是管理口。
- 所有持久文件收敛 `/config/vantage/{bin,web,guardd,data,env,systemd,plugins}`。安装脚本经 `/config/scripts/vyos-postconfig-bootup.script` 追加幂等受管块，保留原 VyOS 注释并在开机/镜像升级后重新安装、启用、拉起 unit；`/config` 的 overlay 持久层跨镜像保留。
- 真实实测偏差：systemd 把 guardd 调用的 `vbash`/commit/save 子进程计入同一 cgroup。`MemoryMax=32M` 基线捕获即 OOM，64M Apply 时 OOM，256M 全部故障测试通过；最终 unit 用 **`MemoryMax=128M`**（128M 亦完成整机重启验证）。guardd 自身稳态 RSS 约 **10.4–15 MiB**，远低于 25 MiB 门禁。

## 3. 纯英文应急 TUI / CLI

`vantage-ctl` 使用纯 ASCII 字符（实测原始字节最大值：纯文本诊断 122、PTY TUI 126）、无中文/Emoji/彩色依赖；`--no-color`、`TERM=vt100|linux`、80×24 串口与 `TERM=dumb`/非 TTY 的 CLI 回退。在线默认 admin socket；socket 不可达或 `--direct` 进入 Offline Rescue，直接读 `/config/vantage/guardd/snapshots/`、`/proc` 并调用 `vbash`，不依赖 guardd/API/浏览器。

四个视图（`1`–`4`、`q` 退出）：

1. **Status & Fallback**：online/offline、guard 版本/uptime、内存/基线指纹、活动 tx/摘要/倒计时、探针失败数；二次确认 `Confirm` / `Rollback Now`。
2. **Snapshots**：LKG 列表、相对当前差异预览、二次确认恢复 LKG / 采纳新基线。
3. **Rescue**：管理接口/IP、临时放行管理口的 guard 标记规则、关闭放行、重启 guardd/API/VyOS HTTP API 的允许列表。临时 accept **必须限定配置的管理接口**（例如 `br0`）与配置的端口；不能创建无入接口约束的泛化放行规则。
4. **Diagnostics**：原生 ICMP Ping、Traceroute、TCP Probe、DNS、路由表、监听端口。

非交互命令：`vantage-ctl status`、`rollback --yes`、`restore-lkg --yes`、`diag ping <host>`（以及 traceroute/tcp/dns/routes/listen）。离线写操作需 root，非 root 返回明确 permission denied。管理口临时放行/adopt/在线 API confirm 成功路径由注入测试覆盖；是否在具体防火墙策略上生效应由目标环境先验证，生产故障时仍以原生 commit-confirm、离线 LKG 恢复、串口为最后保障。临时规则覆盖接口、目的 IPv4 与端口；不覆盖 IPv6、Tailscale 或 WAN。即使管理口被错误 drop，救援规则也只在管理 LAN 入接口生效，不会把 SSH/HTTP 管理口暴露到 PPPoE/WAN。

## 4. 分阶段验收证据

### Phase 0 — 工具链与静态构建

- 本机 Go **1.27.5**（下载到 gitignored `.tmp-tools`，模块依赖 Go 1.26 最低版本）可执行。
- `vantage-guardd` 早版经 SCP 到隔离 VyOS `172.27.47.200`：`file` = ELF 64-bit x86-64 statically linked，`ldd` = not a dynamic executable，`--version` 正常。最终三二进制由 `go/build.ps1` 静态构建。

### Phase 1 — 真实隔离 VyOS 2026.11 四项故障注入

1. **误配自动回滚且无二次重启**：通过 API socket 应用良性允许路径 `firewall ipv4 output filter rule 1` drop ICMP，使可选网关探针失败。原生 `commit-confirm.timer` 激活；探针 1/5→5/5 失败；约 18 秒后 guardd 自动加载基线、指纹验证、发送原生 `confirm` 取消定时器。规则移除，LKG 仍为变更前；持续观察 3 分钟以上 bootId、PID、uptime 连续，无重启。
2. **kill -9 自拉起 + 原生兜底**：PROBATION 中 kill -9，systemd 约 3 秒内重启；日志 `reconciled result=PROBATION resumed=true`，保存截止时间/指纹，随后探针触发正常回滚并取消 timer。另一次应用后完全停掉 guardd：规则保留，原生 timer 到期 VyOS 自行重启恢复基线；新 bootId，guardd 启动对账 `boot_changed_during_transaction pre_match=true` 记 `ROLLED_BACK`，不覆盖配置。
3. **串口离线急救**：guardd 停用时 `vantage-ctl --direct` 对人工 eth0 描述漂移执行 `restore-lkg --yes` 成功恢复；真实 PTY `TERM=vt100` 80×24 捕获四视图、diff、Rescue、routes、ping，字节全 ASCII；TUI 屏幕二次确认再次恢复漂移；真实 raw ICMP 网关 4/4 reply。
4. **重启自拉起/RSS**：安装持久 unit+boot hook 后 `reboot`；新 bootId、服务 active/running、`MainPID` 新进程，`VmRSS≈10.7 MiB` <25MiB。启动早期在 `/config` 挂载前 unit 短暂重试，由 postconfig boot hook 确保最终运行。
- 实验后当时清理，临时 unit/二进制/状态/socket取消；原 boot hook SHA-256 `923b1190…` 与实验前一致，保存的配置与基线指纹一致。

### Phase 2 — 单写者

Node 运行时不再部署在目标机。Go API 是唯一业务 HTTP 后端，所有实时配置应用只通过 `vantage-api`（`vantage-api` UID）→ `guardd-api.sock` → guardd → vbash。没有 Node 与 Go 并行写路由器；Node 仅作为可重复的旧回归基线（215 后端测试仍通过）。不保留双写切换开关，避免误启动形成 split-brain。

### Phase 3 — Go API 等价迁移

- 包测试：`go test -timeout 180s ./internal/... ./cmd/...` 全绿；`go vet` 干净；`gofmt -l` 无输出。覆盖 auth/store/RBAC/MFA/WebAuthn/Vault/OIDC mock、路由解析与 demo/live change、脱敏、遥测/NetFlow/CSV、Podman/Compose、apps 安装回滚、真实加密 KV、诊断/WoL/Tailscale解析、guard 状态机/IPC/离线恢复/TUI ASCII。
- **现有 Playwright E2E 原封不动地对 Go API 通过：18/18 步，0 console/page/HTTP 错误。** `e2e/smoke.mjs` 支持 `VANTAGE_API_BIN` 启动 Windows 原生 Go 可执行文件；`E2E_TEMP_ROOT` 可指定可写临时目录。默认仍可用于旧 Node 基线。
- 旧 Node 回归：`npm run typecheck` 通过；`npm test` 215 项，214 通过、1 项 Windows 不适用 POSIX 权限跳过、0 失败。React `src/` 与全局样式未修改。

### Phase 4 — 隔离 VyOS 1GB RAM 全栈实测

部署三个静态 ELF 二进制到 `/config/vantage`、创建 `vantage-api` 用户、受保护 env、静态 dist、双 systemd unit 与 boot hook。所有操作仅在隔离实验机，最终恢复干净基线。

- **真实浏览器全栈（Chrome 1440×900，通过 SSH 本地端口转发到 VM 的 Go API）**：
  - live 管理员登录、概览及原有只读页面正常。
  - 在接口页修改 eth0 描述 → 暂存 → Dock 打开抽屉内联确认 → 应用。Go API 经受限 socket 交 guardd，真实 VyOS commit-confirm；页面显示 02:00 等待确认保护 → 点击保留更改 → guardd 原生确认保存。再通过同样 UI 恢复原描述；最终 eth0 = `VantageLab-Management`，原生配置基线 SHA-256 恢复一致。
  - Podman 引擎真实识别 **5.8.8 (API 1.44)**；浏览器真实拉取 `redis:7-alpine`，完成后结果 38.5 MB / 镜像 `bb8953020f65…`。
  - 浏览器编辑并校验 Compose `go-lab-redis`（redis:7-alpine、命名卷、`18090:6379`）→ 真实部署成功，UI `1 / 1 服务在线`、运行中、网络与命名卷实际存在（截图 [live-go-compose.png](screenshots/live-go-compose.png)）。
  - 验收后通过 Go API 真实下线并删卷、删除拉取镜像；最终 containers=0/images=0/volumes=0，仅保留 Podman 默认网络1个。临时根因：Go 引擎初连失败因 VM rootful `/run/podman` 目录 root-only；隔离测试用 rootful Podman **loopback TCP 23750 + 显式 `CONTAINER_ALLOW_INSECURE_TCP=true`**，生产模板优先 rootless API 用户 socket 或受限专用组，非 loopback 明文 TCP 仍拒绝。
- **API 停掉后的控制台自救**：`systemctl stop vantage-api` 后 `:8787` 连接失败；SSH 以 `vantage-ctl --no-color status / diag ping / diag routes / diag listen` 正常运行，IPv4 raw ICMP 4/4，所有输出 `non_ascii=0`、非法控制字节0；重启 API 恢复。此时业务 Web 完全不可用，guardd/console 独立工作。
- **整机重启**：`sudo systemctl reboot` 后新 bootId `27c44d60…`；`vantage-guardd` 与 `vantage-api` 均由持久 unit/boot hook 自动 active，NRestarts 达稳定运行，API `/api/health` live ok。重启后重新登录成功，SQLite 保留用户、Vault 可用、审计历史、变更历史（4条均为 applied、无 pending）。后续发现并修复正常关机取消恢复任务误写失败审计的问题，最终版本停止日志仅 `pending change recovery stopped during service shutdown`。
- **内存红线**：实测调优后 API unit `GOMEMLIMIT=32MiB` + `GOGC=50`（计划初值64MiB会使 API RSS≈59MiB，与 guard合计超65MiB）。最终整机重启后 RSS guard≈10.6MiB + API≈42.7MiB = **约53.3MiB**；完成多次真实操作/确认后观察到 guard≈14.5MiB + API≈44.6MiB = **约59.1MiB**，均 ≤65MiB。cgroup `MemoryCurrent` 同时观测约57–60MiB。VM 无任何 Node/nodejs 进程。
- **权限隔离**：`vantage-api` UID/GID 系统用户；SQLite、WAL、SHM均为 `vantage-api:vantage-api 0600`、目录0700；以 root 切换到 `vantage-api` 实测无法读取 `guardd/snapshots/lkg.boot` 与 `guardd/journal.json`；`/config/vantage/env/api.env` root:vantage-api0640仅服务可读；bin root0755；web root:vantage-api0750/0640。
- **实验机清理**：停止/禁用两服务，删除 `/etc/systemd/system/vantage*`、`/config/vantage`、`/run/vantage`、临时 `vantage-api` 用户、测试 Podman TCP 进程、部署包和临时 route/DNS；恢复原 boot hook（SHA-256 `923b1190…`）；保存的 `/config/config.boot` 与实验前基线同为 `4b1cd168…`；路由恢复仅 `172.27.32.0/20 dev eth0`，resolv.conf恢复 VyOS autogenerated；VyOS http-api/configd/ssh active；无 vantage/node 进程。截图保存在 `docs/screenshots/live-go*.png`。

## 5. 部署概要

```sh
# 在开发机构建 Linux 静态二进制（CGO_ENABLED=0）
sh go/build.sh    # 或工作区 PowerShell: ./go/build.ps1
# 准备 staging：bin/{vantage-guardd,vantage-ctl,vantage-api}, web/（npm run build 的 dist）, systemd/*.service,
#   env/api.env（参考 api.env.example，root:vantage-api 0640）,
#   env/guardd.env（参考 guardd.env.example，root:root 0600，真实管理接口/IP/端口）
# 在隔离目标机以 root 运行（生产部署须另行获得变更批准）：
sh install-on-vyos.sh /path/to/staging
```

安装后：`systemctl status vantage-guardd vantage-api`、`sudo vantage-ctl status`。`api.env` 里 `DASHBOARD_ADMIN_PASSWORD` 至少满足现有强密码规则；`VANTAGE_DATA_KEY` 独立备份。开发/反向代理场景可让 API 保持回环 `127.0.0.1:8787`；生产独立 LAN 配置见下节。

### 5.1 生产轻量独立配置（按真实拓扑，仅代码与示例，未部署）

针对物理生产 VyOS 拓扑做了以下适配；没有对生产主机执行安装或配置变更：

- **管理入口直接是 LAN HTTP 80**：`api.env.example` 使用 `HOST=10.233.0.1`、`PORT=80`、`COOKIE_SECURE=false`。非 root 的 `vantage-api` 仅通过 systemd `AmbientCapabilities=CAP_NET_BIND_SERVICE` 获得绑定低端口能力，不再依赖已有 nginx 占用443或另加反代。直接 HTTP 仅适用于受控管理 LAN/VPN；浏览器 WebAuthn/Passkey 在非安全上下文不可用，可用密码 + TOTP/恢复码。后续若增加 HTTPS，再切换 `COOKIE_SECURE=true`。
- **守卫与救援按真实管理接口**：`guardd.env.example` 明确 `VANTAGE_GUARD_INTERFACE=br0`、`VANTAGE_GUARD_MANAGEMENT_IPS=10.233.0.1`、`VANTAGE_GUARD_MANAGEMENT_PORTS=22,80`。默认管理端口也从开发期 `22,443` 改为 `22,80`，但生产仍必须显式配置，不依赖默认值。紧急放行规则现在包含 `inbound-interface name br0`，因此即使 WAN 上存在 PPPoE 入口或端口转发，也不会因救援规则把路由器 SSH/80 暴露到外网。此安全修复由单元测试覆盖，尚未对真实生产防火墙执行。
- **Podman 是可插拔能力而非运行前提**：生产 live 模式未显式配置 `PODMAN_HOST`、`disabled`、`off`、`none` 时默认禁用容器集成，不探测 `/run/podman/podman.sock`，不读取或控制已有 rootful 容器。此时 `/api/meta.features.containers=false`，Web 导航、命令面板与路由均隐藏 Docker 商店/Podman；直接访问 API 得到结构化503，核心概览、网络、安全、审计、MFA、Vault 等不依赖 Podman。只有明确设置专用 rootless socket（如 `PODMAN_HOST=unix:///run/user/999/podman/podman.sock`）或显式 `auto` 才启用；生产示例绝不引导连接 rootful 共享 socket。
- **最小运行依赖**：前端静态构建产物直接由 Go API 从 `/config/vantage/web` 托管，认证/会话/MFA/Vault/Compose 状态使用内建 Go 与本地 SQLite；不需要 Node、nginx、PostgreSQL、Redis、Docker daemon或外网。系统层必需仅为 VyOS 自带 `systemd` 与 `/usr/bin/vbash`；可选 NetFlow/HTTP 遥测、Tailscale、OIDC 等未启用时不参与启动。
- **验证**：后端全量 `go test`/`go vet` 通过；新增 live 禁用容器后端及元数据能力测试；真实 Chrome 对重建前端 + 原生 Windows Go API 的既有18步 E2E 全通过（demo 中模拟容器仍启用）。另用 live 模式、不可达 VyOS API、显式 `PODMAN_HOST=disabled`、无 guardd 的本机临时实例验证：服务启动成功，`features.containers=false`，导航不显示 Docker 商店/Podman，`/containers` 与 `/apps` 返回404页面，`/api/containers` 返回正常的引擎不可用快照，拉取请求503，全程未访问任何 Podman socket。

### 5.2 Docker 镜像仓库搜索与安装

仅在 `features.containers=true`（demo，或 live 显式 opt-in Podman）时启用；生产禁用 Podman 的独立模式不挂载 `/api/registry/*`，不产生任何外网请求。

- **服务端目录代理**：`GET /api/registry/search?q=…&page=…&limit=…` 访问 Docker Hub 公共搜索 API；`GET /api/registry/repositories/{namespace}/{name}` 返回规范化仓库摘要及最近标签（名称、大小、更新时间、Digest、OS/架构）。需要登录；不接收用户提供的 URL、不代理图片/描述 HTML、不处理私有仓库凭据。固定或管理员配置的 `DOCKER_HUB_API_URL`（默认 `https://hub.docker.com`，支持 HTTPS 代理/镜像目录；仅回环测试允许 HTTP），超时 `DOCKER_HUB_TIMEOUT_MS` 默认8秒，响应字节数硬上限，最多缓存128项/60秒，合并上游429/404等错误为结构化消息且不回显上游正文。
- **安装 API**：`POST /api/registry/install` 仅管理员。`repository` 限规范化 `namespace/name`，`tag` 限 OCI 标签字符；实例名与现有模板一致。可选最多16条端口映射、32个环境变量、8个命名卷。端口校验1–65535、协议TCP/UDP及重复绑定；环境变量键合法/无重复/值上限2048字符，**值不写容器标签、不写审计正文、不在已安装 DTO 回显**；命名卷仅允许 `vantage-<实例>-<短名>` 并挂载至非根绝对路径，拒绝宿主任意路径、冒号、`..`。其余限制沿用现有容器管理器：不提供 privileged/host网络/设备/任意 bind；默认 `unless-stopped`、专用 `vantage-apps` 网络、仅回环监听默认值。
- **拉取并启动**：后端先验证容器引擎可用、实例/命名卷/主机端口不与任何现有容器冲突，再通过同一个 `containers.Backend.CreateAndStart` 自动 `PullImage` 指定 `docker.io/<repository>:<tag>` 并创建启动容器。写入 `vantage.managed/app/instance/version/registry` 等标签与卷标签，在已安装列表中显示为 Docker Hub 公开镜像；可继续使用已有启停、重启、日志及卸载保留/删除命名卷。
- **网页体验**：Docker 商店新增“镜像仓库搜索”区，默认展示 `nginx` 热门结果，可搜索任意公开关键词/社区仓库并加载更多；卡片显示官方/自动构建标识、描述、拉取量、星标。管理员选镜像后看到真实标签列表、镜像大小、更新日、支持架构、Digest，并可添加多端口、隐藏输入的环境变量及命名卷，再提交拉取安装。非管理员只能浏览，引擎不可用或无 Podman 能力时按钮禁用/页面隐藏。样式沿用中性纯色、细边框、小圆角 Lucide 图标。
- **实测（2026-12-28，本机重启的新 Go Demo + Chrome）**：实际访问 Docker Hub，`nginx` 首批返回12个仓库，搜索 `redis` 返回官方 `library/redis`、拉取量/星标等；打开详情返回40个标签，默认 `latest`，展示大小56.2MB及架构/Digest。通过界面为 `library/redis:latest` 填实例 `registry-redis-e2e`、端口 `127.0.0.1:16379→6379/tcp`、环境变量 `REDIS_PASSWORD`（密码框输入）和命名卷 `vantage-registry-redis-e2e-data→/data`，提交成功后已安装列表新增 `redis @registry-redis-e2e`，CPU/内存/端口/卷正确，API返回的 settings 为空且响应无测试密码；页面零错误。该 UI 实测运行在 **Demo 模拟引擎**；真实 Podman 的本机拉取/创建路径复用既有已实测后端与 Compose/模板安装机制，本次未部署生产，也未声称已在上述物理生产机完成真实拉取。脱敏验收截图：[仓库搜索结果](screenshots/registry-search.png)、[标签及安装配置](screenshots/registry-install-form.png)、[安装完成后的实例卡片](screenshots/registry-installed.png)（密码为隐藏输入，无真实凭据）。可选 live 配置下若外网无法直连 Docker Hub，可配置 HTTPS 兼容代理或暂不启用容器功能，核心服务不受影响。

### 5.3 可验证加密备份（vantage-ctl backup）

第二轮运维闭环新增 `vantage-ctl backup create/verify/restore`：把 guardd 原生 `lkg-*.boot` 快照（或 `--snapshot` 指定保留快照）加密封装为自包含文件（`VNGBKUP1`，AES-256-GCM，scrypt salt/nonce，头部作为 AAD，内嵌源 fingerprint）；`--passphrase-file` 优先（root 0600 普通文件，`-` 读 stdin），其次 `VANTAGE_BACKUP_PASSPHRASE`，交互终端无回显提示；不支持明文口令参数。`verify` 仅内存校验、不需要 root、不写文件。`restore` 要求 Linux root + `--yes` + guardd 非活跃（WAL 无活跃事务、admin socket 不应答），恢复前自动把当前运行配置保存为原生紧急快照（优先 guardd Store 的 `tx-pre-restore-*.boot`，否则 root-only `backup-emergency/` 文件），暂存解密目标仅为 vbash `load`（0600/0700，用后即删），顺序为 `LoadCommit → 实时指纹核对 → Confirm → Save`，指纹不匹配绝不确认备份并尝试从紧急快照自动恢复；成功后不修改 guardd LKG/WAL。备份文件可由 `scp/rsync/rclone`/对象存储客户端直接离机复制，不内置云 SDK。完整命令、文件格式、失败语义、留存/校验/异地建议与安全边界见 [ENCRYPTED-BACKUP.md](ENCRYPTED-BACKUP.md)。真实 VyOS 上的 `backup restore` 尚未在真实路由器执行，仅由 fake backend 测试与 Linux 交叉编译覆盖；升级/大改前应在隔离实验环境做恢复演练。

## 6. 明确边界与未冒称完成项

- **MemoryMax 偏差**：为真实 `vbash` 子进程 cgroup 计费，guardd unit最终128M而非32M；常驻 RSS 远低于限制。API soft limit从64M降到32M并加GOGC50以达总RSS红线。数值均来自此1GB隔离VM，不同 VyOS/kernel/负载须复测。
- **系统自拉起极限**：systemd watchdog 与 OOM 保护已部署；隔离 Hyper-V 实验机没有硬件 watchdog，因此内核硬挂/固件/根盘损坏仍依赖 Hyper-V 串口/控制台。生产只读盘点看到 `/dev/watchdog0` 但运行时看门狗未启用，本次没有修改。TUI `--direct` 解决 guardd/API故障，不替代内核级救援。
- **真实机未覆盖的 Guard 管理动作**：`rescue-allow-mgmt`/`rescue-close` 真实 VyOS 防火墙语法、`adopt-baseline`、在线重启服务、rollback 失败进入 RESCUE_HOLD 的部分极端分支由注入测试覆盖，未全部作为真实故障注入。主回滚、confirm取消、kill9、native timeout重启、离线恢复、重启持久化均真实通过。
- **真实机业务范围**：Go live 主读取端点与真实接口描述 apply/confirm、真实 Podman pull/Compose、诊断已实测；未逐项对真实 VyOS 改写所有 NAT/DHCP/WireGuard/对象类型，它们由 Go 单元/HTTP 测试与 demo E2E覆盖；live 写路径统一经 guardd。
- **外部服务**：Tailscale真实 tailnet、真实广播 WoL、真实 OIDC IdP、真实硬件 Passkey 未在本次新增实测；相关解析/失败降级/模拟认证器/后端测试保留既有边界说明。WoL真实发送未向用户局域网发包。
- **Node 兼容**：现有 Node 源码/测试仍可用作参考，但不会部署到目标机；若有人自行运行旧 Node live 写路径，它不经过新 guardd。生产唯一受支持运行方式是这里的 Go 三二进制。
