# Vantage — VyOS Network Console

面向 VyOS 的自托管中文 Web 控制台。它把 OpenWrt / iKuai 风格的日常网络管理体验，与流量审计、风险会话研判、防火墙编排和可回滚的安全变更流程放在同一个界面里。

> **当前状态：v0.1.0。** `demo` 模式是完整可交互的持久化模拟路由器；`live` 模式通过 VyOS HTTP API 读写真实配置，已在隔离的 Hyper-V 实验机 **VyOS 2026.11（scutum）** 上完成真实读写、确认保存与超时回滚验收。尚未在物理硬件或其他 VyOS 版本（含 1.5.x）上验证，旧版本兼容路径仅由自动化模拟测试覆盖。两种模式的边界见[实时模式与限制](#实时模式与限制)。

> **本机 Go 后端（2026-12-28）**：新增独立故障域的静态 Go 三件套 `vantage-guardd` / `vantage-ctl` / `vantage-api`，Go API 已承接现有 API、SQLite、RBAC/MFA/Vault/遥测/Podman/Compose 并直接托管本 README 所用同一份 React `dist/`，完整通过既有18步浏览器 E2E。目标 VyOS 部署不再运行 Node.js；第1GB隔离实验机实测 guardd+API 总常驻 RSS约53–59MiB。Guardd 原生 VyOS commit-confirm、自动回滚、kill -9 自拉起、纯英文ASCII应急TUI/CLI、重启持久化均已完成故障注入并恢复干净基线。**生产轻量配置**：live 模式默认不连接任何容器引擎，Podman 为显式可选能力；API 可非特权绑定管理桥 TCP 80 直接提供全部内置功能，不依赖 nginx、Node、PostgreSQL、Redis 或 rootful Podman；临时救援规则只允许从配置的管理接口进入，不会放行 WAN。部署、证据与边界见 [Go 本机化后端、Guardd 与应急 TUI](docs/GO-NATIVE.md)。

> **Docker 镜像仓库搜索与安装**：启用可选容器能力后，Docker 商店可直接搜索 Docker Hub 公共仓库、查看官方/社区标识、拉取量/星标、镜像标签、大小、架构与 Digest；管理员可从搜索结果选择标签，填写实例名、监听地址、端口映射、环境变量和命名卷，由服务端代理查询并由本机 Podman 拉取安装，随后沿用已有实例启停、重启、卸载与命名卷清理流程。搜索默认只访问服务端配置的 Hub API（有界超时/缓存/响应大小），浏览器不直连外网；生产核心在 Podman 禁用时完全不请求镜像仓库。详见 [GO-NATIVE.md 的镜像仓库章节](docs/GO-NATIVE.md#52-docker-镜像仓库搜索与安装)。

> **生产加固第一波（2026-12-29）**：防火墙规则现无损表达/保护入站接口、连接状态、限速、ICMP及只读IPv6；不能安全重建的现有规则整条锁定只读，伪造编辑也会被后端拒绝。live 接口/内核双栈路由/主机健康（内存、磁盘、温度、EDAC、systemd）、Kea活动租约、ARP/邻居终端与DNS实测已接入，缺失值明确显示未采集；演示模式与旧字段保持兼容。详见 [生产第一波验收记录](docs/PRODUCTION-WAVE1.md)。

> **生产运维第二波（2026-12-29）**：新增可选 HTTPS Webhook 外发告警（HMAC签名、SQLite持久重试/冷却、主机内存/磁盘/温度/EDAC阈值、变更失败/回滚信号、管理员状态/测试/立即采样与系统页运维卡片）；新增纯ASCII `vantage-ctl backup create/verify/restore`，对原生LKG配置做AES-256-GCM+scrypt可验证加密、防篡改、安全离线恢复与紧急快照。告警默认关闭、通过root env配置；备份离机由管理员用现有文件工具完成，真实VyOS恢复仍待隔离VM演练。详见 [第二波验收记录](docs/PRODUCTION-WAVE2.md) 与 [加密备份手册](docs/ENCRYPTED-BACKUP.md)。

> **生产运维第三波（2026-12-29）**：guardd API socket新增严格只读状态，外发告警现可直接观测`RESCUE_HOLD`、`ROLLED_BACK`、`COMMITTED`并与数据库回退信号去重/降级；`vantage-ctl backup run/list/verify-all/prune`支持批处理、原子manifest、锁与安全保留；NAT页以完整只读表展示全部Source NAT规则、禁用项、MASQUERADE/固定地址转换、未知结构与多WAN配置摘要，明确Source NAT不可写，DNAT仍按原流程可管理。详见 [第三波验收记录](docs/PRODUCTION-WAVE3.md)。

> **All-in-one 第五阶段第一波（2026-12-30）**：完成隔离 iKuai V4 只读多拨/分流基准文档；新增 `GET /api/wan` 与“WAN / 多拨”只读态势页（多 PPPoE 会话配置+内核运行态、动态双栈地址、默认出口、健康/速率/错误、通用版本/拨号语法证据与只读负载均衡投影，凭据绝不回显，明确尚不开放拨号写入）；Web 加密备份可通过 guardd 特权桥接由管理员执行状态查看、立即备份、纯内存校验和下载密文，恢复仍仅CLI，口令仅留root环境；已在隔离真实 lab 验证立即备份、保留3轮转与密文下载一致性（纠正裸版本号兼容，临时口令已清除）。详见 [第五阶段记录](docs/PRODUCTION-WAVE5.md)、[iKuai基准](docs/IKUAI-BENCHMARK.md)。**第六波（同日晚些时候）**开放现有 PPPoE 会话的受控窄写入：仅说明、MTU与启停，经变更中心与 guardd 白名单/提交确认/超时回滚；不接触认证凭据、不新增/删除、不写负载均衡，详见 [现有PPPoE会话受控写入](docs/PRODUCTION-WAVE6.md)。已在隔离lab对默认禁用的可丢弃会话真实验证暂存、应用、确认、配置/凭据保留、超时自动回滚，以及受控启用后禁用回原状态；未验证成功拨号或业务切换，测试配置已从运行/启动配置清除。**第七波**修复真实新版 VyOS IPv6 `protocol ipv6-icmp` 与 `icmpv6` 节点的只读识别，仍不开放 IPv6 写入，详见 [IPv6 ICMPv6兼容修复与阶段清单](docs/PRODUCTION-WAVE7.md)。**生产最小化测试（2026-12-30）**已在用户授权下部署到生产管理 LAN、完成只读态势与移动线说明字段受控修改/恢复；测试中发现并修复 guardd 对提交脚本失败被 CLI 掩盖时误报 applied 的严重缺陷，并增加显式 MRU 的 MTU 预检约束；联通线始终未修改。生产访问方式、结果、历史异常记录与剩余风险见 [生产测试报告](docs/PRODUCTION-TEST-2026-12-30.md)；后续生产加固见 [生产加固记录](docs/PRODUCTION-HARDENING-2026-12-30.md)（API key 轮换与旧 key 撤销、真实加密备份、boot hook 持久化、历史误报标注与 watchdog 评估）。

![Vantage 概览](docs/screenshots/overview-light.png)

## 目录

- [核心能力](#核心能力)
- [Go 本机后端、Guardd 与应急 TUI](docs/GO-NATIVE.md)
- [快速开始：演示模式](#快速开始演示模式)
- [变更安全模型](#变更安全模型)
- [实时模式与限制](#实时模式与限制)
- [流量审计与遥测接入](#流量审计与遥测接入)
- [安全设计](#安全设计)
- [配置项](#配置项)
- [测试与验收](#测试与验收)
- [项目结构](#项目结构)
- [界面预览](#界面预览)
- [OpenWrt / 防火墙功能差距与路线](docs/FEATURE-GAP-ANALYSIS.md)

## 核心能力

| 模块 | 能做什么 |
| --- | --- |
| **概览** | 实时上下行吞吐与趋势、接口状态、在线终端、今日拦截、系统健康、应用排行、最近安全事件；1 小时 / 24 小时切换；浅色与深色主题。 |
| **接口管理** | 查看以太网与 WireGuard 接口的地址、链路状态、速率、利用率、MTU、收发计数与错误；暂存接口描述修改。 |
| **路由管理** | 查看默认网关与静态路由；新增、启停、删除静态路由，带 CIDR 规范化、下一跳校验与重复检测。 |
| **NAT 与端口转发** | 管理目的 NAT（端口转发）与源 NAT（MASQUERADE）视图；新增时预览匹配流量，校验接口、端口冲突与来源限制。 |
| **DHCP 与 DNS** | 活动租约与历史租约、地址池利用率、静态地址分配、DNS 上游健康与延迟；新增 / 删除静态保留。 |
| **终端设备** | 按在线状态、接入类型、名称、IP、MAC、厂商搜索；查看设备画像与最近会话；一键暂存隔离 / 解除隔离。 |
| **流量审计** | 按终端、域名、IP、应用、类别、风险、处置动作检索会话；查看风险判定说明与流量统计；应用洞察、热门域名、终端排行；CSV 导出；保留周期与域名采集策略。 |
| **防火墙** | 转发 / 入站 / 出站三条链；新增、原地编辑、复制、启停、删除规则；`any / tcp / udp / tcp_udp / icmp`；端口支持单端口、`start-end` 范围与逗号列表（最多 16 项）；可按地址/网段/端口/MAC **对象**引用匹配条件；受控修改链默认动作；托管的安全/隔离规则禁止直接编辑；完整 diff 与命中日志开关。 |
| **防火墙对象库** | 新建、编辑成员/描述、删除、搜索与按类型筛选四类可复用对象：IPv4 地址/范围 `address-group`、IPv4 CIDR `network-group`、端口/范围 `port-group`、单播 MAC `mac-group`。自动去重规范化、检查类型匹配、统计被规则引用次数并阻止删除仍在使用的对象；所有变更走暂存/应用确认。 |
| **网络诊断** | Ping（1–4 次，统计丢包与 RTT）、Traceroute（最多 16 跳）、DNS（A/AAAA/CNAME/MX/TXT/NS）、TCP 端口握手探测，以及 **Wake-on-LAN 魔术包唤醒**（可指定定向广播，限速/审计、UDP 无回执明示）。demo 返回明确标注的确定性模拟结果；live 由控制台主机真实执行（非路由器本机），支持 Windows 本地化输出解码、超时/缺失命令降级、管理员/操作员权限、每来源限速与操作审计。 |
| **Docker 商店** | 面向 Podman 引擎的 Docker 镜像应用商店：搜索/分类、模板镜像本地就绪状态与体积、服务健康/离线状态、实例 CPU/内存、端口、打开网页、启停/重启/卸载（默认保留命名卷）、密码型 env 不回显、插件重扫。**新安装端口默认只绑定 `127.0.0.1`**；管理员可在安装时显式选择指定内网 IP 或 `0.0.0.0`，后者显示 DNAT 绕过 VyOS INPUT 防火墙的风险。支持 `CONTAINER_PUBLIC_HOST` 独立访问主机名。后端是安全声明式 `.vapp.json`，不是 ipk/apk/LuCI 执行器。内置 AdGuard Home、Nginx Proxy Manager、Uptime Kuma、Home Assistant（非特权安全版）、File Browser（上游已归档，非生产首选）、Syncthing、Tailscale userspace。 |
| **Podman 管理** | **Podman-first，兼容 Docker API** 的完整服务台：容器在线/健康状态、实时日志、启停/重启/删除；镜像列表、手动拉取任意公开镜像（异步进度/去重/错误显示）、未使用/悬空清理；网络、子网/网关、命名卷。**存储占用**展示已知镜像/可写层/卷合计、分段比例与可回收估算；引擎未报告的项明确“未报告”，不伪造宿主磁盘容量或 HTTP 健康探测。托管/非托管容器按细粒度授权控制，非管理员视图脱敏命令行密钥、宿主挂载路径和引擎端点。 |
| **Compose 栈** | Podman 管理中的原生多容器编排：3 个示例、YAML 编辑与预检、按 `depends_on` 拓扑部署（镜像/端口/环境变量/命名卷/网络/restart/command/entrypoint/healthcheck/labels）、服务级在线与健康、栈启停/重启、编辑后重新部署保留数据卷、下线可选保留/删除卷。隐式端口默认 `127.0.0.1`；示例含占位密码，未修改会被拒绝直接部署。安全子集拒绝 privileged/host 网络/宿主 bind/设备/构建等，不调用宿主 compose 命令、不经 shell。部署/重部署/下线串行互斥；配置了 `VANTAGE_DATA_KEY` 时 Compose YAML 以 AES-256-GCM 加密落盘。 |
| **用户与权限** | `/admin/users` 多用户管理：管理员可创建 `admin/operator/viewer`、调整角色、编辑细粒度授权、重置密码、启用/停用账号、查看 MFA 状态并重置丢失的身份验证器，查看活跃会话数；权限变更按请求从数据库重载立即生效，禁用/改角色/重置密码撤销会话。保护自身与最后一个启用的管理员。所有用户/权限变更写审计且不含密码。 |
| **密钥库 · Compose Secrets** | `/admin/secrets` 独立加密保险库：AES-256-GCM + `VANTAGE_DATA_KEY` 域分隔加密；值只写不读、支持多行 PEM 粘贴且保存即清空、列表仅元数据；Compose environment 使用 `${SECRET:name}`，部署/重部署时仅在内存解析注入，数据库 YAML 只保留引用；轮换后 redeploy 生效，被引用的密钥禁止误删。创建/轮换/删除均审计且永不记录明文。 |
| **账户安全 · TOTP / Passkeys / 恢复码** | `/account/security` 支持标准 TOTP（SHA1/6位/30秒）与 WebAuthn Passkeys（`@simplewebauthn`）。Passkey 可登记/重命名/密码确认移除，支持无密码 discoverable 登录及密码后的通行密钥第二步。启用 TOTP 或首个 Passkey 时一次性显示10枚高熵恢复码（只存哈希，可用于密码后挑战恢复）；高风险 Apply 支持 TOTP 动态码或 Passkey step-up 两分钟单次动作令牌，保留更改无需第二码。 |
| **强制 MFA 与 OIDC SSO** | `MFA_ENFORCEMENT=optional\|admins\|privileged\|all`：未满足账号仍可登录但仅能访问账户安全自助绑定，其余 API 返回 `MFA_ENROLLMENT_REQUIRED`。通用 OIDC Authorization Code + PKCE S256，手动校验 RS/ES/EdDSA JWT、nonce/aud/iss/exp，可选自动供应与管理员邮箱/组初始映射，默认禁用。 |
| **外部密钥与轮换** | `VANTAGE_KEY_PROVIDER=env\|file\|vault-kv` 启动获取主密钥（支持 HashiCorp Vault KV v2、私有 CA/namespace，失败关闭）；`npm run rotate-data-key` 在停服备份后事务重加密 Compose/Vault/TOTP 密文并清理旧明文页，错误整体回滚。 |
| **严格中性色 UI** | 全站移除渐变（含 SVG 品牌/图表/登录）、毛玻璃、外发光/投影；暖米白/纯白+炭黑+细灰边界，单一低饱和森林绿强调，Lucide 图标，左对齐层级排版，按钮/输入5px、卡片≤8px。信息架构按控制台规范重构：零英文装饰 Eyebrow、顶栏唯一环境状态、子页紧凑统计条或表格计数、最多一层主卡片、渐进披露表单、右下角最多2条 Toast、变更抽屉内联确认。保留浅/暗主题与移动响应式，详见 [UI 信息架构重构](docs/UI-REFACTOR.md)。 |
| **远程接入 · WireGuard** | 管理已有 VyOS WireGuard 接口的客户端对等端：公钥、Allowed IPs（IPv4/IPv6 CIDR）、Endpoint、Keepalive、描述；新增/完整编辑/删除走变更中心。接口私钥仅用于派生公钥并以真实 X25519 校验，**不回显、不入库、不进 diff/审计**；已有 PSK 保持且不回显。实时握手/流量未采集时明确显示为空。 |
| **远程接入 · Tailscale** | 只读专用面板：同机通过固定无 shell 命令 `tailscale status --json` 读取 backend 状态、tailnet/MagicDNS、本机与对等端在线、握手、收发流量、relay、路径与密钥到期时间；未安装/不可达明确报不可用，不提供危险的远程断开/登录操作，不保存 auth key。 |
| **安全中心** | 安全态势评分、纵深防护控制项、威胁事件研判与处置建议、一键封禁来源 IP（同时写入转发与入站链）、活动封禁列表、解除封禁、事件已处理 / 待处理。 |
| **系统与变更** | 设备信息、服务状态、资源使用、流记录与审计条目统计；操作审计日志与运行配置快照仅管理员可见，快照中的密码、API Key、预共享密钥与容器环境变量自动脱敏，可复制与下载。 |
| **全局体验** | 侧栏导航、Ctrl / Cmd + K 全局搜索并深链到终端 / 规则 / 路由 / 会话、通知面板、变更中心、倒计时保留条、响应式移动端抽屉、无障碍标签与键盘 Esc 关闭浮层。 |

## 快速开始：演示模式

要求 **Node.js ≥ 22.13**（使用内置 `node:sqlite`，无需单独安装数据库）。

```powershell
npm install
npm run build
npm start
```

打开 <http://127.0.0.1:8787>。首次启动会在 `data/vantage.sqlite` 中创建演示数据；删除 `data/` 目录后重启即可恢复初始状态。`npm start` 与 `npm run dev` 会自动读取项目根目录的 `.env`（可选）；可先复制 `.env.example` 为 `.env`。

开发模式（前端 Vite 热更新在 5173，API 代理到 8787）：

```powershell
npm run dev
```

演示账号：

| 角色 | 用户名 | 密码 | 权限 |
| --- | --- | --- | --- |
| 管理员 | `admin` | `admin` | 暂存、放弃、应用、确认保留、处理事件、修改审计策略、全部写操作 |
| 操作员 | `operator` | `ops-demo` | 默认 `containers.managed.operate`：暂存变更、放弃自己的暂存、处理事件、修改审计策略、托管容器/栈/应用启停重启与日志；**默认不能应用/确认、读取 Compose YAML、部署或管理宿主非托管容器**。管理员可按最小权限逐项额外授权，也可取消操作员默认项。 |
| 只读访客 | `viewer` | `view-demo` | 默认无附加权限，只读浏览与导出；管理员可显式授予 `containers.managed.operate`、`containers.unmanaged.read` 等允许给访客的权限，其余高危权限不可授予。 |

> 实时模式正常重启 **保留** UI 创建的用户与会话，只确保引导管理员存在；仅 demo→live 迁移时清除所有旧演示账号/会话。引导管理员来自 `DASHBOARD_ADMIN_*`，若环境密码改变只更新该账号并撤销其会话。内置 demo 管理员仍为 `admin/admin`。

> **演示模式的所有路由器状态、吞吐、终端、租约、事件和风险标签都是确定性合成数据，不会连接或修改任何真实网络设备。** 登录页和侧栏始终显示「演示模式 / 演示环境」标识。
>
> **安全提示：** 演示模式默认管理员密码 `admin` 仅用于本机便捷测试，属于有意弱化的凭据。不要把演示模式暴露到公网或不可信网络；可用 `DEMO_ADMIN_PASSWORD` 覆盖。`VYOS_MODE=live` 完全忽略演示账号，要求至少 12 位的 `DASHBOARD_ADMIN_PASSWORD`。

## 变更安全模型

所有会修改路由器配置的操作都不会直接写入运行配置，而是走同一条服务端编排流程：

1. **暂存（Stage）**：服务端用 Zod 重新校验输入、检查冲突、分配规则编号，并生成 VyOS 风格的操作列表与人类可读 diff。此时运行配置不变。
2. **查看差异**：变更中心展示 `+ set …` / `~ 禁用 …` / `- delete …` 等逐行差异；风险等级与操作数由服务端生成。
3. **应用（Apply）**：仅管理员可执行。应用后配置立即生效，进入 `pending_confirm` 状态并开始倒计时。演示模式精确使用 `CONFIRM_SECONDS`（默认 90 秒，可配置 1–600 秒）；实时模式的 VyOS API 只接受**整数分钟**，因此按分钟向上取整且最低 1 分钟，默认 90 秒在实时模式实际为 120 秒，界面与审计显示生效后的窗口。
4. **确认保留（Confirm & Save）**：管理员在倒计时结束前确认，变更标记为 `applied` 并写入启动配置。演示模式持久化状态；实时模式在 VyOS 2026.x 上调用 `/config-file {"op":"confirm"}` 停止回滚计时，再调用 `/config-file {"op":"save"}` 保存启动配置，保存失败会以警告显示。客户端保留对旧版 `/configure confirm` 的兼容回退。
5. **放弃 / 自动回滚**：暂存可放弃；已应用但未在期限内确认的变更自动回滚并写入操作审计。演示模式恢复应用前快照；实时模式由 VyOS commit-confirm 计时器负责恢复（实测 VyOS 2026.11 默认会**重启路由器**并回到保存的配置，可能短暂断网）。控制台在本地倒计时到点后最多等待 120 秒，轮询路由器 API 并比对“应用前配置指纹”；只有运行配置确实恢复一致才标记为 `reverted`，否则在历史与审计中记录回滚未确认异常，提示管理员立即检查设备。

同一时刻只允许一项进行中的配置事务（`staged` 或 `pending_confirm`）。在它应用或放弃前暂存第二项会得到 `409 CHANGE_IN_PROGRESS`，避免两个暂存操作按过期状态分配同一规则编号。服务重启时，数据库中未确认的记录会被标记为已回滚；实时模式的路由器计时器仍会按 VyOS 自身调度继续处理。

内置规则编号分配会跳过运行配置中已有但界面无法表示的规则（例如实时模式下不支持的 `continue` action 或端口范围 NAT），避免覆盖终端里手工维护的配置。

![变更中心：逐行差异与风险等级](docs/screenshots/change-review.png)

## 实时模式与限制

实时模式通过服务端调用 VyOS HTTP API，面向 VyOS 1.5+ 的 `/configure`、`/config-file`、`/retrieve`、`/show`、`/info` 接口，其中 **2026.11 为实际上机验收版本**。**API Key 只存在于服务端环境变量中，不会通过控制台 API 返回给浏览器，也不会出现在脱敏后的配置快照里。** 部署步骤、反向代理与逐项映射见 [docs/LIVE-DEPLOYMENT.md](docs/LIVE-DEPLOYMENT.md)。

最小环境变量：

```ini
VYOS_MODE=live
VYOS_API_URL=https://192.0.2.10
VYOS_API_KEY=replace-with-a-long-random-api-key
DASHBOARD_ADMIN_PASSWORD=at-least-12-characters
# 控制台经 HTTPS 反向代理对外时：
COOKIE_SECURE=true
TRUST_PROXY=true
```

实时模式只创建管理员账号（用户名由 `DASHBOARD_ADMIN_USER` 指定，默认 `admin`）。

### 能力覆盖

| 能力 | 实时模式实现 | Hyper-V VyOS 2026.11 实测 |
| --- | --- | --- |
| 接口、静态路由、防火墙过滤规则、目的 NAT、DHCP 地址池 / 静态保留、主机名 / 版本、运行配置 | 从运行配置解析；兼容 VyOS 标记节点的 `{ "<value>": {} }` 形态 | 通过：接口、真实带标签 `next-hop` 路由、NAT、DHCP `option` 地址池与静态保留均可读取 |
| 防火墙规则新增 / 启停 / 删除 | `firewall ipv4 <chain> filter rule …`，应用前重新读取配置校验 | 通过：新增 → 确认保存、删除 → 确认保存、未确认超时回滚 |
| 端口转发新增 / 启停 / 删除 | `nat destination rule …` | 新增与删除经确认保存实测通过；启停由模拟测试覆盖 |
| 静态路由新增 / 启停 / 删除 | `protocols static route …` | 新增、重新解析、删除经确认保存实测通过；启停由模拟测试覆盖 |
| 接口描述修改 | `interfaces ethernet\|wireguard <name> description` | 在管理口 `eth0` 修改并恢复，均确认保存通过 |
| 封禁 / 解封来源 IP | 带 `[VP:sec:<groupId>]` 标记的转发链与入站链 `drop` 规则，界面据此还原活动封禁 | 通过：双链规则与标签解析、活动封禁视图、删除两条规则并确认保存 |
| DHCP 静态保留新增 / 删除 | 以主机名作为 static-mapping 节点；2026.x 使用 `mac`，旧版回退 `mac-address` | 通过：新增 `lab-printer`、读取、重复主机名拒绝、删除并确认保存 |
| 运行配置快照 | `/show` → `configuration commands`，仅管理员读取，敏感值脱敏 | 通过：管理员界面与 HTTP 响应中 API Key、密码哈希均为 `<redacted>` |
| 吞吐趋势、应用 / 域名排行、风险会话、审计策略、CSV 导出 | 仅基于本机 SQLite 中的流记录 | 未接入遥测时为空，不填入模拟值；审计策略与导出由自动化测试覆盖 |
| MASQUERADE 视图、DNS 上游、系统健康、在线终端、DHCP 租约、威胁事件、安全评分 | 配置可解析项按实际读取；无数据源项为空或 `null` | 实验机未配置这些对象；界面不伪造数据，相关空态已检查 |
| 终端隔离 / 解除隔离、事件已处理切换 | 依赖演示数据源 | 实时模式返回 `LIVE_UNSUPPORTED` 或事件不存在 |

### 重要边界

- **已在虚拟化实验机验收，但未在物理硬件或其他 VyOS 版本上验收。** 实验环境为 Hyper-V 内部/默认 NAT 隔离网络中的 VyOS 2026.11，不是生产网络。真实上机发现了并已修复：确认接口应为 `/config-file`、`confirm_time` 单位是分钟、路由标签节点解析、DHCP `option` 与 `mac` 新节点、DHCP 保留主机名以及配置快照泄露密钥等问题。仍建议先在目标版本与实验环境中验证。
- 实时模式管理的是运行配置的一个受控子集，不包含动态路由协议、VPN、QoS、防火墙组 / 集合、状态检测策略等完整能力。
- 控制台不负责生成 VyOS API 的 TLS 证书或启用 HTTPS 服务；请先按 VyOS 官方文档配置 HTTPS API。默认拒绝 `http://`，仅隔离实验环境可显式设置 `VYOS_API_ALLOW_HTTP=true`。自签证书优先安装受信证书；`VYOS_TLS_INSECURE=true` 仅应用于受控实验链路。
- **实时模式的未确认回滚可能重启 VyOS。** 实测 VyOS 2026.11 在确认超时后重启并回到保存配置，期间 API 短暂不可达，随后由控制台核对恢复。请保留带外管理通道（SSH / 串口），先备份并保存配置，避免在远程管理链路上应用可能切断自身连接的规则。
- 控制台内的单事务约束不能阻止其他管理员或终端在暂存与确认之间同时修改路由器；确认前请核对 diff 与运行状态。

## 流量审计与遥测接入

流量审计页面提供会话检索、风险说明、聚合洞察、策略与导出。**控制台本身不做 DPI、TLS 解密或威胁情报查询**；这些增强字段必须来自上游采集器或外部检测系统。演示模式用确定性生成器模拟这些数据；实时模式只有实际写入 SQLite 的记录才会出现。

### 三种数据来源

1. **演示生成器**：仅 `demo` 模式且 `DEMO_SIMULATION=true` 时运行，启动时写入约 24 小时的合成会话，并每 3.5 秒追加新样本。
2. **NetFlow v5 UDP 收集器**：设置 `NETFLOW_PORT=2055`（可选 `NETFLOW_HOST`，默认 `0.0.0.0`）后启用，解析 24 字节头 + 48 字节记录的标准 NetFlow v5 数据报。仅按目标端口做基础应用分类，域名、SNI、风险、命中规则等为空；NetFlow v5 计数器不区分方向，原始字节数计入下行、上行记为 0，处置动作为 `allow`、风险为 `low`。
3. **HTTP 流记录接入**：设置高强度随机 `INGEST_TOKEN` 后启用 `POST /api/ingest/flows`，使用 `Authorization: Bearer <INGEST_TOKEN>`，一次 1–500 条。该接口使用 Bearer 认证而不依赖浏览器 Cookie，也不经过 Origin 校验，适合 nfdump / Zeek / 自研探针或外部检测平台推送已归一化的会话。

```bash
curl -X POST http://127.0.0.1:8787/api/ingest/flows \
  -H "Authorization: Bearer $INGEST_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"flows":[{
    "srcIp":"10.10.10.36","dstIp":"203.0.113.10","srcPort":51822,"dstPort":443,
    "protocol":"TCP","domain":"git.example.org","app":"Git","category":"办公协作",
    "uploadBytes":3120,"downloadBytes":48210,"packets":38,"durationMs":2100,
    "action":"allow","risk":"low","clientName":"lab-01"
  }]}'
```

字段说明：`srcIp`、`dstIp`、`dstPort` 必填；`ts`（毫秒时间戳，默认当前时间，拒绝超前 5 分钟以上或超过一年）、`clientId`、`clientName`、`srcPort`、`protocol`（`TCP|UDP|ICMP|OTHER`）、`domain`、`app`、`category`、`uploadBytes`、`downloadBytes`、`packets`、`durationMs`、`action`（`allow|block|reject`）、`risk`（`low|medium|high|critical`）、`riskReason`、`rule`、`country`、`asn` 可选。未提供 `app` / `category` 时按端口回退分类；其余缺省为安全默认值。未知字段会被拒绝。

### 审计策略与导出

- 保留周期可选 **7 / 30 / 90 天**，默认 30 天；后台定期清理，调短周期时立即执行一次清理，历史记录不可恢复。
- 关闭「域名与 SNI 记录」后，**新采集**的流记录不再保存域名，风险说明中的域名会被替换为 `[域名已隐藏]`；历史数据不会被追溯修改。
- 导出为 UTF-8 带 BOM 的 CSV（单次最多 20,000 条），便于 Excel 直接打开；忽略前导空白后以 `= + - @` 开头的单元格会加前缀单引号中和公式注入。导出行为写入操作审计。
- 流记录存储于本机 SQLite，不上传第三方。演示模式中的域名与威胁指标均为合成示例（使用 `.example` 域名与 RFC 文档地址段）。

## 安全设计

- **认证与分层限流**：密码使用 scrypt 加盐哈希；未知用户也走等价计算路径，登录失败信息统一。每来源每分钟最多 30 次登录尝试（包含成功登录，限制同步哈希工作量）；来源+账号 15 分钟内失败 5 次锁定该来源对该账号的尝试；单来源失败 20 次封锁来源；单账号跨来源累计失败 20 次触发全局账号保护。管理员已有会话不因新登录被锁而失效。锁定窗口到期自动解除，重启进程也会清空内存计数。
- **会话**：登录后签发随机 `vantage_session` Cookie，`HttpOnly`、`SameSite=Strict`、**`Path=/api`**，经 HTTPS 部署时启用 `Secure`；数据库只保存令牌的 SHA-256 摘要，默认 12 小时过期。退出登录立即使服务端会话失效并清除同路径 Cookie。同一数据库从 demo 切到 live 时，启动事务删除全部旧会话与非配置账号；正常 live 重启不删除自定义用户/会话。浏览器访问容器界面优先使用 `CONTAINER_PUBLIC_HOST` 的独立域名/HTTPS，避免同主机不同端口的 Cookie 作用域耦合。
- **CSRF 与输入**：带 `Origin` 的写请求必须同源；所有非 Bearer 的写请求（包括 `DELETE` 和无 `Origin` 的脚本）默认必须带 `X-Vantage-Client: web`，前端 `api()` 与下载请求统一附加；仅隔离兼容场景可显式 `CSRF_REQUIRE_HEADER=false`。写操作媒体类型严格解析为 `application/json`（允许标准参数，拒绝 `text/plain; charset=application/json` 等伪装）；请求体上限 1 MB，畸形 JSON / 不支持字符集 / 错误压缩编码分别返回 400/415，而不是 500。机器接入 Bearer 路径独立于 Cookie CSRF。详见[安全审查报告](docs/SECURITY-REVIEW.md) 与 [审计整改报告](docs/AUDIT-REMEDIATION.md)。
- **多用户 RBAC 与脱敏**：8 个细粒度权限按角色默认包 + 用户级授权工作；`operator` 默认只处理 Vantage 托管容器/栈，非托管容器读取、操作、日志、资源管理以及 Compose YAML/部署、VyOS apply 均需管理员显式授予。`viewer` 或未授权用户的容器视图隐藏未授权非托管项并脱敏命令行凭据、卷宿主路径和引擎端点；Tailscale 非管理员视图隐藏账户与公网端点。越权 `403` 入审计。
- **数据落盘**：POSIX 下 SQLite/WAL/SHM 自动限制为 `0600`、数据目录 `0700` 并对过宽权限自动修复告警。`VANTAGE_DATA_KEY` 启用 Compose YAML 的 AES-256-GCM 加密（`enc:v1`），历史明文兼容读取并在下次保存升级；丢失/错误密钥或密文被篡改会拒绝启动相关读取。已有明文历史页/WAL/备份不会被自动擦除，启用前应轮换旧密钥或重建库。Windows 应使用最小化 `icacls`，模板见整改报告。
- **第二阶段纵深（2026-12-27）**：新增 AES-256-GCM 加密 Secrets Vault 与 `${SECRET:name}` 内存注入；TOTP 双因素挑战登录与 MFA 保护的 Apply；域分隔 AAD 隔离 Compose/Vault/MFA 密文；MFA 挑战只存令牌哈希，错误码单次消费、挑战5次上限。详见 [第二阶段安全文档](docs/PHASE2-SECURITY.md)。
- **第三阶段身份与密钥（2026-12-27）**：恢复码只存 SHA-256、单次消费且独立于主密钥用于灾难恢复；Passkey 公钥/计数器落库，私钥永不离开认证器，挑战一次性且 step-up 动作令牌只存哈希、绑定用户/用途/2分钟 TTL；强制 MFA 每请求重算，OIDC state 绑定 HttpOnly Cookie+nonce+PKCE，不信任未验签 claim；外部 Vault KV 启动取密钥只连接配置地址、不跟随重定向、错误不泄露材料；轮换在单事务中重加密并在失败时整体回滚。详见 [第三阶段安全文档](docs/PHASE3-SECURITY.md)。
- **状态机与防火墙完整性**：Compose/App Center 写操作异步互斥，防并发同名/抢端口；托管安全/隔离规则由服务端保留标签识别，用户描述禁止冒充 `[VP:sec:*]`/`[VP:client:*]`，`toggle/delete` 与编辑一样拒绝托管规则。活动封禁仅统计真正双链 drop，配对不完整标记 `degraded` 告警。live 启动恢复不阻塞 HTTP 服务，回滚核对异常如实记录失败审计。运行配置脱敏跨行引号状态机覆盖 PEM 续行，私钥命名优先，收窄公钥豁免到已知 SSH 公钥路径，补充 PSK/hash 与 URI 内嵌凭据。
- **响应头、缓存与 CSP**：设置 `Content-Security-Policy`（脚本仅允许同源，禁止被嵌入 frame）、`X-Content-Type-Options`、`Referrer-Policy`、`X-Frame-Options` 等；字体仅从本地资源与 `data:` 加载。所有 `/api` 响应带 `Cache-Control: no-store`。前端全局 ErrorBoundary 防止单条畸形遥测把整页渲染成白屏；遥测分类使用无原型 Map / 自有属性查表，`constructor`、`__proto__` 等按普通文本显示。
- **安全跳转**：登录后返回地址只接受规范化后的同源站内路径；外部 URL、`//host`、反斜杠与控制字符退回到概览，内部深链保持原样。
- **RBAC**：界面隐藏 / 禁用无权限操作，服务端路由强制校验角色，二者不互相替代。
- **安全事件留痕**：除登录成功/失败与全部变更操作外，限流命中、403 越权拒绝、跨源 CSRF 拒绝、管理员读取脱敏配置快照也写入追加式操作审计；每来源每分钟最多 5 条被拒/限流审计，防止攻击者用垃圾请求放大日志。密码、会话令牌从不入审计。
- **密钥隔离**：VyOS API Key 与 `INGEST_TOKEN` 仅从服务端环境读取，不回传浏览器、不写入操作审计或流记录。`INGEST_TOKEN` 比较使用恒定时间算法。
- **审计与配置快照**：`/api/admin/audit` 与 `/api/config/running` 均在服务端强制仅管理员角色可读，其他角色得到 `403`；界面也对非管理员隐藏这两个视图。运行配置快照先按 shell 词法完整识别引号内多词值，再隐藏密码 / 哈希、PPP/路由协议口令、通用 RADIUS/OTP `key`（仅已知 SSH 公钥例外，非 SSH 的 `public-keys ... key` 保守脱敏）、`psk`、`*-hash`、URI 内嵌密码、WireGuard 私钥与预共享密钥、API Key、IPsec 等共享密钥、SNMP community、容器环境变量值等，统一替换为 `<redacted>`；未闭合多行引号后续行替换 `<redacted-continuation>`，无法可靠解析的 `set` 行整行脱敏（fail-closed）。安全审计默认保留 180 天且最多 200,000 条（可配置）。
- **模式与数据隔离**：`VYOS_MODE` 拼写错误直接拒绝启动，不再静默回退 demo。demo 默认仅允许回环地址；非回环必须显式 `DEMO_ALLOW_REMOTE=true` 且覆盖全部内置演示密码。`/api/meta` 只公布仍使用内置公开值的演示账号，不回显自定义密码。demo→live 复用同一数据库时，在启动事务清除全部合成流量、演示变更/审计/设置并切换模式；标记为 live 或已有真实数据的库拒绝原地启动 demo，建议始终为两种模式使用独立 `DATA_DIR`。详见[安全审查报告](docs/SECURITY-REVIEW.md)。
- **遥测边界**：NetFlow v5 UDP 默认只监听 `127.0.0.1`；监听非回环 IPv4 地址必须显式配置 `NETFLOW_ALLOWED_SOURCES` 导出器白名单。收集器丢弃早于一年或超前五分钟以上的时间戳，并限制每秒入账记录数。HTTP 接入需要 Bearer 令牌、最多 500 条/批、时间窗口校验及严格字段类型。
- **生产部署**：默认只监听 `127.0.0.1`。对外提供服务时请放在 HTTPS 反向代理之后并设置 `COOKIE_SECURE=true`；仅当代理可信时设置 `TRUST_PROXY=true`。**不要把带默认 `admin/admin` 的 demo 实例暴露到不可信网络。** 详见部署与安全审查文档。

## 配置项

`.env.example` 列出了全部常用变量。`npm start` / `npm run dev` 会自动读取 `.env`；直接用 `node` 启动时请自行注入环境变量。

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `VYOS_MODE` | `demo` | `demo` 模拟路由器；`live`（也接受 `vyos` / `production`）连接真实 VyOS API；其他拼写直接报错拒绝启动 |
| `HOST` / `PORT` | `127.0.0.1` / `8787` | 控制台监听地址与端口 |
| `DATA_DIR` / `DB_PATH` | `./data` / `<DATA_DIR>/vantage.sqlite` | 演示状态、审计、流记录、会话与用户存储位置 |
| `CONFIRM_SECONDS` | `90` | 提交确认保护时长，范围 1–600 秒。演示模式精确按秒；实时模式向上取整为 VyOS 整数分钟（默认 90 → 2 分钟 = 120 秒，最低 60 秒） |
| `COOKIE_SECURE` | `false` | HTTPS 对外部署时设为 `true`；会话 Cookie 始终 `HttpOnly; SameSite=Strict; Path=/api` |
| `CSRF_REQUIRE_HEADER` | `true` | 写请求必须带 `X-Vantage-Client: web`（机器 Bearer 接入除外）；仅在可信兼容场景关闭 |
| `TRUST_PROXY` | `false` | 仅在可信反向代理后启用；影响 `req.protocol`/审计 IP，但限流键使用不可伪造的 socket 对端地址 |
| `VANTAGE_DATA_KEY` | 未启用 | Compose YAML、Secrets Vault 与 TOTP 密钥的 AES-256-GCM 主密钥：32字节 hex/base64 或至少16字符强口令；丢失不可恢复，旧明文页需另行轮换/重建；Vault/MFA 未配置时明确不可用，已启用 MFA 的账号 fail-closed |
| `SESSION_TTL_HOURS` | `12` | 登录会话有效小时数，最少 1 |
| `VYOS_API_URL` / `VYOS_API_KEY` | 无 | 实时模式必填；API 地址与密钥 |
| `DASHBOARD_ADMIN_USER` / `DASHBOARD_ADMIN_PASSWORD` | `admin` / 无 | 实时模式管理员；密码至少 12 位且必填 |
| `VYOS_TLS_INSECURE` | `false` | 跳过 VyOS API 证书校验，仅限受控实验环境 |
| `VYOS_API_ALLOW_HTTP` | `false` | 允许明文 HTTP，仅限隔离实验 / 模拟端点 |
| `VYOS_TIMEOUT_MS` | `15000` | 调用 VyOS API 的超时毫秒数 |
| `VYOS_VERSION` / `ROUTER_SITE` | `VyOS 2026.x` / `Edge Network` | 实时模式界面展示的版本 / 站点标签；版本优先采用 `/info` 返回值，DHCP MAC 节点按版本选择 `mac`（2026+）或 `mac-address`（旧版） |
| `DEMO_ADMIN_PASSWORD` 等 | `admin` / `ops-demo` / `view-demo` | 演示模式三个账号的密码覆盖；自定义值不会在 `/api/meta` 回显 |
| `DEMO_ALLOW_REMOTE` | `false` | 允许 demo 监听非回环地址；必须同时覆盖全部三个演示密码，仅用于可信隔离实验网 |
| `DEMO_SIMULATION` / `DEMO_SEED_FLOWS` | `true` / `true` | 演示模式是否持续生成流样本 / 首次是否播种 24 小时会话 |
| `NETFLOW_PORT` / `NETFLOW_HOST` | 未启用 / `127.0.0.1` | 启用 NetFlow v5 UDP 收集器的端口与 IPv4 绑定地址 |
| `NETFLOW_ALLOWED_SOURCES` | 空 | 逗号分隔的可信导出器 IPv4 白名单；绑定非回环地址时必填 |
| `INGEST_TOKEN` | 未启用 | 启用 HTTP 流记录接入的 Bearer 令牌；至少 24 字符，公开示例占位串会被拒绝启动 |
| `INGEST_MAX_RECORDS_PER_SECOND` | `2000` | HTTP 遥测每秒最大入库行数 |
| `EXPORT_RATE_LIMIT_PER_MINUTE` | `5` | 每账号每分钟 CSV 导出次数，超出 `429 EXPORT_RATE_LIMITED` 并入审计 |
| `AUDIT_RETENTION_DAYS` / `AUDIT_MAX_ROWS` | `180` / `200000` | 安全操作审计保留天数与最大行数；不影响 flows 自身保留策略 |
| `CONTAINER_DEFAULT_BIND_IP` | `127.0.0.1` | 新安装应用默认发布地址；合法单播/回环/指定内网 IPv4 或显式 `0.0.0.0` |
| `CONTAINER_PUBLIC_HOST` | 未配置 | 容器网页链接使用的独立小写 DNS 名或 IPv4；不能含协议/路径/端口。未配置仅在回环调试时回退当前主机名 |
| `CONTAINER_ALLOW_INSECURE_TCP` / `CONTAINER_ENGINE_TIMEOUT_MS` | `false` / `30000` | 仅隔离实验的明文 TCP 开关 / 容器引擎操作超时 |
| `PLUGIN_DIR` | `./plugins` | 声明式 `.vapp.json` 目录 |

## 测试与验收

```powershell
npm run typecheck   # 前端 + 服务端严格 TypeScript 检查
npm test            # 编译并运行 215 项后端测试（Node 内置测试运行器）
npm run build       # 生成 dist/ 与 dist-server/index.cjs（不含 source map）
npm run test:e2e    # 启动隔离演示服务与临时数据库，用本机 Chrome 执行 18 步端到端验收
npm run rotate-data-key # 停服备份后的事务密钥轮换，需 VANTAGE_DB_PATH 与 OLD/NEW 环境变量
```

- **后端自动化：215 测试，214通过、1跳过（Windows 不适用的 POSIX 文件权限用例）、0失败（2026-12-27 第三阶段完成后）。** 在原有91项上新增第一阶段专项51项（认证/多用户/RBAC/CSRF/DB 权限/限流 10、脱敏 9、防火墙与恢复状态机 9、Compose 绑定/加密/并发 15、WoL/绝对命令路径 8）、第二阶段专项12项（RFC 6238 标准向量/窗口/重放、TOTP 加密与挑战、Vault AAD/明文扫描、Compose 注入/轮换/失败保留旧栈、MFA Apply/恢复等）、第三阶段专项61项（密钥提供/Vault KV与轮换25、OIDC 19、恢复码/WebAuthn/step-up 11、强制 MFA 策略6）。覆盖既有安全/路由/防火墙/诊断，加上：声明式插件 schema（拒绝 privileged/命令注入字段）、Podman/Docker 兼容引擎 HTTP 适配器 **49 项**（unix/named-pipe、API 版本协商、日志多路复用、流式拉取进度与失败、health/SizeRw、多网络/命令/健康检查、镜像/网络/卷/安装回滚、错误脱敏）、应用安装校验/端口冲突/命名卷策略/密钥不落库、容器日志与资源 RBAC、镜像拉取去重/进度/占用汇总/健康状态、**Compose 解析与编排 3 项**（示例/循环依赖/高权限与宿主 bind 拒绝、多服务部署顺序/健康/冲突回滚/启停/重启/重新部署/下线保留或删除卷/审计）、WireGuard、WoL 与 Tailscale。 覆盖登录、会话 Cookie、退出、分层限流（用户名轮换 / 来源轮换 / 成功登录工作量）、RBAC、安全事件审计与日志放大上限、管理员专属审计 / 配置接口、非缓存响应头、严格分页校验、畸形字符集与压缩编码映射、配置快照多词/非 API 密钥脱敏与失败关闭、Origin CSRF 与精确 MIME、同源返回路径、demo/live 数据库隔离与合成遥测清除、demo 非回环边界、NetFlow 暴露面与时间戳校验、防火墙规则新增 / 启停 / 删除 / 校验、NAT 冲突与增删改、静态路由、接口描述、终端隔离 / 解除、双链来源封禁 / 解封、事件处理、DHCP 保留、确认超时自动回滚、并发 stage/apply/confirm 串行化、单一进行中事务、流量分页 / 过滤 / 洞察 / 导出、CSV 公式中和、域名采集关闭、保留期清理、NetFlow v5 解析、HTTP 接入认证，以及 VyOS 客户端编码与提交确认 / 兼容回退、`confirm_time` 秒到整分钟换算、实时运行配置带标签节点解析、回滚配置指纹归一化、DHCP 新旧 MAC 节点语法、实时模式不伪造遥测、保留编号避让和保存失败告警。
- **真实测试机验收（隔离 Hyper-V / VyOS 2026.11 scutum）：** 管理地址经隔离 NAT 可达，HTTPS API 使用专用 Key；10 个实时页面均加载无控制台 / 页面 / HTTP 错误。真实通过了防火墙新增 / 确认保存 / 删除 / 确认保存、未确认超时回滚（路由器重启恢复，配置指纹核对后才标记完成）、NAT 映射新增与删除、静态路由新增 / 读取 / 删除、接口描述修改与恢复、DHCP 地址池读取 / 静态保留新增与删除 / 重复主机名拒绝、来源封禁双链规则及解除、配置快照脱敏和管理员界面。**防火墙对象增强也已上机：**读取真实 `address-group/network-group/port-group/mac-group`，更新被规则引用的端口对象成员、创建/删除对象、在引用时拒绝删除、将现有规则原子替换为引用新对象并启用 `tcp_udp`、确认清除旧源端口对象，均由 VyOS 2026.11 接受并写入运行/启动配置。真实诊断 API 已验证控制台主机 Ping、Traceroute、DNS 与对 Vantage 监听端口的 TCP 握手，并把结果写入审计。测试机现有配置在结束后恢复为实验基线并清理测试对象。
- **本轮新增真实验证：** 在隔离 VyOS 2026.11 测试机创建仅实验用的 `wg88`，Vantage 成功解析并安全派生接口公钥；真实通过 WireGuard Peer 新增（IPv4 Endpoint + Keepalive）、编辑（清除 Endpoint/改 Allowed IPs/Keepalive）、编辑为域名 Endpoint、删除四个变更周期并确认保存。**测试中发现并修复了 VyOS 2026 rolling 的端点语法变化：**不再是单个 `endpoint host:port`，而是拆分的 `address`（或 `host-name`）+ `port`；实现、diff 和测试均已更新，并保留旧字段只读兼容。实测私钥从未出现在 API、变更载荷、diff 或审计中；结束后删除实验接口并保存恢复基线。该阶段开发机最初没有 Podman socket 与 `tailscale` 命令；Podman 后续已通过隔离 VM 真实 rootful 验收（见下），`tailscale` live 仍仅验证不可用降级，WoL live 仍只验证代码路径未向用户局域网发包。
- **浏览器端到端：18 / 18 步通过，0 条控制台 / 页面 / HTTP 错误。** 第三阶段新增真实 Chromium + CDP 虚拟 CTAP2 认证器流程：`http://localhost` 登记 Passkey → 一次性显示10枚恢复码且不入浏览器存储 → 重命名 → 无密码 discoverable 登录 → Passkey-only 管理员暂存变更并完成 WebAuthn step-up Apply/确认，最终接口描述真实生效 → 恢复码完成密码后挑战且剩余10→9。全部路由使用重构后的中性色 UI，390px移动端无页面横向溢出。第二阶段真实浏览器流程：管理员写入只写 Secrets Vault 且页面/API无明文 → Compose 校验返回 `secretRefs` → 新管理员在账户安全页生成绑定密钥并启用 TOTP → 退出后密码阶段无会话并显示双因素挑战 → 动态码登录 → 暂存接口描述变更并出现 MFA Apply 模态 → 输入当前动态码应用成功 → 无需第二码保留确认 → 最终接口描述真实生效。移动端覆盖账户安全、密钥库/用户管理无权空态无横向溢出。第一阶段新增断言：会话 Cookie `Path=/api`、安装默认 `127.0.0.1` 与选择 `0.0.0.0` 的 DNAT 风险提示、管理员 UI 创建最小权限 viewer 并即时授予托管容器操作/日志、其访问 `/admin/users` 被拒、默认 viewer 仍只读。真实无头 Chrome 覆盖登录、主题切换、全局搜索深链、新建防火墙规则 → 差异 → 应用 → 倒计时确认 → 历史、事件隔离终端并解除、流量搜索与详情抽屉、CSV 下载校验（BOM）、洞察与策略保存、运行配置查看与下载、通过 HTTP 接入注入 `constructor`/`__proto__` 等原型键类别后概览/流量/洞察/终端抽屉仍安全显示、恶意外部登录返回路径被收敛而内部深链保留、**对象库 UI 新建端口对象 → 应用确认 → 新建引用对象的 `tcp_udp` 规则 → 验证规则与对象引用计数 → 诊断中心 Ping/DNS/TCP/WoL 实测**、**Docker 商店 UI 验证镜像就绪与健康状态 → 安装 File Browser → 停止/启动 → 默认保留卷卸载 → Podman 管理验证模拟占用/健康 → 容器日志 → 创建/删除网络与卷 → 手动拉取 redis:7-alpine 进度及完成 → Compose 编辑/校验/部署 cache+web 两服务 → 健康状态 → 停止/启动 → 修改端口重新部署 → 下线保留命名卷**、**远程接入 UI 添加 WireGuard Peer 仅暂存 → 核对 diff → 应用确认 → Tailscale 只读面板**、只读角色禁用写操作、390 px 移动端全部 15 个路由无页面级横向溢出与侧栏抽屉完全展开。
- **红蓝攻防演练：** 多路子代理在隔离 demo 实例上执行红队 API/Web 攻击、蓝队防护验证和源码复审，发现的问题已修复并复测。完整范围、修复映射与残余风险见[安全审查报告](docs/SECURITY-REVIEW.md)；程序化接入见 [API 参考](docs/API.md)。
- `npm run test:e2e` 自动在临时目录启动 `dist-server/index.cjs`（端口 `E2E_PORT`，默认 8799），结束后清理；需先 `npm run build`。默认查找 Windows / macOS / Linux 常见 Chrome 或 Chromium 路径，也可通过 `CHROME_PATH` 指定；已有服务时可用 `BASE_URL=http://127.0.0.1:8787` 指定，但该服务数据会被测试修改，建议使用干净实例。

- **真实 Podman 验收（2026-12-27）：** 在隔离 VyOS 2026.11 测试 VM 的内置 Podman 5.8.8 上，通过 SSH 加密隧道真实验证 Vantage 引擎识别、拉取 `redis:7-alpine`（40,382,816 字节）、真实占用、Compose `redis+nginx` 两服务部署/健康/停止/启动/下线。验收发现并修复 Podman 运行中容器卸载顺序、健康状态 inspect 补充、实时端口映射与 File Browser 非 root 端口。测试资源与临时网络配置已清理；rootless bridge 在精简 VM 缺少 `pasta`，真实验收使用 rootful Podman，边界详见 [DOCKER-STORE-COMPOSE.md](docs/DOCKER-STORE-COMPOSE.md)。
- **安全整改真实复验（2026-12-27，隔离 VM）：** 新构建启用 `VANTAGE_DATA_KEY` 对接真实 rootful Podman 5.8.8，部署含隐式 `"16379:6379"` 的栈后返回 `127.0.0.1:16379`，VM 上 `nft list chain inet netavark NETAVARK-HOSTPORT-DNAT` **实际包含 `ip daddr 127.0.0.1 tcp dport 16379`**，容器真实 `healthy`；未修改 Redis 示例密码部署被 `400 VALIDATION_ERROR` 拒绝。真实 SQLite/WAL 原始字节扫描不含测试秘密，KV 中 `composeYaml` 为 `enc:v1:`；同一构建在 Linux 容器内实测 `secureDatabaseFiles` 返回目录 `700`、DB/WAL/SHM `600`。实时 API 实测 Cookie `Path=/api; HttpOnly; SameSite=Strict`、新建 operator 默认仅有 `containers.managed.operate`、默认看不到 Compose YAML/不能 down、同一会话被授予 `compose.yaml.read` 后立即看到 YAML。清理并删除测试栈/镜像/卷，VM 恢复基线，临时 key/数据删除。详细映射见 [AUDIT-REMEDIATION.md](docs/AUDIT-REMEDIATION.md)。

## 项目结构

```text
server/                 Express API 与业务服务（TypeScript，esbuild 打包为 CJS）
  audit/                流记录、SQLite 审计库、操作审计、NetFlow v5、HTTP 接入校验
  changes/              类型化动作、VyOS 操作与 diff 生成、输入校验、暂存/应用/确认/回滚
  demo/                 模拟路由器状态、确定性流量模型、合成终端与会话、持久化演示适配器
  vyos/                 VyOS HTTP API 客户端（表单编码、超时、错误映射）
  routers/              RouterService 接口、DemoRouterService、VyosRouterService 与解析器
  apps/                 声明式应用模板加载校验、AppCenterService（安装/生命周期/密钥边界）
  docker/               DockerBackend 接口、持久化模拟引擎、Podman-first/Docker-compatible HTTP 适配器、镜像拉取任务
  stacks/               受限 Compose YAML 解析/校验、原生栈编排服务、示例模板
  wireguard/            X25519 密钥生成/派生/校验
  tools/wol.ts          Wake-on-LAN 魔术包发送（固定 UDP 9）
  tailscale.ts          Tailscale 只读状态读取与白名单字段解析
  diagnostics.ts        主机网络诊断（严格目标校验、固定参数无 shell）
  app.ts / index.ts     HTTP 装配、安全中间件、路由、进程入口
  auth.ts / users.ts    会话、分层限流、多用户管理、权限即时加载
  access.ts             容器/Tailscale/Compose 视图脱敏与能力矩阵
  mutex.ts / data-crypto.ts 异步互斥锁 / Compose、Vault、MFA 域分隔 AES-256-GCM
  secret-vault.ts       独立 Secrets 库、只写元数据、${SECRET:name} 单遍解析
  mfa.ts / totp.ts      加密 TOTP 密钥、单次挑战/重放防护、RFC 6238
  recovery.ts / webauthn.ts 一次性恢复码哈希、Passkey 注册/登录/重命名/移除/step-up 动作令牌
  mfa-policy.ts          optional/admins/privileged/all 强制注册策略与受限会话边界
  oidc.ts                通用 OIDC PKCE 发现/令牌交换/JWKS JWT 验证/可选供应
  key-provider.ts / key-rotation.ts 外部主密钥来源与事务重加密
scripts/rotate-data-key.ts 离线密钥轮换 CLI
deploy/                 Caddy/Nginx 独立域名 HTTPS 与 systemd 最小权限模板（不自动执行）
plugins/                7 个内置 *.vapp.json 声明式应用模板（不含脚本）
shared/types.ts         前后端共享 DTO 与联合类型
shared/permissions.ts   8 项细粒度权限、角色默认包与管理员可授予集合
src/                    React 19 + TypeScript + Vite 前端
  pages/                18 个页面：概览、接口、路由、NAT、DHCP、终端、流量审计、防火墙、防火墙对象库、安全、远程接入(WireGuard/Tailscale)、Docker 商店、Podman 管理(含 Compose 栈)、网络诊断(含 WoL)、系统、用户与权限、账户安全(TOTP MFA)、密钥库(Compose Secrets)
  components/           UI 基础组件、SVG 图表、应用外壳、变更中心、倒计时条与 ErrorBoundary
  context/ hooks/ lib/  认证、提示、变更状态、请求与格式化工具
  styles/               严格中性色实色设计变量、identity.css 与响应式样式（浅色 / 深色；零渐变/模糊/投影）
tests/                  Node 测试运行器后端测试
e2e/smoke.mjs           自包含浏览器端到端验收脚本
docs/                   实时部署说明与界面截图
```

## 界面预览

| 登录页 | 深色主题概览 |
| --- | --- |
| ![登录页](docs/screenshots/login.png) | ![深色概览](docs/screenshots/overview-dark.png) |

| 安全中心 · 浅色态势条 | Docker 商店 · 扁平应用列表 |
| --- | --- |
| ![安全中心](docs/screenshots/security.png) | ![Docker 商店](docs/screenshots/app-center.png) |

| 防火墙规则模态 · 高级匹配默认折叠 | 流量详情抽屉 |
| --- | --- |
| ![防火墙](docs/screenshots/firewall.png) | ![流量详情](docs/screenshots/traffic-insights.png) |

| 移动端概览 | 移动端导航 |
| --- | --- |
| ![移动端概览](docs/screenshots/mobile-overview.png) | ![移动端导航](docs/screenshots/mobile-menu.png) |

### 实时模式实测（隔离的 Hyper-V VyOS 2026.11 测试机）

未接入流遥测时首屏不再铺开空 KPI/空图表，直接显示可折叠接入指引、真实接口地址/MTU/状态、最近配置变更与防火墙/NAT/静态路由策略摘要。

![实时模式概览：真实接口与配置摘要](docs/screenshots/live-overview.png)

### 防火墙对象库与网络诊断

| 可复用地址/网段/端口/MAC 对象 | 规则按名称引用对象（TCP + UDP） |
| --- | --- |
| ![防火墙对象库](docs/screenshots/firewall-objects.png) | ![对象引用规则](docs/screenshots/firewall-aliases-rule.png) |

![网络诊断中心](docs/screenshots/network-diagnostics.png)

### Docker 商店、Podman 服务台、Compose 与远程接入

| Podman 管理 · 占用与健康 |
| --- |
| ![Podman 管理](docs/screenshots/containers.png) |

| 镜像拉取完成 | 原生 Compose 栈 |
| --- | --- |
| ![镜像拉取](docs/screenshots/image-pull.png) | ![Compose 栈](docs/screenshots/podman-compose.png) |

| WireGuard 对等端管理 | Tailscale 只读状态 |
| --- | --- |
| ![WireGuard](docs/screenshots/vpn-wireguard.png) | ![Tailscale](docs/screenshots/vpn-tailscale.png) |

| 用户与细粒度权限 | 账户安全 · TOTP / Passkeys / 恢复码 |
| --- | --- |
| ![用户与权限](docs/screenshots/users-rbac.png) | ![账户安全](docs/screenshots/account-mfa.png) |

Compose 独立密钥库（只写不读）：

![密钥库](docs/screenshots/secrets-vault.png)

更多说明：[Go 本机化后端、Guardd、应急 TUI 与部署验收](docs/GO-NATIVE.md)、[UI 信息架构重构](docs/UI-REFACTOR.md)、[第三阶段：恢复码、Passkeys、强制 MFA、OIDC、外部密钥轮换与 UI 规范](docs/PHASE3-SECURITY.md)、[第二阶段：Secrets Vault、TOTP MFA 与部署模板](docs/PHASE2-SECURITY.md)、[Rootless Podman 与独立域名指南](docs/ROOTLESS-PODMAN.md)、[审计整改与验收](docs/AUDIT-REMEDIATION.md)、[Docker 商店与 Podman 管理台设计](docs/DOCKER-STORE-COMPOSE.md)、[实时模式部署与限制](docs/LIVE-DEPLOYMENT.md)、[iStoreOS 兼容性评估与 Podman 应用模板](docs/ISTORE-COMPATIBILITY.md)、[OpenWrt / 防火墙功能差距与路线](docs/FEATURE-GAP-ANALYSIS.md)、[API 参考](docs/API.md)、[安全审查](docs/SECURITY-REVIEW.md)。
