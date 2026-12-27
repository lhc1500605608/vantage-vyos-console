# 实时模式部署与限制

本文说明如何把 Vantage 接到真实 VyOS，以及当前版本已经验证和尚未验证的边界。首次接入请务必使用实验路由器或维护窗口，并保留 SSH / 串口等带外管理通道。

> **验收状态（v0.1.0）：** 已在隔离 Hyper-V NAT 网络中的 **VyOS 2026.11（scutum）虚拟机** 上完成上机验收，包括真实读取、暂存不落地、应用 → 确认 → 保存、未确认超时回滚（自动重启恢复并由配置指纹核对）、NAT / 静态路由 / 接口描述 / DHCP 保留 / 双链封禁与解除，以及配置快照脱敏。**未在物理 VyOS 硬件、VyOS 1.5.x 或其他版本上验证**；旧版报文与节点样式仅由自动化模拟测试覆盖。

## 1. 前置条件

- **Vantage 主机**：Node.js ≥ 22.13，能通过 HTTPS 访问 VyOS API；建议 Linux 或 Windows 服务账号运行，数据目录仅运行账号可读写。
- **VyOS**：设计面向 VyOS 1.5+ HTTP API，实际验收版本为 **2026.11（scutum）**。已启用 HTTPS API 并为 Vantage 创建独立 API Key；具体命令随版本略有差异，请以所用版本的官方文档为准。VyOS 2026.x 的部分节点与旧版不同（见下文兼容处理），升级前请重新在实验机验证。
- **网络**：只允许 Vantage 主机访问路由器 HTTPS API；不要把路由器 API 暴露到公网。浏览器只访问 Vantage，不直接访问 VyOS API。
- **证书**：优先为 VyOS API 配置受信证书。自签证书可导入 Vantage 主机信任库；`VYOS_TLS_INSECURE=true` 仅适用于受控实验环境，它会关闭 API 证书校验。
- **备份**：在实验前导出并保存一份可恢复配置，确认本地控制台或带外通道可用。

## 2. 配置环境变量

在项目目录创建 `.env`（参考 `.env.example`）：

```ini
VYOS_MODE=live
HOST=127.0.0.1
PORT=8787
DATA_DIR=/var/lib/vantage

VYOS_API_URL=https://192.0.2.10
# 必须替换为实际随机密钥；公开示例占位串会被拒绝启动
VYOS_API_KEY=<random-lab-api-key-at-least-24-chars>
# 仅当使用实验性自签证书且已评估风险时：
# VYOS_TLS_INSECURE=false
# VYOS_TIMEOUT_MS=15000
# 可选：/info 未返回版本时用于显示与 DHCP 语法回退；实际版本优先取 /info
VYOS_VERSION=VyOS 2026.x
ROUTER_SITE=上海总部
# 可选：演示按秒精确；实时按整分钟向上取整（默认 90 → 2 分钟）。下面设 30 表示实时实际 60 秒。
# CONFIRM_SECONDS=90

DASHBOARD_ADMIN_USER=admin
# 至少 12 位；不要使用 use-a-long-random-password-here 等占位串
DASHBOARD_ADMIN_PASSWORD=<random-admin-password-at-least-12-chars>

# Compose 定义静态加密（32 字节 hex/base64 或 >=16 字符强口令；独立备份此密钥）
VANTAGE_DATA_KEY=<64-hex-characters-or-strong-passphrase>
# 独立 HTTPS 主机名，用于生成应用打开链接（仅小写主机名/IP，不带协议/端口）
CONTAINER_PUBLIC_HOST=vantage.example.internal
# 新安装容器默认只绑定回环；只有明确需要局域网暴露时才修改
CONTAINER_DEFAULT_BIND_IP=127.0.0.1

# 经 HTTPS 反向代理对外时：
COOKIE_SECURE=true
TRUST_PROXY=true
# 浏览器/脚本写请求默认需带 X-Vantage-Client: web；保留默认 true

# 可选遥测入口
# NETFLOW_PORT=2055
# 默认仅监听 127.0.0.1；如监听非回环 IPv4 地址，必须同时设置可信导出器白名单：
# NETFLOW_HOST=192.0.2.20
# NETFLOW_ALLOWED_SOURCES=192.0.2.10
# INGEST_TOKEN=another-long-random-token
```

实时模式启动时会强制检查：

- `VYOS_API_URL`、`VYOS_API_KEY` 必填；
- `DASHBOARD_ADMIN_PASSWORD` 至少 12 位；
- API URL 必须是 `https://`；只有显式 `VYOS_API_ALLOW_HTTP=true` 才允许 `http://`；
- 默认仅监听 `127.0.0.1`，对外服务请使用反向代理。

```bash
npm install
npm run build
npm start
```

首次启动会创建 SQLite 数据库并仅播种一个管理员账号。浏览器登录后，侧栏显示「实时环境」，概览与各页面应显示路由器实际读取到的配置。建议先在服务器本机通过 SSH 隧道访问，不要立即开放公网。

## 3. 反向代理示例

Nginx 终止 TLS，把请求转给仅监听回环地址的 Vantage：

```nginx
server {
    listen 443 ssl;
    server_name vantage.example.internal;

    ssl_certificate     /etc/nginx/tls/vantage.crt;
    ssl_certificate_key /etc/nginx/tls/vantage.key;

    location / {
        proxy_pass http://127.0.0.1:8787;
        proxy_http_version 1.1;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_read_timeout 30s;
        client_max_body_size 1m;
    }
}
```

- `TRUST_PROXY=true` 时应用信任一层代理（`trust proxy = 1`），用于正确识别 HTTPS 与客户端 IP。**不要在没有可信代理时开启**，否则客户端可伪造来源信息。
- 保留 `Host` 中的端口（`$http_host`），确保浏览器 `Origin` 与服务端计算的来源一致；否则写请求会被 CSRF 校验拒绝（`CSRF_FAILED`）。
- 对外只暴露反向代理的 HTTPS，不对公网开放 8787、SQLite 文件、NetFlow UDP 端口或 `INGEST_TOKEN`。

### systemd 示例

```ini
[Unit]
Description=Vantage VyOS Console
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=vantage
Group=vantage
WorkingDirectory=/opt/vantage
EnvironmentFile=/etc/vantage/vantage.env
ExecStart=/usr/bin/node dist-server/index.cjs
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=/var/lib/vantage

[Install]
WantedBy=multi-user.target
```

把环境文件放在 root / vantage 组可读、其他用户不可读的位置。API Key、接入令牌、管理员密码不要写进版本控制、命令行参数或日志。

## 4. 实时模式读取的配置

`VyosRouterService` 通过 `/retrieve` 读取运行配置（`showConfig`），从中解析：

| 界面数据 | 运行配置节点 | 说明 |
| --- | --- | --- |
| 接口 | `interfaces ethernet`、`interfaces wireguard` | 地址、描述、MTU、速率、禁用状态；运行速率与计数为 `null`（未采集） |
| 防火墙 | `firewall ipv4 <forward|input|output> filter` | 支持 `accept` / `drop` / `reject`；默认动作；命中计数为 `null`；其他 action 不显示但保留编号 |
| NAT | `nat destination rule`、`nat source rule` | 单端口目的 NAT 与 `masquerade`；范围端口等无法安全表示的规则只读保留、不覆盖其编号 |
| 静态路由 | `protocols static route` | 普通 `next-hop` 路由；VyOS 2026.x 返回的 `{ "<下一跳>": {} }` 标签节点与旧版纯字符串均可解析。其他类型（如 blackhole）不显示，但保留目标网段避免覆盖 |
| DHCP / DNS | `service dhcp-server`、`service dns forwarding` | 地址池、范围、网关、DNS、租期、静态保留、上游 DNS。网关 / DNS 同时兼容旧版直接节点与 2026.x 的 `option default-router` / `option name-server`；静态保留的 MAC 节点兼容 `mac`（2026.x）与 `mac-address`（旧版） |
| 设备信息 | `system host-name`、`system time-zone`、`/info` | 主机名、版本、时区；运行时长、负载、CPU、内存、磁盘、温度无可靠来源，返回 `null` 或提示 |
| 运行配置快照 | `/show` → `configuration commands` | **仅管理员**只读展示 / 下载；不保存到磁盘文件。返回前脱敏，密码 / 哈希 / API Key / 私钥 / 预共享密钥 / 容器环境变量等被替换为 `<redacted>` |
| 流与风险数据 | 本机 SQLite `flows` | 仅来自 NetFlow v5 / HTTP 接入；无数据时为空 |

实时模式**不会**把演示用的终端、租约、威胁事件、安全评分、接口吞吐或健康值混入真实视图。界面会显示提示，明确哪些数据当前不可用。

## 5. 写入与提交确认

应用一项实时变更时，服务端把校验后的类型化动作转成 VyOS 操作数组，通过 `/configure` 提交：

```json
{
  "commands": [
    { "op": "set", "path": ["firewall", "ipv4", "forward", "filter", "rule", "70", "action"], "value": "drop" }
  ],
  "confirm_time": 2
}
```

- **应用**：`configure(commands, confirm_time)`。不直接写启动配置，等待管理员确认。**VyOS API 的 `confirm_time` / `commit_confirm(minutes=…)` 是整数分钟，0 表示不启用计时。** Vantage 的 `CONFIRM_SECONDS` 在实时模式按分钟向上取整且最低 1 分钟，默认配置 90 秒实际发送 2（2 分钟），界面显示生效后的 120 秒；例如配置 30 秒实际为 1 分钟。自动测试与上机验收均核对了该换算，避免把 90 秒误当成 90 分钟。
- **确认保留**：在 VyOS 2026.x 上先调用 `/config-file { "op": "confirm" }` 停止回滚定时器（`/configure` 的 `op` 只接受带 `path` 的改写命令，直接发 confirm 会报 `missing 'path' field`），再调用 `/config-file { "op": "save" }` 保存启动配置。客户端对旧版 API 保留 `/configure { "op":"confirm" }` 的兼容回退。如果保存失败，界面会给出警告；此时运行配置可能已经确认但尚未持久化，请检查路由器启动配置。
- **自动回滚**：控制台不发送额外写入，由 VyOS 的 commit-confirm 定时器负责恢复。控制台在本地倒计时到点后进入“回滚中”，最多等待 120 秒轮询路由器并比对应用前配置指纹（SHA-256，仅保存单向指纹，不保存配置副本）；只有运行配置恢复一致才标记为 `reverted`，超时仍不一致则记录异常，提示立即检查设备。
- **实测的 VyOS 行为**：实验机上超时后 VyOS 重启，期间 API 短暂不可达；约 40 秒后恢复，规则已从运行配置中消失，控制台核对指纹后才完成历史记录。是否重启取决于 VyOS 的 `system config-management commit-confirm action` 等配置；生产或远程管理路由器上必须预留带外通道。
- **应用前校验**：每次暂存都重新读取运行配置，在服务端重新检查接口存在性、端口冲突、重复网段、地址合法性等，避免使用浏览器传来的旧 diff。

### 动作映射摘要

| 动作 | VyOS 操作节点 |
| --- | --- |
| 防火墙规则新增 | `firewall ipv4 <chain> filter rule <id> action/description/protocol/source/destination/log`；协议支持 `tcp_udp`，端口支持范围/逗号列表，`source/destination group …` 引用对象 |
| 防火墙规则编辑 | 同一原子 `/configure` 批次先 `delete firewall ipv4 <chain> filter rule <id>`，再写入新的完整匹配条件；编号与启停状态保持，托管规则拒绝编辑 |
| 防火墙规则启停 | `firewall ipv4 <chain> filter rule <id> disable` 的 `delete` / 无值 `set` |
| 防火墙规则删除 | `delete firewall ipv4 <chain> filter rule <id>` |
| 链默认动作 | `firewall ipv4 <chain> filter default-action <accept|drop>`，仅支持 `accept` / `drop`，作为独立高影响变更预览 |
| 防火墙对象新增/更新/删除 | `firewall group address-group|network-group|port-group|mac-group <name> description/<member>`；更新只对增删成员和描述变化生成 `set`/`delete`，删除前检查控制台可识别规则的引用计数 |
| 端口转发新增 | `nat destination rule <id> description/protocol/inbound-interface/destination port/translation address+port/source address` |
| 端口转发启停 / 删除 | `nat destination rule <id> disable` / 整条规则 |
| 静态路由新增 | `protocols static route <cidr> next-hop/description` |
| 静态路由启停 / 删除 | `protocols static route <cidr> disable` / 整条路由 |
| 接口描述 | `interfaces <ethernet|wireguard> <name> description`；清空则 `delete` |
| 来源封禁 | 分别在 `forward` 与 `input` 链创建 `drop` 规则，描述带 `[VP:sec:<groupId>]` 标记；日志开启 |
| 解除来源封禁 | 按分组标记找到的两条规则逐条删除 |
| 终端隔离 / 解除 | **实时模式不支持**，返回 `LIVE_UNSUPPORTED`；实时模式也不提供终端列表 |
| DHCP 静态保留新增 / 删除 | `service dhcp-server shared-network-name <name> subnet <cidr> static-mapping <hostname> ip-address … mac …`（2026.x）；旧版回退末节点为 `mac-address`。实时模式以主机名作为 mapping 节点名；演示模式仍使用内部 `res-xxxxxxxx` ID。重复主机名返回 `HOSTNAME_RESERVED` |

界面托管的规则在描述中带 `[VP:sec:<groupId>]` 或 `[VP:client:<clientId>]`。实时模式读取时会识别这些标记，在界面显示来源并在封禁列表中还原。**不要手工修改这些标记**，否则控制台将无法识别对应托管规则。

### 编号分配与共存

- 新规则优先取最小的可用十进制编号（10、20、30…）。
- 实时模式会把运行配置中**所有**已存在的编号都视为占用，包括界面暂不支持的 action 或端口范围规则；因此不会覆盖终端里手工配置的规则。
- 同一时刻只允许一项 `staged` 或 `pending_confirm` 事务。它只能防止控制台内部并发；无法阻止其他管理员同时在路由器上改配置。外部并发修改可能导致应用时报错或语义变化，请在确认前核对运行配置。

## 6. 上机验证清单

建议按顺序在一台可随时恢复的实验路由器上验证：

1. **只读核对**：登录后逐页对照 `show configuration commands`，确认接口、防火墙、NAT、路由、DHCP 与界面一致；确认页面明确提示健康 / 终端 / 事件不可用。
2. **暂存不写入**：新增一条无害的测试规则，先只暂存；在路由器终端确认运行配置未变化。
3. **自动回滚**：应用该规则但**不要确认**，等待倒计时结束；确认规则从界面与路由器运行配置中消失，变更历史显示已回滚。
4. **确认并保存**：再次应用并确认保留；检查 `/config/config.boot` 已写入，重启或重新读取后规则仍存在；在界面删除测试规则并确认。
5. **其他动作**：逐项验证 NAT、路由、接口描述、DHCP 保留、来源封禁 / 解封。每次只做一项，确认回滚或保存行为符合预期。
6. **故障路径**：模拟 API 不可达、错误密钥、证书失败与保存失败，确认界面给出错误或警告而不是误报成功。
7. **遥测**：如启用 NetFlow / HTTP 接入，确认只出现真实推送的记录；没有采集器时不应显示合成会话。

**v0.1.0 已完成的实机验证（隔离 Hyper-V / VyOS 2026.11 scutum）：**

- 管理员登录后 10 个实时页面全部加载，浏览器端无控制台、页面或 HTTP 错误；概览、防火墙、安全中心等页面明确显示未采集项，不填充演示数据。
- 真实防火墙规则：暂存后运行配置哈希不变 → 应用后规则出现在路由器与 Vantage → 立即确认并保存 → 修订日志出现 `vyos-http-api` 提交 → 经 Vantage 删除并确认保存。
- 真实自动回滚：再次应用规则但不确认；本地 60 秒倒计时结束后保持“回滚中”，路由器重启恢复；运行中的规则数从 1 → API 不可达 → 0，最终配置指纹匹配后 Vantage 才写入 `reverted`。
- 端口转发：新增 TCP `eth0:65010 → 172.27.47.123:8080`、确认保存、Vantage 解析到规则，再删除并确认。
- 静态路由：新增 `10.250.250.0/24 via 172.27.47.254`、确认保存，实际带标签 `next-hop` 对象被解析，再删除并确认。
- 接口描述：修改 `eth0` 描述、确认保存、读取新值，再恢复原值并确认。
- DHCP：临时配置隔离的 dummy 接口与测试地址池，Vantage 正确读取 `option default-router/name-server`；新增静态保留 `lab-printer`（真实下发 `mac` 节点）、确认保存、读取主机名/MAC/IP、重复主机名被 `409 HOSTNAME_RESERVED` 拒绝，再删除并确认；随后移除临时地址池与 dummy 接口。
- 安全封禁：`203.0.113.77` 在转发链与入站链各生成带 `[VP:sec:…]` 标签的 `drop` 规则，活动封禁视图还原两条规则，再经 Vantage 解除并确认保存。
- 配置快照：仅在管理员界面/接口可读，真实 API Key 与密码哈希均未出现在响应中，界面显示 `<redacted>`。

**尚未上机验证：** 物理 VyOS 设备、其他版本（1.5.x 等）、MASQUERADE/DNS 上游非空解析、DHCP 租约采集、保存失败与网络中断等故障注入。API 表单编码、旧版兼容回退、编号避让、错误映射与保存失败告警由自动化模拟测试覆盖；在不同环境上线前仍建议按上述清单复验。

## 7. 遥测与审计数据

- **NetFlow v5**：设置 `NETFLOW_PORT` 后，Vantage 在 `NETFLOW_HOST`（默认 `127.0.0.1`，仅 IPv4）上监听 UDP。绑定非回环地址时必须设置 `NETFLOW_ALLOWED_SOURCES`（逗号分隔的可信导出器 IPv4 地址），其他来源的数据报直接丢弃；仍建议用主机防火墙限制 UDP 端口只接受路由器的地址。只接受标准 v5；仅按端口分类，域名 / 风险等为空；字节计数全部记为下行，处置动作 `allow`、风险 `low`。收集器丢弃早于一年或超前五分钟以上的时间戳，并限制每秒最多入账 1000 条记录。NetFlow 协议本身不带认证，不可将 UDP 端口暴露到不可信网络。
- **HTTP 接入**：`POST /api/ingest/flows`，Bearer `INGEST_TOKEN`，一次最多 500 条，严格校验字段与时间窗口。字段与示例见 README 与 [API 参考](API.md)。令牌只放在采集器服务端配置中，不要写入前端或 URL 查询参数，并应通过 HTTPS 传输。令牌具备写流记录能力，泄露后攻击者可重放或伪造记录，因此应定期轮换并限制采集器主机权限。
- **存储**：默认 `DATA_DIR` 下的 `vantage.sqlite` 同时保存演示状态（仅 demo）、用户、会话、设置、流记录、操作审计与变更历史。流记录按 7 / 30 / 90 天策略清理；请按组织的数据分级与隐私要求设置保留期并限制数据库文件权限。
- **关闭域名采集**：开启后仅影响新写入记录，历史记录不会追溯删除；需要清除历史请按保留策略等待过期或重建审计库。

## 8. 已知限制

- 实时适配器已在隔离 Hyper-V 的 VyOS 2026.11 虚拟机上验收，尚未在物理硬件、其他小版本或 VyOS 1.5.x / 2025.x 上验证；新旧节点兼容由模拟测试覆盖，不同版本请先复验。
- 配置快照中的敏感字段采用规则脱敏（密码、密钥、令牌、community、容器环境变量等）；可能仍有未识别的自定义密钥节点或拓扑信息，因此仍仅限管理员访问，下载文件需妥善保管。
- 仅覆盖 IPv4 防火墙过滤、目的 NAT、MASQUERADE、静态路由、接口描述、DHCP 静态保留等受控子集；不支持配置地址、接口启停、动态路由、VPN、QoS、防火墙组 / 集合、NAT66 等。
- 不采集 CPU / 内存 / 磁盘 / 温度 / 负载 / 服务状态 / 在线终端 / DHCP 租约 / 安全事件；安全评分在实时模式为 `null`。实时模式的安全中心只根据带标记的封禁规则还原活动封禁，不能执行终端隔离或事件状态切换。
- 网络诊断在实时模式由 Vantage 控制台主机执行，不是 VyOS 路由器本地 op-mode：Ping/Traceroute 依赖主机系统命令，结果受主机网络位置、防火墙、DNS 与路由影响，不能据此断言路由器本机视角一定相同。仅管理员/操作员可调用，输入严格限制为 IP/主机名，原生探测不调用 shell，结果写入审计。
- 流量审计不是 DPI 引擎：它负责存储、检索、聚合、展示与导出归一化流记录；域名、应用识别、风险与情报命中依赖外部数据源。
- 实时模式的规则状态（命中次数、字节、最近命中时间）不读取；显示为空或 `null`，不会模拟。
- 认证为本地多用户账号 + 会话 Cookie（`Path=/api; HttpOnly; SameSite=Strict`）；管理员可通过 `/admin/users` 创建/停用用户、分配角色与细粒度容器/Compose/apply 授权。正常 live 重启保留自定义用户与会话，仅 demo→live 迁移清除旧演示账号。已提供 TOTP、WebAuthn Passkeys（无密码/密码后第二步/Apply step-up）、一次性恢复码、`MFA_ENFORCEMENT=admins|privileged|all` 强制注册策略与通用 OIDC Authorization Code+PKCE SSO（见 [PHASE3-SECURITY.md](PHASE3-SECURITY.md)）。生产设置 `MFA_ENFORCEMENT=privileged` 或至少 `admins`，配置与控制台外部 HTTPS 主机名一致的 `WEBAUTHN_RP_ID/ORIGINS`；OIDC 默认关闭，尚无 LDAP/RADIUS/SCIM/单点登出。主密钥可用 `VANTAGE_KEY_PROVIDER=vault-kv|file|env`，轮换用停服备份后的 `npm run rotate-data-key`。用 [ROOTLESS-PODMAN.md](ROOTLESS-PODMAN.md) 与 `deploy/` 模板配置独立 HTTPS 域名。实时模式至少 12 位引导管理员密码，公开示例占位串会被拒绝。攻防演练与后续整改见[安全审查报告](SECURITY-REVIEW.md)、[审计整改报告](AUDIT-REMEDIATION.md)。
- 仅对单一控制台事务提供应用前校验；未实现路由器级配置锁或与外部变更管理系统的分布式锁。
- 未做多实例高可用：SQLite 与本地会话存储面向单实例部署。若需多副本，需要外置数据库与会话存储改造。

## 8.1 Podman 应用中心、WireGuard 与 Tailscale 运行说明

### Podman（生产优先）与可选 Docker 兼容端点

Vantage 实时模式默认连接 Linux Podman socket，而非 Docker daemon。Podman 提供 Docker-compatible HTTP API，适配器会先 `/_ping` 协商 API 版本（Podman 常见 `1.41`）并从 `/version` `/info` 识别引擎类型，界面显示 Podman 或 Docker 兼容。

```bash
# 在运行 Podman 的 Linux 主机上（rootful 示例）
sudo systemctl enable --now podman.socket
sudo systemctl status podman.socket
# Vantage 默认会使用：
# PODMAN_HOST=unix:///run/podman/podman.sock

# rootless 示例：Vantage 进程用户与 rootless Podman 为同一用户，XDG_RUNTIME_DIR 已设置时默认使用
systemctl --user enable --now podman.socket
export PODMAN_HOST="unix://${XDG_RUNTIME_DIR}/podman/podman.sock"
```

- `PODMAN_HOST` 优先，其次 `CONTAINER_HOST`，最后兼容 `DOCKER_HOST`。Windows 开发机默认 named pipe 是 Docker Desktop 开发回退，不是 Linux 生产推荐。
- Vantage 进程用户需要对 socket 的访问权限（rootless 时通常必须以同一用户运行，或正确配置 socket 权限/组）；不要把 socket 暴露到不可信网络。
- `PLUGIN_DIR` 指定 `.vapp.json` 模板目录，默认项目 `plugins/`。应用中心“重新扫描插件”或管理员 `POST /api/apps/reload` 后刷新。模板仅数据，不执行脚本。
- live 安装会真实拉取镜像、创建命名卷/网络、启动容器；公有镜像无需 registry 凭据，私有 registry 认证不在本版范围。首次在生产启用前请用非关键容器验证 rootless 端口映射（<1024 端口可能受限）、日志驱动及 SELinux/AppArmor 策略。
- **验证状态：** 开发 Windows 机没有 Podman socket，Podman/Docker 适配器由 **49 项 mock HTTP 测试**覆盖；此外已在隔离 VyOS 2026.11 测试 VM（内置 Podman 5.8.8）通过 SSH 隧道完成真实 rootful 验收：真实拉取 `redis:7-alpine`、真实 Compose 两服务部署/健康/停止/启动/下线、真实占用及运行中容器删除修复。未在生产环境执行；rootless bridge 在该精简 VM 缺少 `pasta` 未通过。详见 [ISTORE-COMPATIBILITY.md](ISTORE-COMPATIBILITY.md) 与 [DOCKER-STORE-COMPOSE.md](DOCKER-STORE-COMPOSE.md)。

### Docker 商店、镜像拉取与 Compose 的实时行为

- Docker 商店 `/apps` 用 `imagePresent/imageSizeBytes` 对比引擎本地镜像，手动拉取 `POST /api/images/pull` 走同一 Podman 兼容 `/images/create` 流；只支持公开镜像，不含私有 registry 登录。拉取任务保存在内存，Vantage 重启不会恢复进度，但镜像由 Podman 持久化。真实网络耗时/失败取决于 registry、磁盘、架构和 rate limit。
- Podman 管理 `/containers` 的占用来自实际引擎：Docker/Podman `/containers/json?size=1` 支持程度随版本而变，不支持时只把 `containersWritableKnown` 标 false；卷 UsageData 未报告时 UI 显示未知，合计仅指已知项。健康状态来自引擎 HEALTHCHECK/Status，不额外发任意 HTTP 探针。
- Compose 栈 `/api/stacks` 原生调用 Podman 兼容适配器创建容器/网络/卷，不运行宿主 Compose CLI。实时部署会拉取缺失镜像并按依赖顺序启动；创建多个服务时等待拉取/启动可能超过默认30秒，配置足够大的 `CONTAINER_ENGINE_TIMEOUT_MS` 并先在隔离主机验证。Compose 定义（含 environment 中的密码）保存在 Vantage SQLite `container.stacks.v1`；推荐改用独立 Secrets Vault `${SECRET:name}`，值只写不读且部署时才在内存解析，轮换后需 redeploy。Vault 与 TOTP 密钥同样依赖 `VANTAGE_DATA_KEY`（未配置时明确不可用，已启用 MFA 账号 fail-closed），详见 [PHASE2-SECURITY.md](PHASE2-SECURITY.md)。强烈建议配置 `VANTAGE_DATA_KEY`，新保存的定义会以 AES-256-GCM `enc:v1` 加密，POSIX 下数据库/WAL/SHM 自动 `0600`、目录 `0700`。未配置 key 时为明文兼容；启用 key 前已有的明文页/WAL/备份不会自动擦除，应轮换旧秘密或重建库，密钥需独立备份且丢失不可恢复。默认下线保留命名卷，只有显式 `removeVolumes:true` 才删除。新安装/Compose 隐式端口默认只绑定 `127.0.0.1`；显式 `0.0.0.0` 在软路由上可能经 PREROUTING DNAT 绕过 VyOS INPUT，必须确认策略。示例占位密码未改会拒绝部署。真实 VM nftables 已验证回环绑定。实时路径已用隔离 VyOS VM 的 rootful Podman 5.8.8 验证拉取、真实健康检查、Compose 生命周期与删除修复；未在生产环境验证。真实 Podman 的兼容列表不返回 health 时，Vantage 会对带 `vantage.*` 标签的运行中容器补充 inspect。实时 CPU/内存仍不采集显示为未知，不伪造。

### WireGuard（已对隔离 VyOS 2026.11 实测）

- 本版只管理已有接口的 peer，不创建/删除接口，不接收客户端私钥，不管理 PSK，不改路由/防火墙。每项修改先暂存、由管理员应用并限时确认。
- **重要版本差异：** VyOS 2026 rolling 将 peer 远端端点从旧的单叶 `endpoint host:port` 改为 `address <IP>` 或 `host-name <FQDN>` 加 `port <port>`。Vantage 写入新语法，读取同时兼容旧字段用于只读迁移。文档参考 [VyOS Rolling WireGuard](https://docs.vyos.io/en/rolling/configuration/interfaces/wireguard.html)。
- 隔离测试机 `wg88` 的实测流程：读取由私钥派生的接口公钥且不回显私钥 → 新增带 IPv4 Endpoint/Keepalive 的 peer → 清空 Endpoint/改 Allowed IPs/Keepalive → 改为域名 Endpoint → 删除 peer，全部经 Vantage 暂存/应用/确认并写入配置；最后删除整个实验接口并保存，运行/启动配置恢复基线（接口0）。测试机不是生产路由器。
- live 的握手时间/Rx/Tx 属于运行时遥测，本版尚未通过 op-mode 采集，界面显示 `—`，不会填假数据。

### Tailscale（只读，同机集成）

- 实时模式仅调用固定的 `tailscale status --json`（`execFile`，无 shell），Vantage 必须与 `tailscaled` 运行在同一主机并具有 CLI/socket 访问权限。可通过 `TAILSCALE_BIN` 指定可执行文件绝对路径。
- 页面展示 `BackendState`、tailnet/MagicDNS、本机/对等端在线、握手、流量、relay/路径与密钥到期；不返回节点私钥/auth key。错误输出仅显示可读排查提示。未安装/未登录/超时返回 `available:false`，UI 给排查建议。
- 本版故意只读：不提供登录、退出、改 exit node、subnet router、MagicDNS 等写操作，避免远程断开管理链路。需要这些配置请使用主机 `tailscale` CLI 或官方管理台。
- App Center 的 Tailscale 模板是另一条路径：在容器宿主上以 **userspace** 模式加入 tailnet，不需要 `/dev/net/tun` 或特权；不能作为内核级 subnet router/exit node。`TS_AUTHKEY` 为密码字段不会回显或落库到 Vantage 数据库。
- **验证状态：** 开发机没有 `tailscale` CLI，因此没有实测真实 tailnet；已用构造的官方状态形状验证白名单解析/不泄露字段，并实测 live 缺失 CLI 时明确降级。

### Wake-on-LAN

诊断中心可向单播 MAC 发送标准 102 字节魔术包，UDP 目标端口固定 9，可指定 IPv4 定向广播地址，默认 `255.255.255.255`。live 由 Vantage 主机发包，只有目标与它在同一二层广播域且网卡/BIOS 启用 WoL 才可能唤醒；无送达回执。跨 VLAN 需宿主/网络允许定向广播，控制台不会自动开放转发。操作限管理员/操作员、每来源每分钟 10 次并审计。未向开发机所在真实局域网做广播验收。

## 9. 常见问题

| 现象 | 排查方向 |
| --- | --- |
| 启动立即退出，提示需要环境变量 | 实时模式必须配置 `VYOS_API_URL`、`VYOS_API_KEY`、至少 12 位的 `DASHBOARD_ADMIN_PASSWORD` |
| 登录后页面提示 API 错误 | 检查 Vantage 主机到 VyOS HTTPS 端口的网络、证书信任、API Key；查看服务端日志（不会记录密钥） |
| 浏览器写操作返回 `CSRF_FAILED` | 浏览器客户端必须由官方前端发送 `X-Vantage-Client: web`；自行编写脚本/curl 除机器 Bearer ingest 外，POST/PUT/DELETE 均加此头。经反代时确认保留原始 Host、`X-Forwarded-Proto`，且 `TRUST_PROXY=true` 只在可信代理后开启 |
| 登录后立刻掉线 | HTTPS 部署需 `COOKIE_SECURE=true`；检查代理是否正确传递 HTTPS；检查系统时间 |
| 页面有配置但流量 / 审计为空 | 实时模式不模拟遥测；配置 `NETFLOW_PORT` 或 `INGEST_TOKEN` 接入真实数据 |
| 防火墙某条规则看不到 | 可能是不支持的 action（如 `continue`）或结构；界面会给出解析提示。该规则编号仍被保留，不会被新规则覆盖 |
| 确认后提示保存失败 | 运行配置已停止回滚但 `/config-file save` 失败；请登录路由器检查磁盘 / 权限并手工保存，再核对启动配置 |
| 应用后很快自动消失、API 短暂不可达 | 未在倒计时内点击「保留更改」；VyOS commit-confirm 到期后可能重启并恢复到保存配置。控制台会显示“回滚中”，核对配置指纹后标记 `reverted`；请在带外通道确认设备恢复 |
| 历史显示「自动回滚时出现异常：等待期间无法确认路由器恢复」 | 表示控制台在 120 秒内未能确认配置恢复，并不等同于路由器一定未回滚。请立即通过 SSH / 串口核对运行配置与启动配置，再决定是否手工恢复 |
| 旧版或 2026.x 的 DHCP 保留应用失败 | VyOS 2026.x 的静态映射 MAC 节点为 `mac` 且以主机名为节点名；旧版为 `mac-address`。控制台通过 `/info` 版本选择并回退，若 `/info` 不可用可设置 `VYOS_VERSION`；请检查暂存 diff 与路由器模板 |
