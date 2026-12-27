# Vantage HTTP API 参考

Vantage 的 Web 界面本身完全通过本机同源的 `/api` REST 接口工作，因此脚本、自动化测试和外部采集器可以复用同一套接口。默认地址为 `http://127.0.0.1:8787`；所有请求与响应使用 UTF-8 JSON（CSV 导出除外）。

> 不要把本文示例中的 `admin/admin` 或占位令牌用于公网。`admin/admin` 是本机 demo 的便捷默认值；live 模式的密码由服务端 `DASHBOARD_ADMIN_PASSWORD` 决定且至少 12 位。

## 1. 认证与会话

普通 API 不使用前端 token，而是使用登录后服务端签发的 `HttpOnly` Cookie：

1. `POST /api/auth/login`，JSON 为 `{"username":"admin","password":"admin"}`（demo）。
2. 成功返回 `200` 及 `Set-Cookie: vantage_session=…; HttpOnly; SameSite=Strict; Path=/`。
3. 后续请求在 `Cookie` 头携带该会话。浏览器自动携带；脚本需保存 Cookie。
4. `POST /api/auth/logout` 立即在服务端撤销当前会话。

错误统一为 `{"error":{"code":"…","message":"…","details":…}}`。常见状态：`400 VALIDATION_ERROR`、`401 UNAUTHENTICATED / INVALID_CREDENTIALS`、`403 FORBIDDEN / CSRF_FAILED`、`409` 状态或并发冲突、`413 PAYLOAD_TOO_LARGE`、`415 UNSUPPORTED_MEDIA_TYPE`、`429 LOGIN_THROTTLED / LOGIN_RATE_LIMITED`。

所有 `/api` 响应带 `Cache-Control: no-store`。写操作必须使用 `Content-Type: application/json`（可带 `charset=utf-8`）；带 `Origin` 时必须与当前服务同源。非浏览器客户端可以不带 `Origin`，浏览器跨站请求会被 `SameSite=Strict`、同源检查和 JSON 预检共同阻止。

### PowerShell 会话示例

```powershell
$base = 'http://127.0.0.1:8787'
$session = New-Object Microsoft.PowerShell.Commands.WebRequestSession
$credential = @{ username = 'admin'; password = 'admin' } | ConvertTo-Json
$login = Invoke-RestMethod -Uri "$base/api/auth/login" -Method Post -ContentType 'application/json' -Body $credential -WebSession $session
$overview = Invoke-RestMethod -Uri "$base/api/overview?range=24h" -WebSession $session
$overview.router.hostname
```

### JavaScript 同源示例

```js
await fetch('/api/auth/login', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  credentials: 'same-origin',
  body: JSON.stringify({ username: 'admin', password: 'admin' }),
});
const state = await (await fetch('/api/changes', { credentials: 'same-origin' })).json();
```

## 2. 公开与认证端点

| 方法与路径 | 权限 | 说明 |
| --- | --- | --- |
| `GET /api/health` | 公开 | `{status:"ok",mode}`，不返回敏感配置 |
| `GET /api/meta` | 公开 | 产品版本与模式；demo 仅列出仍使用内置公开值的演示账号 |
| `GET /api/auth/me` | 公开 | `{user:null}` 或当前会话用户与模式 |
| `POST /api/auth/login` | 公开 | 登录并签发随机会话 Cookie；受分层登录限流保护 |
| `POST /api/auth/logout` | 公开 | 删除当前会话并清除 Cookie |
| `GET /api/overview?range=1h\|24h` | 已登录 | 概览、接口摘要、流量曲线、健康与风险信息；未采集值返回 `null`/空 |
| `GET /api/interfaces` | 已登录 | 接口列表 |
| `GET /api/routes` | 已登录 | 静态路由 |
| `GET /api/firewall` | 已登录 | 三条 IPv4 过滤链、规则匹配条件、可复用对象 `aliases`（含 `usedBy` 引用计数）及解析提示 |
| `GET /api/nat` | 已登录 | 目的 NAT、MASQUERADE 与保留提示 |
| `GET /api/dhcp` | 已登录 | 地址池、静态保留、租约与上游 DNS（实时模式租约可能为空） |
| `GET /api/clients` | 已登录 | 终端列表及风险状态；实时模式尚未采集终端时为空 |
| `GET /api/security` | 已登录 | 活动封禁、演示事件、控制项与评分；实时模式事件/评分不伪造 |
| `GET /api/system` | 已登录 | 设备、服务、存储策略与提示 |
| `GET /api/search?q=…` | 已登录 | 全局搜索终端、规则、路由与流；`q` 最长 80 字符 |
| `GET /api/changes` | 已登录 | `{staged,pendingConfirm,history,confirmSeconds}`，不含内部 action/snapshot |
| `GET /api/audit/settings` | 已登录 | 保留期、域名采集与采集器启用状态 |
| `PUT /api/audit/settings` | admin / operator | `{"retentionDays":7\|30\|90,"captureDomains":boolean}`，至少一项 |

## 3. 流量审计、导出与接入

| 方法与路径 | 权限 | 说明 |
| --- | --- | --- |
| `GET /api/audit/flows` | 已登录 | 查询流记录；参数 `range=1h\|3h\|24h`、`q`、`category`、`risk`、`action`、`clientId`、`page`、`pageSize`；分页必须为正整数，`pageSize` 上限 100 |
| `GET /api/audit/flows/:id` | 已登录 | 单条流详情；非法或不存在的 ID 返回 404 |
| `GET /api/audit/flows/export` | 已登录 | 同查询条件导出 UTF-8 BOM CSV，最多 20,000 行；响应含 `X-Export-Count`、`X-Export-Truncated`，导出写审计 |
| `GET /api/audit/insights?range=1h\|3h\|24h` | 已登录 | 类别、应用、域名、终端排行与洞察 |
| `POST /api/ingest/flows` | Bearer | 机器采集接口，不使用浏览器 Cookie |

**HTTP 流接入：** `Authorization: Bearer <INGEST_TOKEN>`，`Content-Type: application/json`，请求体为 `{"flows":[ … ]}`，每批 1–500 条。`srcIp`、`dstIp`、`dstPort` 必填；`ts` 为毫秒时间戳，不能超前当前时间 5 分钟以上或早于一年前；`protocol` 为 `TCP|UDP|ICMP|OTHER`，`action` 为 `allow|block|reject`，`risk` 为 `low|medium|high|critical`。未知字段被拒绝。成功返回 `202 {"accepted":n}`。令牌应通过 HTTPS 传输并妥善保管，详见 [实时部署说明](LIVE-DEPLOYMENT.md)。

## 4. 受控变更 API

变更遵循 **暂存 → 应用 → 确认保留**。暂存只校验并生成 diff，不写路由器；同一时刻只允许一个 `staged` 或 `pending_confirm` 事务，并发请求由服务端串行化。演示模式修改合成状态；实时模式通过 VyOS commit-confirm 执行，未确认可能触发路由器回滚/重启。

| 方法与路径 | 权限 | 说明 |
| --- | --- | --- |
| `POST /api/changes` | admin / operator | 请求体 `{"type":"…","payload":{…}}`，返回 `201 {change}`（`staged`）及 `diff` |
| `POST /api/changes/:id/apply` | admin | 应用指定暂存变更，返回 `pending_confirm` 与 `confirmDeadline` |
| `POST /api/changes/:id/confirm` | admin | 在截止前确认；实时模式停止计时并保存启动配置，返回 `{change,warnings}` |
| `POST /api/changes/:id/discard` | admin；operator 仅限自己暂存 | 丢弃尚未应用的变更 |

动作类型（具体字段由服务端 Zod 严格校验，界面会给出预览）：

- `firewall.rule.add` / `firewall.rule.edit` / `firewall.rule.toggle` / `firewall.rule.delete`
- `firewall.chain.default.set`：`{"chain":"forward","defaultAction":"drop"}`（仅 `accept` / `drop`）
- `firewall.alias.add` / `firewall.alias.update` / `firewall.alias.delete`
- `nat.rule.add` / `nat.rule.toggle` / `nat.rule.delete`
- `route.add` / `route.toggle` / `route.delete`
- `interface.description.set`
- `security.block_source` / `security.unblock_source`
- `dhcp.reservation.add` / `dhcp.reservation.delete`
- `client.block` / `client.unblock`（仅 demo 终端）

```powershell
$changeBody = @{ type = 'route.toggle'; payload = @{ destination = '172.16.99.0/24'; enabled = $false } } | ConvertTo-Json -Depth 6 -Compress
$staged = Invoke-RestMethod -Uri "$base/api/changes" -Method Post -ContentType 'application/json' -Body $changeBody -WebSession $session
# 人工核对 diff 后，管理员显式应用并确认：
Invoke-RestMethod -Uri "$base/api/changes/$($staged.change.id)/apply" -Method Post -ContentType 'application/json' -Body '{}' -WebSession $session
Invoke-RestMethod -Uri "$base/api/changes/$($staged.change.id)/confirm" -Method Post -ContentType 'application/json' -Body '{}' -WebSession $session
```

演示实例可安全试用以上流程；不要对真实生产路由器直接执行未经核对的脚本。`confirmSeconds` 在实时模式向上取整为 VyOS 整数分钟（最低 60 秒）；超时后控制台最多等待 120 秒核对路由器恢复。

### 防火墙对象与高级规则示例

对象类型与 VyOS 节点映射：`address → address-group`（IPv4 地址或 `start-end` 范围）、`network → network-group`（IPv4 CIDR）、`port → port-group`（端口或 `start-end`）、`mac → mac-group`（单播 MAC）。名称以字母开头，最多 40 字符；成员 1–128 个，自动去重并规范化。

```json
{
  "type": "firewall.alias.add",
  "payload": {
    "name": "WEB_PORTS",
    "type": "port",
    "description": "Web 服务端口",
    "members": ["80", "443", "8080-8443"]
  }
}
```

更新对象使用 `firewall.alias.update`，载荷同样为 `{name,type,description,members}`；类型和名称不可变，接口计算新增/删除成员并生成最小差异操作。删除 `firewall.alias.delete` 载荷 `{"name":"WEB_PORTS"}`；仍被规则引用时返回 `409 ALIAS_IN_USE`。

规则新增/编辑载荷示例（编辑额外带 `id`）：

```json
{
  "type": "firewall.rule.add",
  "payload": {
    "chain": "forward",
    "description": "办公网访问 Web 服务",
    "action": "accept",
    "protocol": "tcp_udp",
    "sourceGroup": { "type": "network", "name": "OFFICE_NETS" },
    "destinationPortGroup": { "type": "port", "name": "WEB_PORTS" },
    "log": false
  }
}
```

- `protocol`：`any | tcp | udp | tcp_udp | icmp`；`tcp/udp/tcp_udp` 才允许端口或端口对象。
- `sourcePort` / `destinationPort` 接受单端口、`start-end` 范围、逗号列表（最多16项）；VyOS 规则值如 `443,8443-8450`。NAT 仍保持单端口模型。
- `sourceGroup` / `destinationGroup`：`address|network|mac` 对象；`sourcePortGroup` / `destinationPortGroup`：`port` 对象。对象须存在且类型匹配；省略或 `null` 表示清除该引用。
- `firewall.rule.edit` 保留原规则编号，通过同一原子批次先删除旧节点再写入完整新条件，启停状态和统计保持；安全封禁/终端隔离托管规则返回 `409 MANAGED_RULE`。
- 实时操作映射为 `firewall group <type> <name> …` 与 `firewall ipv4 <chain> filter rule <id> {source|destination} group <group-type> <name>`；已用 VyOS 2026.11 实测。

## 4.1 网络诊断 API

`POST /api/diagnostics/ping | traceroute | dns | tcp`，仅 `admin` / `operator`；每来源每分钟最多 20 次，全部写入 `diagnostics.<kind>` 审计。请求体严格校验，不接受 URL、参数或 shell 元字符。

| 端点 | 请求体 | 说明 |
| --- | --- | --- |
| `/api/diagnostics/ping` | `{"host":"192.0.2.10","count":3}` | `count` 1–4；返回发送/收到/丢包率/RTT |
| `/api/diagnostics/traceroute` | `{"host":"192.0.2.10","maxHops":8}` | `maxHops` 1–16；返回逐跳文本与跳数 |
| `/api/diagnostics/dns` | `{"hostname":"nas.example.com","type":"A"}` | `type`：`A|AAAA|CNAME|MX|TXT|NS`；域名不能是 IP |
| `/api/diagnostics/tcp` | `{"host":"192.0.2.10","port":443}` | 端口 1–65535；只做 TCP 握手后立即关闭，不发送应用数据 |

统一返回 `DiagnosticResult`：

```json
{
  "kind": "tcp", "target": "192.0.2.10:443", "mode": "demo",
  "source": "demo-simulator", "simulated": true, "ok": true,
  "startedAt": 1790000000000, "durationMs": 41.08,
  "summary": "模拟结果：192.0.2.10:443 可以建立 TCP 连接。",
  "fields": [{ "label": "TCP 端口", "value": "443" }],
  "lines": ["TCP 192.0.2.10:443 可建立连接（演示模拟）"], "error": null
}
```

- **demo**：结果确定、可重复，`simulated:true`、`source:"demo-simulator"`，绝不发包；含 `offline`、`unreachable`、`.invalid`、`.down` 的目标模拟失败。
- **live**：`simulated:false`、`source:"console-host"`；DNS 用系统解析器、TCP 用 `node:net`、Ping/Traceroute 用无 shell 的 `execFile` 调用主机系统命令。探测源是 Vantage 主机而非路由器本机，缺少命令或超时会返回 `ok:false` 与明确错误码。原生 Windows 输出按系统代码页解码，并用 `TTL` 与数值行做本地化无关解析。

### Wake-on-LAN（4.1.1）

`POST /api/tools/wol`，仅 `admin` / `operator`，每来源每分钟最多 10 次并审计为 `tools.wol`。Body：`{"mac":"A8:60:B6:1C:4E:21","broadcast":"10.10.10.255"}`；`broadcast` 可省略默认 `255.255.255.255`，需为 IPv4 广播地址（末字节 `.255`，拒绝回环/组播）。MAC 仅接受非零、非广播的单播地址，大小写/分隔符会规范化。标准包固定 102 字节（6×`FF` + MAC×16），UDP 端口固定 9。

返回 `WolResult`：`{mac,broadcast,port,ok,simulated,bytesSent,startedAt,durationMs,summary,warning}`。demo `simulated:true, bytesSent:0` 绝不发包；live 通过 Node `dgram` 从 Vantage 主机发 UDP 广播，成功仅代表交给套接字，无送达回执。仅同一二层广播域内且 BIOS/网卡启用 WoL 才可能唤醒；跨 VLAN 需网络侧允许定向广播，Vantage 不自动开放此类转发。

## 4.2 Podman 容器引擎 API（兼容 Docker API）

实时模式优先连接 Podman 的 Docker-compatible HTTP API，不依赖 Docker CLI/daemon。配置：`PODMAN_HOST` / `CONTAINER_HOST`（兼容回退 `DOCKER_HOST`），默认 Linux rootful `unix:///run/podman/podman.sock`（若设置了 `XDG_RUNTIME_DIR` 则使用该目录下 `podman/podman.sock`）。Windows 开发默认 fallback 为 Docker Desktop named pipe。`tcp://` 明文需显式 `CONTAINER_ALLOW_INSECURE_TCP=true`，不建议生产使用。demo 使用状态持久化在 SQLite 的确定性模拟引擎，`engine:'simulated'`。

| 方法与路径 | 权限 | 说明 |
| --- | --- | --- |
| `GET /api/containers` | 已登录 | `DockerData`：`engine`、`containers`、`images`、`networks`、`volumes`。live 引擎不可用返回 `engine.available:false,error` 与空列表，不伪造数据 |
| `GET /api/containers/:id/logs?tail=200` | admin / operator | 最近 1–500 行标准输出/错误；纯文本、去 ANSI、限制单行长度；`truncated` 表示是否裁切；live 解析 Docker/Podman 多路复用流 |
| `POST /api/containers/:id/start` / `stop` / `restart` | admin / operator | 即时容器生命周期操作（非 VyOS 配置），写 `container.*` 审计 |
| `DELETE /api/containers/:id` | admin | Body 可选 `{"removeVolumes":true}`；对 Vantage 托管应用会显式清理其命名卷（引擎 `v=1` 只处理匿名卷） |
| `DELETE /api/images/:id` | admin | 仅允许删除未使用镜像；使用中返回 `409 DOCKER_IMAGE_IN_USE` |
| `POST /api/images/prune` | admin | 清理悬空未使用镜像，返回 `{removed,reclaimedBytes}` |
| `POST /api/images/pull` | admin | Body `{reference:"redis:7-alpine"}`，返回 202 `ImagePullJob`；相同引用正在拉取时复用任务；不接收 registry 凭据 |
| `GET /api/images/pulls` | admin / operator | 最近最多 50 个内存拉取任务 `{jobs:ImagePullJob[]}` |
| `GET /api/images/pulls/:id` | admin / operator | 轮询任务：`status:queued|pulling|done|error`、`progress:{status,current,total,percent}`、`error,imageId,sizeBytes,simulated`；不存在 404 |
| `POST /api/networks` | admin | Body `{name,subnet?,gateway?,internal?}`；子网须对齐 IPv4 CIDR `/8–/30`，网关须在子网内 |
| `DELETE /api/networks/:id` | admin | 内置或仍有容器连接的网络拒绝删除 |
| `POST /api/volumes` | admin | `{name}`，名称符合引擎命名规则；重复 409 |
| `DELETE /api/volumes/:name` | admin | 使用中的卷拒绝删除；数据丢失不可恢复 |

`DockerEngineInfo.engine` 为 `podman | docker | simulated | unknown`；`simulated:true` 时 CPU/内存/日志均为合成数据并在 UI 标注。live 的列表 CPU/内存为 `null`（未采集，不伪造），`start/stop/restart` 后 inspect 可见真实 `startedAt/restartCount`。

`GET /api/containers` 还返回 `usage:DockerUsage`：`imagesBytes,volumesBytes,containersWritableBytes,totalBytes,reclaimableImagesBytes,reclaimableVolumesBytes,volumesSizeKnown,containersWritableKnown`。`totalBytes` 是已知项合计，不是宿主磁盘容量；未知卷/可写层用 `volumesSizeKnown:false` / `containersWritableKnown:false` 表示，不伪装为 0。容器新增 `health:healthy|unhealthy|starting|none|unknown`（引擎健康检查或 Status 标记，不做伪造 HTTP 探测）与 `writableBytes`（SizeRw，不可得为 null）。通用错误码：`DOCKER_NOT_FOUND(404)`、`DOCKER_UNAVAILABLE(503)`、`DOCKER_CONFLICT / DOCKER_IMAGE_IN_USE / DOCKER_NETWORK_IN_USE / DOCKER_NETWORK_BUILTIN / DOCKER_VOLUME_IN_USE(409)`。原始引擎错误只保留脱敏后的简短消息。

## 4.3 Docker 商店 / 声明式插件 API

清单格式、iStoreOS 兼容边界和 Podman 配置详见 [ISTORE-COMPATIBILITY.md](ISTORE-COMPATIBILITY.md)。模板目录由 `PLUGIN_DIR` 指定（默认 `plugins/`），只读取 `*.vapp.json`，Zod 严格拒绝未知字段、特权、host 网络、任意命令、脚本或非法镜像，错误展示在 `pluginErrors`。

| 方法与路径 | 权限 | 说明 |
| --- | --- | --- |
| `GET /api/apps` | 已登录 | `AppCenterData`：`mode,engine,catalog,installed,pluginErrors`；模板新增 `imagePresent,imageSizeBytes` 表示准确 tag 是否已在本地；已安装应用新增 `health`；不暴露任何密码设置值 |
| `POST /api/apps/reload` | admin | 重新扫描模板目录，返回 `{loaded,errors}`，写审计 |
| `POST /api/apps/install` | admin | Body `{templateId,instanceName,settings?:Record<string,string>,ports?:Record<string,number>}`；安装并启动，返回 `InstalledApp` |
| `POST /api/apps/:id/start` / `stop` / `restart` | admin / operator | `:id` 是实例标识 `instanceName`，写应用操作审计 |
| `POST /api/apps/:id/uninstall` | admin | `{removeVolumes?:boolean}`，默认保留命名卷；`true` 时删除该实例专属命名卷，返回 `{ok,removed,volumesRemoved}` |

安装校验：`instanceName` 小写字母开头、字母数字短横线、2–24 字符、不能以 `-` 结尾且唯一；未知模板 404 `APP_TEMPLATE_NOT_FOUND`；重复实例 409 `APP_INSTANCE_EXISTS`；主机端口 `tcp|udp` 与其他容器（包括停止容器保留的映射）冲突 409 `APP_PORT_CONFLICT`；未声明 env/port、必填缺失、select/number/boolean 非法 400。容器名 `vantage-<instanceName>`，网络默认 `vantage-apps`，命名卷 `vantage-<instanceName>-<volumeName>`，重启策略 `unless-stopped`。环境变量 `password` 类型仅传给引擎创建容器，值在 API/数据库/diff/审计中只显示掩码 `••••••••`；demo 模拟引擎不把 env 写入 SQLite。live 拉取公开镜像不附带 registry 凭据。

## 4.4 WireGuard VPN 对等端 API 与变更动作

`GET /api/vpn/wireguard`（已登录）返回 `WireGuardData`：`interfaces[]{name,description,addresses,listenPort,mtu,privateKeyConfigured,publicKey,enabled,peers[]}`。live 解析 `interfaces wireguard`；接口私钥只在服务器内存用于派生公钥，**从不返回或写审计**；PSK 只返回 `presharedKeyConfigured` 布尔。live 握手/Rx/Tx 尚无可信遥测返回 `null`；demo 为标注的模拟数据。

对等端修改只针对已存在接口，统一 `POST /api/changes`，仍走暂存/应用/限时确认：

- `wireguard.peer.add`：`{interface,name,description?,publicKey,allowedIps:[...],endpoint?,persistentKeepalive?}`。
- `wireguard.peer.edit`：同样字段，`interface+name` 定位且不可改名；完整替换受管条件，PSK/统计/未知字段保留，无变化 `409 NO_CHANGE`。
- `wireguard.peer.delete`：`{interface,name}`，高风险变更。

校验：peer 名称 `^[A-Za-z][A-Za-z0-9_-]{0,31}$`；公钥必须为标准 Base64 的 32 字节 X25519（44 字符、末尾 `=`、非全零）；Allowed IPs 为 1–32 个唯一规范化 IPv4/IPv6 CIDR；Endpoint 为 `IPv4:port`、`hostname:port` 或 `[IPv6]:port`，端口 1–65535；Keepalive 0–65535（0 视作不设置）。重复名称 `409 WIREGUARD_PEER_EXISTS`，同接口公钥重复 `409 WIREGUARD_KEY_CONFLICT`，接口/对等端不存在 404。

**VyOS 2026.x rolling 实测语法：** 添加/更新 Endpoint 分别写 `peer <name> address <IPv4|IPv6>`（域名写 `host-name <fqdn>`）与 `peer <name> port <port>`；不再写旧的单叶 `endpoint host:port`。编辑按旧值删除过时的 `address|host-name` 与 `port`，仅修改变化叶子；删除 `interfaces wireguard <iface> peer <name>`。解析同时兼容旧 `endpoint` 只读形态。本版不创建/删除接口、不管理接口私钥或 PSK、不自动生成客户端配置/二维码、不改静态路由/防火墙。

## 4.5 Tailscale 只读状态 API

`GET /api/tailscale`（已登录，只读）返回 `TailscaleStatus`。demo：`simulated:true, source:"demo-simulator", available:true` 的合成 tailnet。live：`TailscaleService` 在 Vantage 主机上以固定参数 `execFile(TAILSCALE_BIN, ['status','--json'], {timeout})` 读取；不接收用户命令、不经 shell、不返回 auth key/节点私钥。仅选取白名单字段：`version,backendState,tailnetName,magicDnsSuffix,account,self,peers,health,error,fetchedAt,notes`；节点含 `id,hostName,dnsName,ips,os,online,exitNode,exitNodeOption,lastSeenAt,lastHandshakeAt,rxBytes,txBytes,relay,currentAddress,tags,keyExpiryAt`。缺失 CLI/socket 无权限/超时/坏 JSON 时 `available:false, backendState:"Unavailable", error` 并返回空节点。Tailscale 的登录、退出、路由、exit node、subnet router 等写入仍在主机 CLI/管理台完成，本接口不提供。

## 4.6 Compose 栈 API（安全子集）

由管理员编写/校验/部署的多容器 Compose 定义，Vantage 原生解析并调用同一 Podman 兼容后端，不执行宿主 shell 的 `docker compose`/`podman compose`。完整支持的字段、禁止项与安全边界见 [DOCKER-STORE-COMPOSE.md](DOCKER-STORE-COMPOSE.md)。

| 方法与路径 | 权限 | 说明 |
| --- | --- | --- |
| `GET /api/stacks` | admin / operator | `ComposeStackData {mode,engine,stacks}`；定义含环境变量，只读访客 403 |
| `GET /api/stacks/examples` | admin / operator | 3 个可直接加载的安全示例：n8n+PostgreSQL、Redis Stack、Uptime Kuma |
| `POST /api/stacks/validate` | admin / operator | `{name,composeYaml}` → HTTP200 `ComposeValidationResult`，语法/安全错误为 `valid:false,error`，不创建资源 |
| `POST /api/stacks` | admin | `{name,description?,composeYaml}`；预检→创建网络/命名卷→按依赖拓扑启动；成功 201；失败回滚本次资源并保留 failed 定义 |
| `POST /api/stacks/:name/start` / `stop` / `restart` | admin / operator | 按依赖顺序启动/重启，停止用逆序；返回派生 `ComposeStack` |
| `POST /api/stacks/:name/redeploy` | admin | `{composeYaml,description?}`；先校验，再重建该栈容器并保留命名卷/网络，失败记录 lastError |
| `POST /api/stacks/:name/down` | admin | `{removeVolumes?:boolean}`；移除容器、栈网络与定义；默认保留命名卷，true 时显式删除 |

`ComposeStack.status`：`running`（全部运行且无 unhealthy）、`degraded`（部分运行/运行但 unhealthy）、`stopped`（全部停止/退出）、`failed`（缺失/部署失败）、`unknown`。`services[]` 含 name/containerName/containerId/state/health/statusText/image/ports/dependsOn/cpuPercent/memoryBytes。资源命名固定为 `vantage-stack-<stack>-<network|volume|service>` 并带 `vantage.stack`/`vantage.service` 标签；栈容器不混入商店的已安装应用计数。错误码：`STACK_NOT_FOUND(404)`、`STACK_EXISTS/STACK_CONFLICT/STACK_PORT_CONFLICT/STACK_RESOURCE_CONFLICT/STACK_SERVICE_MISSING(409)`、`COMPOSE_INVALID(400)`、`STACK_DEPLOY_FAILED(502)`、`CONTAINER_ENGINE_UNAVAILABLE(503)`。Compose env 可能含密码，明文存于 Vantage SQLite，仅 admin/operator 可读取，审计不记录 env。

## 5. 管理员专属接口

| 方法与路径 | 权限 | 说明 |
| --- | --- | --- |
| `GET /api/admin/audit?page=1&pageSize=30` | admin | 追加式操作审计；`pageSize` 上限 100；包含登录、变更、导出、配置读取、越权/CSRF/限流拒绝等；不记录密码或会话令牌 |
| `GET /api/config/running` | admin | 返回 `{"text":"…"}` 脱敏只读配置快照；每次读取写入审计 |
| `POST /api/security/events/:id/resolve` | admin / operator | `{"resolved":boolean}`；仅 demo 事件可处置，实时模式无合成事件 |

`operator` 与 `viewer` 调用管理员接口一律返回 `403 FORBIDDEN` 并计入安全审计。演示审计与变更历史只存在于 demo 数据库；demo→live 切换会清除合成数据，live 数据库拒绝原地启动 demo。
