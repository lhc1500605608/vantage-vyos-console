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
| `GET /api/firewall` | 已登录 | 三条 IPv4 过滤链及解析提示 |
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

- `firewall.rule.add` / `firewall.rule.toggle` / `firewall.rule.delete`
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

## 5. 管理员专属接口

| 方法与路径 | 权限 | 说明 |
| --- | --- | --- |
| `GET /api/admin/audit?page=1&pageSize=30` | admin | 追加式操作审计；`pageSize` 上限 100；包含登录、变更、导出、配置读取、越权/CSRF/限流拒绝等；不记录密码或会话令牌 |
| `GET /api/config/running` | admin | 返回 `{"text":"…"}` 脱敏只读配置快照；每次读取写入审计 |
| `POST /api/security/events/:id/resolve` | admin / operator | `{"resolved":boolean}`；仅 demo 事件可处置，实时模式无合成事件 |

`operator` 与 `viewer` 调用管理员接口一律返回 `403 FORBIDDEN` 并计入安全审计。演示审计与变更历史只存在于 demo 数据库；demo→live 切换会清除合成数据，live 数据库拒绝原地启动 demo。
