# Vantage HTTP API 参考

Vantage 的 Web 界面本身完全通过本机同源的 `/api` REST 接口工作，因此脚本、自动化测试和外部采集器可以复用同一套接口。默认地址为 `http://127.0.0.1:8787`；所有请求与响应使用 UTF-8 JSON（CSV 导出除外）。

> 不要把本文示例中的 `admin/admin` 或占位令牌用于公网。`admin/admin` 是本机 demo 的便捷默认值；live 模式的密码由服务端 `DASHBOARD_ADMIN_PASSWORD` 决定且至少 12 位。

## 1. 认证与会话

普通 API 不使用前端 token，而是使用登录后服务端签发的 `HttpOnly` Cookie：

1. `POST /api/auth/login`，JSON 为 `{"username":"admin","password":"admin"}`（demo）。
2. 成功返回 `200` 及 `Set-Cookie: vantage_session=…; HttpOnly; SameSite=Strict; Path=/api`（HTTPS 时加 `Secure`，不设 Domain）。Cookie 只随 `/api/*` 请求发送，不会发往同主机的容器应用根页面。
3. 后续请求在 `Cookie` 头携带该会话。浏览器自动携带；脚本需保存 Cookie。
4. `POST /api/auth/logout` 立即在服务端撤销当前会话。

错误统一为 `{"error":{"code":"…","message":"…","details":…}}`。常见状态：`400 VALIDATION_ERROR`、`401 UNAUTHENTICATED / INVALID_CREDENTIALS / API_KEY_INVALID`、`403 FORBIDDEN / CSRF_FAILED / API_KEY_FORBIDDEN`、`409` 状态或并发冲突、`413 PAYLOAD_TOO_LARGE`、`415 UNSUPPORTED_MEDIA_TYPE`、`429 LOGIN_THROTTLED / LOGIN_RATE_LIMITED / API_KEY_RATE_LIMITED`。机器调用也可使用管理员签发的 API 密钥，见 1.3。

所有 `/api` 响应带 `Cache-Control: no-store`。写操作必须使用 `Content-Type: application/json`（可带 `charset=utf-8`）；带 `Origin` 时必须与当前服务同源。**所有非机器 Bearer 写请求（POST/PUT/DELETE，包括不带 Origin 的脚本）默认必须附加 `X-Vantage-Client: web`**，否则 `403 CSRF_FAILED`；仅显式 `CSRF_REQUIRE_HEADER=false` 可恢复旧 Origin-only 模式。`POST /api/ingest/flows` 在 CSRF 中间件之前以 Bearer 独立鉴权，不需要该头。
登录后非管理员权限以 `SessionUser.permissions` 返回并每请求从数据库重新加载。`admin` 隐式全部；默认 `operator` 仅 `containers.managed.operate`；`viewer` 默认无附加权限。权限 ID：`containers.managed.operate`、`containers.unmanaged.read`、`containers.unmanaged.logs`、`containers.unmanaged.operate`、`containers.unmanaged.admin`、`compose.yaml.read`、`compose.deploy`、`changes.apply`。角色仍是登录/基础路由边界，不能被权限绕过。

### PowerShell 会话示例

```powershell
$base = 'http://127.0.0.1:8787'
$session = New-Object Microsoft.PowerShell.Commands.WebRequestSession
$credential = @{ username = 'admin'; password = 'admin' } | ConvertTo-Json
$headers = @{ 'X-Vantage-Client' = 'web' }
$login = Invoke-RestMethod -Uri "$base/api/auth/login" -Method Post -ContentType 'application/json' -Headers $headers -Body $credential -WebSession $session
# 后续所有写请求也传入 -Headers $headers；GET 不需要该头。
$overview = Invoke-RestMethod -Uri "$base/api/overview?range=24h" -WebSession $session
$overview.router.hostname
```

### JavaScript 同源示例

```js
await fetch('/api/auth/login', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json', 'X-Vantage-Client': 'web' },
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
| `POST /api/auth/login` | 公开 | 无 MFA 用户返回 `AuthInfo {user,mode}` 并签发会话 Cookie；已启用 TOTP 且密码正确返回 `LoginChallenge {mfaRequired:true,challengeToken,expiresAt,mode}` 且绝不签发会话；受分层登录限流保护 |
| `POST /api/auth/login/totp` | 公开+CSRF头 | `{challengeToken,code}`，成功签发会话返回 `AuthInfo`；错误码/重放 `401 MFA_INVALID_CODE`，挑战无效/过期/用完 `401 MFA_CHALLENGE_INVALID`；无/错密钥 `503 MFA_UNAVAILABLE` fallback 禁止 |
| `POST /api/auth/logout` | 公开 | 删除当前会话并清除 Cookie |
| `GET /api/overview?range=1h\|24h` | 已登录 | 概览、接口摘要、流量曲线、健康与风险信息；未采集值返回 `null`/空 |
| `GET /api/interfaces` | 已登录 | 接口列表 |
| `GET /api/routes` | 已登录 | 静态路由 |
| `GET /api/firewall` | 已登录 | 三条 IPv4 过滤链、规则匹配条件、可复用对象 `aliases`（含 `usedBy` 引用计数）及解析提示 |
| `GET /api/nat` | 已登录 | 目的 NAT、MASQUERADE 与保留提示 |
| `GET /api/dhcp` | 已登录 | 地址池、静态保留、租约与上游 DNS（实时模式租约可能为空） |
| `POST /api/dhcp/reservations/import/validate` | admin / operator | 只读校验批量 CSV：`{networkName,subnet,csv}` → `{rows,validCount,errorCount}`；不写入配置 |
| `GET /api/clients` | 已登录 | 终端列表及风险状态；实时模式尚未采集终端时为空 |
| `GET /api/clients/metadata` | 已登录 | 本机终端分组与备注 `{items:[{clientId,group,note,updatedAt}]}`；离线终端仍保留 |
| `PUT /api/clients/metadata/{clientId}` | admin / operator | 保存分组与备注，空值即清除；`clientId` 支持 `mac:<mac>`、`ip:<ip>` 与 demo 标识 |
| `POST /api/clients/metadata` | admin / operator | `{clientId,group,note}`，与 PUT 同语义 |
| `DELETE /api/clients/metadata/{clientId}` | admin / operator | 清除分组与备注，不删除终端本身 |
| `POST /api/clients/metadata/bulk` | admin / operator | `{clientIds,group}` 批量设置分组；保留备注，空 group 清除分组 |
| `GET /api/clients/policies` | 已登录 | 终端限速与断网策略、运行状态及下次时段边界 |
| `PUT /api/clients/policies/{clientId}` | admin / operator | `{uploadKbps,downloadKbps,scheduleEnabled,windows,timezone}`；kbps 为 0 不限或 64–1000000；最多 24 条策略 |
| `DELETE /api/clients/policies/{clientId}` | admin / operator | 清除策略并异步回收 Vantage 管理的 QoS 与防火墙对象 |
| `GET /api/clients/history?range=24h\|7d\|30d` | 已登录 | 在线历史汇总、时间桶与终端在线率/会话 |
| `GET /api/clients/history/{clientId}?range=…` | 已登录 | 单个终端的观测区间与存在时间线 |
| `GET /api/security` | 已登录 | 活动封禁、演示事件、控制项与评分；实时模式事件/评分不伪造 |
| `GET /api/system` | 已登录 | 设备、服务、存储策略与提示 |
| `GET /api/search?q=…` | 已登录 | 全局搜索终端、规则、路由与流；`q` 最长 80 字符 |
| `GET /api/changes` | 已登录 | `{staged,pendingConfirm,history,confirmSeconds}`，不含内部 action/snapshot |
| `GET /api/audit/settings` | 已登录 | 保留期、域名采集与采集器启用状态 |
| `PUT /api/audit/settings` | admin / operator | `{"retentionDays":7\|30\|90,"captureDomains":boolean}`，至少一项 |

终端分组与备注保存在 `client_metadata` 表（不依赖终端发现表，离线后保留）：group ≤ 32 字符、note ≤ 200 字符，均去除首尾空白且不允许控制字符；空 group 与 note 删除该行。写操作沿用其他写请求的 `X-Vantage-Client: web` / 同源校验，审计动作 `client.metadata.update` 只记录终端标识和操作类型，不记录内容。`bulk` 最多 500 个终端，同一事务更新，返回变更条目与数量。

批量静态分配作为单个 `dhcp.reservation.import` 变更动作加入现有变更队列，载荷 `{networkName,subnet,csv}`；应用前重新校验全部行，任意冲突整批拒绝。终端限速/时段、批量导入及在线历史的实测、边界见 [WAVE10-CLIENT-GOVERNANCE.md](WAVE10-CLIENT-GOVERNANCE.md)。

### 1.1 TOTP MFA 自助、Secrets Vault 与受保护 Apply

完整模型、密钥恢复与部署说明见 [PHASE2-SECURITY.md](PHASE2-SECURITY.md)。下列写接口均须 `X-Vantage-Client: web`，非管理员访问管理员接口403并入审计。

| 方法与路径 | 权限 | 说明 |
| --- | --- | --- |
| `GET /api/auth/mfa` | 已登录 | `{available,enabled}`；`available` 取决于有效 `VANTAGE_DATA_KEY` |
| `POST /api/auth/mfa/setup` | 已登录 | 生成 pending 密钥，返回 `{secret,otpauthUri,expiresAt}` 仅一次；明文不落库/审计；已启用409，无密钥503 |
| `POST /api/auth/mfa/enable` | 已登录 | `{code}` 校验 pending 并启用；成功 `{ok:true,enabled:true}`；当前码步被消费 |
| `POST /api/auth/mfa/disable` | 已登录 | `{password,code}`；清 MFA/挑战，保留当前会话 |
| `POST /api/admin/users/:id/reset-mfa` | admin | 清目标 TOTP、pending、挑战并撤销其全部会话；返回 `{ok:true,id}`；审计 `user.mfa.reset` |
| `GET /api/admin/secrets` | admin | `{available,secrets:SecretMetadata[]}`；仅名称/时间/操作人 ID，永不返回值或密文 |
| `PUT /api/admin/secrets/:name` | admin | `{value}` 创建/轮换；新201 `{created:true,secret}`、轮换200 `{created:false,secret}`；名称 `^[a-z][a-z0-9_]{1,63}$`，值1–16384；无密钥503 |
| `DELETE /api/admin/secrets/:name` | admin | `{ok:true,name}`；被已保存栈引用返回409 `SECRET_IN_USE` + `details.stacks` |
| `POST /api/changes/:id/apply` | admin 或 `changes.apply` | 对已启用 MFA 的用户必须带 `{totpCode:"123456"}`；缺失 `403 MFA_REQUIRED`，无效/复用 `400 MFA_INVALID_CODE`；无/错密钥503；校验通过才应用；未启用用户保持 `{}` 兼容 |
| `POST /api/changes/:id/confirm` | admin 或 `changes.apply` | 保留已应用变更，不要求第二枚动态码（由受 MFA 保护的 Apply 会话授权） |

- TOTP：RFC 6238 SHA1、6 位、30秒、±1 窗口、恒定时间比较、每个时间步全局单次使用。密码阶段不创建会话；挑战只存 SHA-256、TTL5分钟、错误5次作废。MFA 密钥使用 `VANTAGE_DATA_KEY` + AAD `vantage.mfa.v1` AES-256-GCM。已启用 MFA 但密钥缺失/错误返回503，绝不降级仅密码登录。
- 当前没有恢复码：另一管理员重置，或 live 引导管理员轮换 `DASHBOARD_ADMIN_PASSWORD` 后重启会清其 MFA/会话；正常重启保留 MFA。
- Compose 环境值支持 `${SECRET:name}`（整值/嵌入/多个；只 environment；不递归）。`POST /api/stacks/validate` 返回 `secretRefs:string[]`；缺失/保险库不可用时保留结构 `valid:true` 并给 warnings。实际 deploy/redeploy 在拆旧栈前解析所有引用并注入内存，缺失 `400 SECRET_NOT_FOUND`、名称/语法非法400、保险库不可用503；保存的 YAML 保留引用。轮换后必须 redeploy 才更新容器。解析值不进入响应/审计/`lastError`；示例占位密码检查覆盖解析后的值。
- Vault：`vault_secrets` 表存 AES-256-GCM 密文，AAD `vantage.vault.v1`，与 Compose/MFA 域分隔；错误/缺 key 或篡改均 fail-closed，无明文回退。用户 DTO：`SessionUser.mfaEnabled`，`ManagedUser.mfaEnabled`，`ComposeValidationResult.secretRefs`。

### 1.2 恢复码、Passkeys、强制策略、OIDC 与密钥轮换（第三阶段）

完整安全模型、配置和限制见 [PHASE3-SECURITY.md](PHASE3-SECURITY.md)。浏览器 `api()` 发送 `Accept: application/json` 时 `GET /api/auth/mfa` 返回扩展状态 `{available,enabled,totpEnabled,passkeyCount,recoveryCodesRemaining,mfaMethods,policy,enrollmentRequired}`；为兼容旧原始测试客户端，未显式请求 JSON 的 `GET /auth/mfa` 与 `POST /auth/mfa/enable` 保留第二阶段形状。

| 方法与路径 | 权限 | 说明 |
| --- | --- | --- |
| `POST /api/auth/mfa/enable {code}` | 已登录 | 成功扩展返回 `recoveryCodes?:string[]`（启用TOTP且无可用恢复码时生成10枚，仅此一次） |
| `POST /api/auth/mfa/recovery-codes/regenerate {password}` | 已登录 MFA | 验证密码后替换全部恢复码，返回 `{recoveryCodes,remaining:10}`；未启用409 `MFA_NOT_ENABLED`；不依赖数据密钥 |
| `POST /api/auth/login/recovery {challengeToken,recoveryCode}` | 公开+CSRF | 密码后挑战的第二因素；成功 `AuthInfo`+Cookie，单次消费并剩余减一；无效401 `MFA_INVALID_CODE` 共用5次挑战上限 |
| `GET /api/auth/webauthn/status` | 公开 | `{enabled:boolean}`；不枚举凭据 |
| `GET /api/auth/webauthn/credentials` | 已登录 | `{available,credentials:[{id,name,createdAt,lastUsedAt,deviceType,backedUp,transports}]}`，不含公钥 |
| `POST /api/auth/webauthn/register/options {name?}` | 已登录 | 返回 SimpleWebAuthn `PublicKeyCredentialCreationOptionsJSON`；每用户最新挑战替换旧值，TTL5分钟、单次使用；最大10凭据 |
| `POST /api/auth/webauthn/register/verify {response,name?}` | 已登录 | 验证证明/UV/来源/RP，返回 `{verified:true,credential,recoveryCodes?}`；首个主因素首次启用可能一次性返回恢复码；失败400 `WEBAUTHN_VERIFICATION_FAILED` |
| `POST /api/auth/webauthn/credentials/:id/rename {name}` | 已登录 | 仅自己的凭据，名称trim1–40；返回更新元数据；审计 `auth.webauthn.renamed` |
| `POST /api/auth/webauthn/credentials/:id/delete {password}` | 已登录 | 密码确认后删除自有凭据，返回 `{ok:true,id,mfaEnabled}`；最后主因素移除清恢复码/挑战 |
| `POST /api/auth/webauthn/authenticate/options {challengeToken?}` | 公开+CSRF | 带挑战令牌→限定该用户凭据的密码后第二因素；不带→discoverable无密码 Passkey。返回 `{challengeId,options}` 供 `startAuthentication({optionsJSON:options})` |
| `POST /api/auth/webauthn/authenticate/verify {challengeId,response}` | 公开+CSRF+限流 | 单次弹出挑战、验签/UV/计数器，成功 `AuthInfo`+Cookie；失败通用401 `WEBAUTHN_LOGIN_FAILED` |
| `POST /api/auth/webauthn/step-up/options {}` | 已登录有Passkey | 返回 `{challengeId,options}` 限制为本人凭据，UV required；无Passkey409 `MFA_NOT_ENABLED` |
| `POST /api/auth/webauthn/step-up/verify {challengeId,response}` | 已登录有Passkey | 返回 `{passkeyToken,expiresAt}`；opaque随机令牌 TTL2分钟，库只存SHA-256绑定用户与 `changes.apply`；失败401 `WEBAUTHN_STEP_UP_FAILED` |
| `POST /api/changes/:id/apply {passkeyToken}` | 需MFA的高风险操作 | 与 `{totpCode}` 二选一；前条件单次消费动作令牌再执行，无效/过期/跨用户/复用400 `MFA_PASSKEY_INVALID`；缺失两种证明403 `MFA_REQUIRED` |
| `GET /api/auth/oidc/status` | 公开 | `{enabled,label}`；仅启用时登录页显示SSO入口 |
| `GET /api/auth/oidc/start` → `/callback` | 公开GET | 302 到 OIDC IdP；Authorization Code+PKCE S256+state+nonce；回调验JWT、绑定state Cookie、可选供应用户并写正常HttpOnly会话Cookie，重定向站内路径；失败只重定向 `/login?sso_error=oidc_failed&reason=<safe>` |

- `MFA_ENFORCEMENT=optional|admins|privileged|all`：不满足的已认证会话仅允许 `/auth/me`、`/auth/mfa*` 自助、`/auth/webauthn/register/*`、凭据管理、`/auth/logout` 与静态资源；其他 API `403 MFA_ENROLLMENT_REQUIRED`，`SessionUser.mfaEnrollmentRequired:true`。恢复码不算已注册强因素。
- OIDC 环境配置：`OIDC_ENABLED`、`OIDC_ISSUER_URL`、`OIDC_CLIENT_ID`、`OIDC_CLIENT_SECRET`、`OIDC_REDIRECT_URI`、`OIDC_SCOPES`、`OIDC_PROVIDER_LABEL`、`OIDC_ALLOWED_EMAIL_DOMAINS`、`OIDC_AUTO_PROVISION`、`OIDC_DEFAULT_ROLE`、`OIDC_ADMIN_EMAILS`、`OIDC_ADMIN_GROUPS`、`OIDC_GROUP_CLAIM`、`OIDC_REQUIRE_EMAIL_VERIFIED`、`OIDC_POST_LOGIN_PATH`、`OIDC_TIMEOUT_MS`、`OIDC_ALLOW_HTTP`。默认禁用、仅标准授权码+PKCE，无SCIM/单点登出。
- WebAuthn 环境配置：`WEBAUTHN_ENABLED=true`、`WEBAUTHN_RP_NAME=Vantage`、`WEBAUTHN_RP_ID=localhost`、`WEBAUTHN_ORIGINS=http://localhost:8787,...`、`WEBAUTHN_TIMEOUT_MS=60000`。RP ID须匹配浏览器访问主机，本机Passkey请用 `http://localhost:8787`。
- 主密钥来源环境：`VANTAGE_KEY_PROVIDER=env|file|vault-kv`、`VANTAGE_KEY_FILE` 或 `VAULT_ADDR/VAULT_TOKEN/VAULT_KV_MOUNT/VAULT_KV_PATH/VAULT_KV_FIELD/VAULT_NAMESPACE/VAULT_CA_CERT_FILE/VAULT_TIMEOUT_MS/VAULT_ALLOW_HTTP`。密钥轮换是停服离线CLI，非HTTP接口。

### 1.3 API 密钥（机器调用）

面向脚本、采集器和自动化流程。管理员在「账户安全 → API 密钥」创建和撤销（仅管理员浏览器会话可用）；浏览器 WebUI 仍使用 Cookie 会话。

| 方法与路径 | 权限 | 说明 |
| --- | --- | --- |
| `GET /api/auth/api-keys` | 仅管理员浏览器会话 | 返回 `{apiKeys:[{id,name,prefix,role,permissions,createdBy,createdAt,lastUsedAt,expiresAt,revokedAt,status}],maxActive:50}`；`status` 为 `active\|revoked\|expired`；包含已撤销/已过期记录，永不返回明文或哈希 |
| `POST /api/auth/api-keys` | 仅管理员浏览器会话 | 严格 JSON `{name,role?,permissions?,expiresAt?}`：`name` trim 后 1–40 字符且与有效密钥不重名；`role` 默认 `viewer`，可为 `viewer\|operator\|admin`；`permissions` 省略时使用角色默认权限（viewer 无附加、operator 仅 `containers.managed.operate`、admin 隐式全部），显式提供时按角色可授予矩阵校验并快照保存；`expiresAt` 为毫秒时间戳，须晚于当前且不超过 10 年。201 返回 `{apiKey, token}`，`token` 为 `vnt_` + 43 位 base64url（256 位随机熵），只在此响应中出现一次 |
| `DELETE /api/auth/api-keys/:id` | 仅管理员浏览器会话 | 立即撤销并返回 `{ok:true,apiKey}`；重复撤销幂等；不存在或非法 ID 返回 404 `API_KEY_NOT_FOUND`；审计 `apikey.revoked` |

**机器请求：** 对 `/api/*` 受保护接口发送 `Authorization: Bearer <token>` 或 `X-API-Key: <token>`（两者同时出现时必须一致，否则 `401 API_KEY_INVALID`）。密钥只拥有创建时快照的角色与权限，`RequireRole` / `RequirePermission` 的角色边界与权限判断与登录用户完全一致：`viewer` 默认只读，`operator` 默认仅托管容器操作，`admin` 可调用管理员接口（下节限制除外）。审计与变更记录的操作人显示为 `API 密钥「名称」`，`actor_id` 记为创建该密钥的管理员；禁用创建者或将其降级为非管理员会立即让其签发的密钥失效，创建者恢复为启用状态的管理员后，未被撤销或过期的密钥恢复有效。

**安全边界：**

- **禁止范围：** `/api/auth/*` 中仅开放 `GET /api/auth/me`（返回 `{user:{username:"api-key:<prefix>",displayName,role,permissions,mfaEnabled:false,mfaEnrollmentRequired:false}}`）；其余账号安全接口（MFA、通行密钥、资料修改等）、`/api/admin/users*` 与 `/api/auth/api-keys*` 对任何角色的 API 密钥都返回 `403 API_KEY_FORBIDDEN`。即使管理员密钥也不能创建/撤销密钥或管理用户；这些操作必须使用管理员浏览器会话。
- **只按密钥认证：** 带密钥头的受保护 API 请求不会读取或回退到 Cookie 会话。无效、已撤销、已过期或格式错误的密钥直接返回 `401 API_KEY_INVALID`（统一文案，不区分原因、不回显令牌/前缀/哈希，附 `WWW-Authenticate: Bearer error="invalid_token"`）；同一来源 IP 每分钟 20 次失败后返回 `429 API_KEY_RATE_LIMITED` 与 `Retry-After`。
- **CSRF：** 验证通过的密钥请求无需 `X-Vantage-Client: web`，也不要求 `Content-Type: application/json`（这两项针对 Cookie 会话）；仍拒绝跨站 `Origin`（`403 CSRF_FAILED`），不带 `Origin` 的脚本请求可正常 POST/PUT/DELETE。对 `/api/auth/login*` 携带密钥头不会以密钥登录，登录仍按公开端点的正常密码/MFA 流程处理。
- **MFA：** API 密钥不适用交互式 MFA 注册策略（`mfaEnrollmentRequired:false`）。用密钥调用 `/api/changes/:id/apply` 时不需要 `totpCode` / `passkeyToken`；`changes.apply` 等高风险权限只应授予可信自动化。
- **存储与审计：** 明文令牌只存在创建响应与前端面板内存中；SQLite `api_keys` 表只保存 `prefix`（`vnt_` + 8 位随机字符）与 SHA-256 摘要（`token_hash`），无任何列保存明文；审计只记录名称、前缀、角色、权限与有效期，不记录令牌或哈希。`lastUsedAt` 每密钥最多每分钟写一次。有效密钥上限 50 个；含已撤销/已过期记录最多保留 200 行，超出时清理最旧的失效记录（审计历史另行保留）。
- **公开端点不受影响：** `/api/health`、`/api/meta`、`/api/auth/login*`、`/api/auth/oidc/*`、`/api/ingest/flows` 等公开端点不会解析密钥头；`POST /api/ingest/flows` 的 `Authorization: Bearer <INGEST_TOKEN>` 不会被误当作 Vantage API 密钥。

```powershell
# 管理员浏览器会话中创建（先按第 1 节登录；写请求需带 X-Vantage-Client）
$created = Invoke-RestMethod -Uri "$base/api/auth/api-keys" -Method Post -ContentType 'application/json' `
  -Headers @{ 'X-Vantage-Client' = 'web' } -Body (@{ name = '监控采集'; role = 'viewer' } | ConvertTo-Json) -WebSession $session
$key = $created.token   # 仅此一次显示，请立即保存
# 机器调用：无需 Cookie、X-Vantage-Client 或 Content-Type
Invoke-RestMethod -Uri "$base/api/overview" -Headers @{ Authorization = "Bearer $key" }
Invoke-RestMethod -Uri "$base/api/interfaces" -Headers @{ 'X-API-Key' = $key }
```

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
| `POST /api/changes/:id/apply` | admin 或 `changes.apply` | 应用指定暂存变更，返回 `pending_confirm` 与 `confirmDeadline` |
| `POST /api/changes/:id/confirm` | admin 或 `changes.apply` | 在截止前确认；实时模式停止计时并保存启动配置，返回 `{change,warnings}` |
| `POST /api/changes/:id/discard` | admin；operator 仅限自己暂存 | 丢弃尚未应用的变更 |

动作类型（具体字段由服务端 Zod 严格校验，界面会给出预览）：

- `firewall.rule.add` / `firewall.rule.edit` / `firewall.rule.toggle` / `firewall.rule.delete`
- `firewall.chain.default.set`：`{"chain":"forward","defaultAction":"drop"}`（仅 `accept` / `drop`）
- `firewall.alias.add` / `firewall.alias.update` / `firewall.alias.delete`
- `nat.rule.add` / `nat.rule.toggle` / `nat.rule.delete`
- `route.add` / `route.toggle` / `route.delete`
- `interface.description.set`
- `interface.admin.set`：`{"name":"eth1","enabled":true}`（仅 ethernet/dummy/bridge 的启停，写/删 `disable` 叶子）
- `interface.virtual.create`：`{"type":"dummy|bridge","name":"dum0|br0","address?":"10.10.30.1/24","description?":"…","members?":["eth1"],"enabled?":true}`
- `interface.virtual.delete`：`{"type":"dummy|bridge","name":"dum0"}`
- `interface.bridge.member.set`：`{"bridge":"br0","member":"eth1","attached":true}`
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

### 接口受控配置

- `interface.admin.set` 只接受已存在的 `ethernet`、`dummy`、`bridge` 接口；`enabled:true` 删除 `disable` 叶子（风险 medium，摘要提示会重新执行接口脚本、链路可能抖动），`enabled:false` 写入无值 `disable` 叶子（风险 high，摘要提示流量中断与 guard 自动回滚）。启用已禁用的管理接口允许；禁用管理接口返回 `409 MANAGEMENT_INTERFACE`。
- 管理路径识别：`VYOS_API_URL` 主机为字面 IP 时，用配置/运行时地址映射到接口，并把管理网桥/聚合的成员一并保护；也可用 `VANTAGE_MANAGEMENT_IPS` / `VANTAGE_MANAGEMENT_INTERFACES` 显式补充（若 API 进程可见，`VANTAGE_GUARD_*` 同名变量亦可）。无法确认管理接口时，`eth0`、所有带配置/运行地址的接口及其网桥/聚合成员按保守策略受保护（`409 INTERFACE_PROTECTED`）；禁用且无地址的接口仍可启用或加入网桥，虚拟接口仍可创建。
- `interface.virtual.create` 仅支持 `dummy`（`dum0`…`dum9999`）与网桥（`br0`…`br9999`）。可选 IPv4 CIDR（前缀 1–32；拒绝网络/广播/环回/组播/保留首字节地址、管理地址与已占用 IP）和最多 80 字符描述；不提供创建后的在线改址。至少须填写 IPv4 地址、描述或（网桥）成员之一；`enabled:false` 可同时携带这些字段以禁用状态创建。创建虚拟接口风险 medium；带网桥成员时风险 high。
- 网桥成员仅接受已禁用、无地址、未被用作其他接口源接口（如 PPPoE）、不在其他网桥/聚合中、且无 VLAN 子接口/VRF 的 `ethernet` 接口。VyOS 官方网桥成员类型不包含 dummy，因此 dummy 不能加入网桥。绑定/解绑成员与删除虚拟接口为 high 风险，网桥删除会解除全部成员绑定。
- 以上动作在暂存（prepare）时基于当前运行配置与运行时观测重新校验；UI 展示的能力/原因字段（`config`、`members`）仅供呈现，不构成服务端授权。应用仍由 guardd 的 commit-confirm 与未确认自动回滚保护。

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
| `GET /api/containers` | 已登录（视图受限） | `DockerData`。管理员原样；非管理员仅返回托管容器（带 `vantage.managed=true` 或 `vantage.compose=true`），除非另有 `containers.unmanaged.read`。非管理员命令行凭据脱敏、卷 mountpoint 与 engine endpoint 隐藏。live 引擎不可用返回 `engine.available:false,error` 与空列表，不伪造数据 |
| `GET /api/containers/:id/logs?tail=200` | admin；托管需 `containers.managed.operate`，非托管需 `containers.unmanaged.logs` | 最近 1–500 行标准输出/错误；纯文本、去 ANSI、限制单行长度；`truncated` 是否裁切；越权 403 并审计 |
| `POST /api/containers/:id/start` / `stop` / `restart` | admin；托管需 `containers.managed.operate`，非托管需 `containers.unmanaged.operate` | 即时生命周期操作（非 VyOS 配置），写 `container.*` 审计；非管理员返回视图脱敏 |
| `DELETE /api/containers/:id` | admin；或 `containers.unmanaged.admin` 仅删除非托管 | Body 可选 `{"removeVolumes":true}`；运行中容器先停止再删；托管应用命名卷由 Vantage 显式清理 |
| `DELETE /api/images/:id` | admin 或 `containers.unmanaged.admin` | 仅允许删除未使用镜像；使用中返回 `409 DOCKER_IMAGE_IN_USE` |
| `POST /api/images/prune` | admin 或 `containers.unmanaged.admin` | 清理悬空未使用镜像，返回 `{removed,reclaimedBytes}` |
| `POST /api/images/pull` | admin | Body `{reference:"redis:7-alpine"}`，返回 202 `ImagePullJob`；相同引用正在拉取时复用任务；不接收 registry 凭据 |
| `GET /api/images/pulls` | admin / operator | 最近最多 50 个内存拉取任务 `{jobs:ImagePullJob[]}` |
| `GET /api/images/pulls/:id` | admin / operator | 轮询任务：`status:queued|pulling|done|error`、`progress:{status,current,total,percent}`、`error,imageId,sizeBytes,simulated`；不存在 404 |
| `POST /api/networks` | admin 或 `containers.unmanaged.admin` | Body `{name,subnet?,gateway?,internal?}`；子网须对齐 IPv4 CIDR `/8–/30`，网关须在子网内 |
| `DELETE /api/networks/:id` | admin 或 `containers.unmanaged.admin` | 内置或仍有容器连接的网络拒绝删除 |
| `POST /api/volumes` | admin 或 `containers.unmanaged.admin` | `{name}`，名称符合引擎命名规则；重复 409；非管理员响应隐藏 mountpoint |
| `DELETE /api/volumes/:name` | admin 或 `containers.unmanaged.admin` | 使用中的卷拒绝删除；数据丢失不可恢复 |

`DockerEngineInfo.engine` 为 `podman | docker | simulated | unknown`；`simulated:true` 时 CPU/内存/日志均为合成数据并在 UI 标注。live 的列表 CPU/内存为 `null`（未采集，不伪造），`start/stop/restart` 后 inspect 可见真实 `startedAt/restartCount`。

`GET /api/containers` 还返回 `usage:DockerUsage`：`imagesBytes,volumesBytes,containersWritableBytes,totalBytes,reclaimableImagesBytes,reclaimableVolumesBytes,volumesSizeKnown,containersWritableKnown`。`totalBytes` 是已知项合计，不是宿主磁盘容量；未知卷/可写层用 `volumesSizeKnown:false` / `containersWritableKnown:false` 表示，不伪装为 0。容器新增 `health:healthy|unhealthy|starting|none|unknown`（引擎健康检查或 Status 标记，不做伪造 HTTP 探测）与 `writableBytes`（SizeRw，不可得为 null）。通用错误码：`DOCKER_NOT_FOUND(404)`、`DOCKER_UNAVAILABLE(503)`、`DOCKER_CONFLICT / DOCKER_IMAGE_IN_USE / DOCKER_NETWORK_IN_USE / DOCKER_NETWORK_BUILTIN / DOCKER_VOLUME_IN_USE(409)`。原始引擎错误只保留脱敏后的简短消息。

## 4.3 Docker 商店 / 声明式插件 API

清单格式、iStoreOS 兼容边界和 Podman 配置详见 [ISTORE-COMPATIBILITY.md](ISTORE-COMPATIBILITY.md)。模板目录由 `PLUGIN_DIR` 指定（默认 `plugins/`），只读取 `*.vapp.json`，Zod 严格拒绝未知字段、特权、host 网络、任意命令、脚本或非法镜像，错误展示在 `pluginErrors`。

| 方法与路径 | 权限 | 说明 |
| --- | --- | --- |
| `GET /api/apps` | 已登录 | `AppCenterData`：`mode,engine,catalog,installed,pluginErrors,publicHost,defaultBindIp`；模板 `imagePresent/imageSizeBytes`；`publicHost` 是独立访问主机名，`defaultBindIp` 默认 `127.0.0.1`；非管理员 engine.endpoint 清空；不暴露密码设置值 |
| `POST /api/apps/reload` | admin | 重新扫描模板目录，返回 `{loaded,errors}`，写审计 |
| `POST /api/apps/install` | admin | Body `{templateId,instanceName,settings?:Record<string,string>,ports?:Record<string,number>,bindIp?:string}`；`bindIp` 为合法 IPv4，默认配置 `127.0.0.1`，显式 `0.0.0.0` 会暴露全部网口；所有端口使用该绑定地址。安装并启动，返回 `InstalledApp` |
| `POST /api/apps/:id/start` / `stop` / `restart` | admin 或 `containers.managed.operate`（operator 默认，可显式授予 viewer） | `:id` 是实例标识 `instanceName`，写应用操作审计 |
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
| `GET /api/stacks` | admin；或 `containers.managed.operate` / `compose.yaml.read` | `ComposeStackData {mode,engine,stacks}`。原始 `composeYaml` 仅 admin 或 `compose.yaml.read`；其余授权用户得到 `composeYaml:null` 且 engine.endpoint 清空。默认 operator 无 YAML 读取权 |
| `GET /api/stacks/examples` | admin 或 `containers.managed.operate` | 3 个安全示例：n8n+PostgreSQL、Redis Stack、Uptime Kuma；端口均 `127.0.0.1`，Redis 示例带 `REDIS_ARGS --requirepass` 占位 |
| `POST /api/stacks/validate` | admin 或 `containers.managed.operate` | `{name,composeYaml}` → HTTP200 `ComposeValidationResult`，结构校验；不创建资源 |
| `POST /api/stacks` | admin 或 `compose.deploy` | `{name,description?,composeYaml}`；未修改示例占位密码 `400 VALIDATION_ERROR`；预检→创建网络/命名卷→按依赖拓扑启动；成功 201；失败回滚本次资源并保留 failed 定义；并发同名严格一个成功其余409 |
| `POST /api/stacks/:name/start` / `stop` / `restart` | admin 或 `containers.managed.operate` | 按依赖顺序启动/重启，停止用逆序；返回脱敏后的派生 `ComposeStack` |
| `POST /api/stacks/:name/redeploy` | admin 或 `compose.deploy` | `{composeYaml,description?}`；先校验（含占位密码），再重建该栈容器并保留命名卷/网络，失败记录 lastError；与其它写操作互斥 |
| `POST /api/stacks/:name/down` | admin 或 `compose.deploy` | `{removeVolumes?:boolean}`；先停止再删除运行容器，移除栈网络与定义；默认保留命名卷，true 时显式删除 |

`ComposeStack.status`：`running`（全部运行且无 unhealthy）、`degraded`（部分运行/运行但 unhealthy）、`stopped`（全部停止/退出）、`failed`（缺失/部署失败）、`unknown`。`services[]` 含 name/containerName/containerId/state/health/statusText/image/ports/dependsOn/cpuPercent/memoryBytes。资源命名固定为 `vantage-stack-<stack>-<network|volume|service>` 并带 `vantage.stack`/`vantage.service` 标签；栈容器不混入商店的已安装应用计数。错误码：`STACK_NOT_FOUND(404)`、`STACK_EXISTS/STACK_CONFLICT/STACK_PORT_CONFLICT/STACK_RESOURCE_CONFLICT/STACK_SERVICE_MISSING(409)`、`COMPOSE_INVALID(400)`、`STACK_DEPLOY_FAILED(502)`、`CONTAINER_ENGINE_UNAVAILABLE(503)`。Compose env 可能含密码，定义仅向管理员或显式 `compose.yaml.read` 用户返回；配置 `VANTAGE_DATA_KEY` 后落盘为 AES-256-GCM `enc:v1:...`，未配置则明文兼容；审计不记录 env。隐式 Compose 端口默认绑定 `127.0.0.1`，显式 `0.0.0.0` 返回 warnings；未改示例占位密码拒绝部署/重部署。并发 deploy/redeploy/lifecycle/down 服务级互斥。

## 5. 管理员专属接口

| 方法与路径 | 权限 | 说明 |
| --- | --- | --- |
| `GET /api/admin/users` | admin | `{users:ManagedUser[]}`；字段 `id,username,displayName,role,enabled,permissions,createdAt,updatedAt,sessionCount`；绝不含密码哈希 |
| `POST /api/admin/users` | admin | `{username,displayName?,password,role,permissions?}`；用户名3–32、密码≥12，返回201 ManagedUser；审计 `user.created` |
| `PUT /api/admin/users/:id/permissions` | admin | `{permissions:Permission[],role?:Role}`；仅接受角色可授予项并保留角色默认；授权立即生效，改角色撤销会话；不能降权最后一个启用管理员/自身；审计 `user.permissions.updated`/`user.role.updated` |
| `POST /api/admin/users/:id/reset-password` | admin | `{password}`≥12；更新 scrypt 哈希并撤销该用户全部会话；不记录密码；审计 `user.password.reset` |
| `POST /api/admin/users/:id/reset-mfa` | admin | 清除 TOTP/挑战并撤销会话，详见 1.1；审计 `user.mfa.reset` |
| `PUT /api/admin/users/:id/status` | admin | `{enabled:boolean}`；停用撤销会话且禁止登录；不能停用自身/最后一个启用管理员；审计 `user.enabled/disabled` |
| `GET /api/admin/audit?page=1&pageSize=30` | admin | 追加式操作审计；`pageSize` 上限 100；包含登录、变更、导出、配置读取、用户/授权变更、越权/CSRF/限流拒绝等；不记录密码、哈希、会话令牌或 Compose env；默认保留180天/最多200000行 |
| `GET /api/config/running` | admin | 返回 `{"text":"…"}` 脱敏只读配置快照；每次读取写入审计 |
| `POST /api/security/events/:id/resolve` | admin / operator | `{"resolved":boolean}`；仅 demo 事件可处置，实时模式无合成事件 |

`operator` 与 `viewer` 调用管理员用户接口一律返回 `403 FORBIDDEN` 并计入安全审计。live 模式正常重启保留 UI 创建的用户与会话；仅 demo→live 迁移清除旧演示账号/数据，live 数据库拒绝原地启动 demo。`GET /api/tailscale` 对非管理员将 `account` 与节点 `currentAddress` 置 null。机器 HTTP 遥测每令牌/来源配额默认2000行/秒，失败认证有界审计；导出每账号每分钟默认5次。
