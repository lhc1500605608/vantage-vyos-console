# 第三阶段：恢复码、Passkeys、强制 MFA、OIDC 与外部密钥轮换

日期：2026-12-27。本阶段接续 [PHASE2-SECURITY.md](PHASE2-SECURITY.md)，并落实用户要求的严格中性色 UI 规范。未连接任何真实 IdP、外部 Vault/KMS 或生产主机；OIDC 与 Vault KV 使用本机回环模拟服务验收。

## 1. 一次性恢复码

- 每个用户保存 10 枚高熵恢复码，格式 `XXXX-XXXX-XXXX`，使用排除易混淆字符的 31 字符字母表；数据库只存规范化后代码的 SHA-256，明文只在生成响应出现一次。
- TOTP 成功启用或首个 Passkey 首次启用 MFA 时返回一组恢复码；`/account/security` 以等宽文本一次性显示，可复制或下载 `.txt`，用户确认保存后从 DOM 清除；不写 localStorage/sessionStorage、toast、审计或日志。
- `POST /api/auth/mfa/recovery-codes/regenerate {password}`：验证当前密码后作废旧码并生成新 10 枚。启用 MFA（TOTP 或 Passkey）后可用；不依赖 `VANTAGE_DATA_KEY`。
- `POST /api/auth/login/recovery {challengeToken,recoveryCode}`：密码后的挑战步骤使用一枚恢复码登录；原子单次消费、剩余数量减一，重放/伪造失败计入同一挑战 5 次上限。
- 恢复码是灾难恢复因素：即使 `VANTAGE_DATA_KEY` 丢失或错误，持有未使用恢复码仍可在密码挑战后登录，用于恢复管理员访问；它绝不能在仅有恢复码时绕过密码阶段，也不满足强制 MFA 注册策略。
- 禁用最后的 MFA 主因素、管理员重置 MFA、live 引导管理员密码轮换会清除恢复码；仍有 TOTP 或 Passkey 时停用另一个因素保留恢复码。重置/禁用同时撤销相应会话与未完成挑战。
- 恢复码当前不能直接用于高风险 Apply step-up；Apply 使用 TOTP 或 Passkey 动作令牌。管理员遗失所有因素时可重置其他用户，唯一管理员可用恢复码登录后重新绑定，或轮换引导管理员密码。

## 2. Passkeys / WebAuthn

### 2.1 能力与存储

- 使用官方 `@simplewebauthn/server` 14.2.1 与前端 `@simplewebauthn/browser` 14.2.0，自行实现挑战生命周期和权限绑定；无外部 WebAuthn 云服务。
- `/account/security` 可登记最多 10 个 Passkey、显示名称/创建与最近使用时间/设备类型/是否备份/传输方式、重命名、密码确认后移除。重复登记同一认证器返回安全中文错误，不崩溃。
- SQLite `webauthn_credentials` 保存凭据 ID、公钥（base64url 公钥不是私钥）、签名计数器、传输方式、名称、设备类型、备份标志、时间与用户归属；服务器从不接触生物特征或私钥。数据库只保存挑战 Map 的随机 ID 与摘要，内存 TTL 5 分钟、上限 5000、注册新挑战替换旧值、一次性弹出。
- **无密码登录**：登录页“使用通行密钥登录”执行 discoverable credential 流程（`allowCredentials:[]`、用户验证 required）；认证器选择账号并签名，服务器按凭据 ID 找归属、验签/计数器，成功签发正常会话 Cookie。
- **密码 + Passkey 第二步**：启用 Passkey 的账号仅输入密码得到 `LoginChallenge`，不会签发会话；挑战方式列表含 `passkey`，前端调用 tied assertion 完成登录。Passkey-only 账号不会被强制显示 TOTP 输入框。
- 注册/登录/重命名/移除/step-up 分别审计 `auth.webauthn.registered/renamed/removed`、`auth.login.webauthn.success`、`auth.webauthn.step_up.success`；失败有界审计。公钥、断言签名、挑战、动作令牌不入日志。

### 2.2 高风险 Apply 的 Passkey Step-up

密码登录只证明会话身份；Apply 额外要求当前动作的强证明。除既有 TOTP 动态码外，现在支持：

1. `POST /api/auth/webauthn/step-up/options {}`（已登录且有 Passkey）→ `{challengeId, options}`，限定为调用者自己的凭据、用户验证 required。
2. 浏览器 `startAuthentication({optionsJSON: options})`。
3. `POST /api/auth/webauthn/step-up/verify {challengeId,response}` → `{passkeyToken,expiresAt}`。令牌为32随机字节 opaque 值、2分钟 TTL、数据库只存 SHA-256 并绑定用户与 purpose `changes.apply`。
4. `POST /api/changes/:id/apply` 对 MFA 用户接受 `{totpCode}` **或** `{passkeyToken}`；令牌在应用前条件删除，单次使用，即使后续业务失败也 burn。跨用户令牌无效且不消耗所有者令牌；TOTP 与 Passkey 字段不能混用。

Passkey-only 管理员可完整完成“暂存 → 高风险验证 → Apply → 无需第二码确认保留”。纯 TOTP 用户原流程不变；同时有两种因素时前端在模态中同时提供 TOTP 和“验证通行密钥并应用”。恢复码不是 step-up 令牌。

### 2.3 配置

```dotenv
WEBAUTHN_ENABLED=true
WEBAUTHN_RP_NAME=Vantage
WEBAUTHN_RP_ID=localhost                 # 生产改为控制台实际 HTTPS 主机名
WEBAUTHN_ORIGINS=http://localhost:8787    # 逗号分隔精确来源；生产 https://vantage.example.internal
WEBAUTHN_TIMEOUT_MS=60000                 # 10000–300000
```

RP ID 必须是浏览器访问的注册域名后缀，不能含协议/端口/路径；Origins 只接受纯 `scheme://host[:port]`。默认用于本机 `http://localhost:8787` 与 E2E `localhost:8799`。通过 `127.0.0.1` 或其它主机名访问时如与 RP ID 不匹配，浏览器会拒绝创建/使用 Passkey；请用 `http://localhost:8787` 体验本机 Passkey，生产显式配置自己的 HTTPS 域名。真实硬件/平台认证器本次未逐一验收，自动化使用 Chrome CDP 虚拟 CTAP2 认证器；后端另有真实软件 ES256 认证器协议测试。

## 3. 强制 MFA 与步骤升级策略

`MFA_ENFORCEMENT`：

| 值 | 必须完成 TOTP 或 Passkey 绑定才能访问受保护 API 的账号 |
| --- | --- |
| `optional`（默认） | 无强制；用户可自行启用并受高风险 Apply 保护 |
| `admins` | `admin` |
| `privileged` | `admin`、`operator`，或拥有 `changes.apply`、`compose.deploy`、`compose.yaml.read`、任一 `containers.unmanaged.*` 权限的账号 |
| `all` | 所有启用的本地/OIDC 用户 |

- `SessionUser.mfaEnrollmentRequired` 每请求从角色、授权、TOTP 状态和 Passkey 数量重算。受限会话仍可登录并访问 `/api/auth/me`、MFA 自服务、Passkey 注册/凭据管理、注销与静态 SPA；其他已认证 API 返回 `403 MFA_ENROLLMENT_REQUIRED`，详情 `{enrollmentRequired:true}`。前端登录后自动转到 `/account/security`，页面显示“当前安全策略要求先绑定多因素认证”。
- 只有 TOTP 或 Passkey 满足注册要求，恢复码不算已注册的强因素。可选 TOTP 需要可用 `VANTAGE_DATA_KEY`；密钥缺失时仍可用 Passkey 完成注册（Passkey 不依赖主密钥），或配置正确密钥后重试。
- 对已启用 MFA 的用户，Apply 始终需要 TOTP 或 Passkey step-up；策略将强制范围前置到账号可用性，降低“有权限但未绑定”的窗口。
- OIDC 会话使用相同 `buildSessionUser` 计算策略；不把外部 IdP 的 `amr/acr` 自动视为满足本地 MFA 策略，企业部署需评估是否要求本地 Passkey 额外绑定或把策略设为 `optional` 并依赖 IdP 的强认证与审计。
- 该策略是启动配置，不存在管理员 UI 热切换；修改后重启生效。不会强制注销未满足者的现有会话，但下一次受保护 API 请求立即被限制。

## 4. 通用 OIDC SSO 模块

`server/oidc.ts` 实现 Authorization Code + PKCE S256，挂载 `/api/auth/oidc`（默认禁用不发外部请求）：

- 配置：`OIDC_ENABLED`、`OIDC_ISSUER_URL`、`OIDC_CLIENT_ID`、可选 `OIDC_CLIENT_SECRET`（机密客户端使用 `client_secret_basic`，也可用公共 PKCE 客户端）、`OIDC_REDIRECT_URI`（以 `/api/auth/oidc/callback` 结尾）、`OIDC_SCOPES`（默认 `openid profile email`）、`OIDC_PROVIDER_LABEL`、`OIDC_ALLOWED_EMAIL_DOMAINS`、`OIDC_AUTO_PROVISION`（默认 true）、`OIDC_DEFAULT_ROLE`（默认 viewer）、`OIDC_ADMIN_EMAILS`、`OIDC_ADMIN_GROUPS`、`OIDC_GROUP_CLAIM`、`OIDC_REQUIRE_EMAIL_VERIFIED`、`OIDC_POST_LOGIN_PATH`、`OIDC_TIMEOUT_MS`、`OIDC_ALLOW_HTTP`（仅隔离测试）。完整模板在 `.env.example`。
- `/api/auth/oidc/status` 公开返回 `{enabled,label}`；登录页仅在启用时显示“使用 {label} 登录”，整页导航到 `/api/auth/oidc/start`。回调成功写正常 `vantage_session` Cookie（`Path=/api; HttpOnly; SameSite=Strict`；是否 Secure 取决于现有 `COOKIE_SECURE`）并重定向固定站内路径；失败只重定向 `/login?sso_error=oidc_failed&reason=<safe code>`，页面固定显示通用中文，不反射 reason/提供方原始错误。
- 发现文档/JWKS 懒加载、1小时间隔与 promise 去重；要求授权、令牌、JWKS 端点与 issuer 同源；HTTPS（受控 loopback/`OIDC_ALLOW_HTTP` 例外）；不跟随重定向；响应上限512KiB，超时取消。令牌交换/发现只访问 IdP，不接触本机任意 URL（issuer 是管理员环境配置）。
- 手动验证紧凑 JWT：拒绝 `none`/HMAC，支持 RS256/384/512、ES256/384/512（P1363）、EdDSA；校验签名、`iss`、`sub`、`aud/azp`、`exp`、`iat`、`nbf`、`nonce`。256-bit state/nonce、48字节 PKCE verifier、state 单次事务 TTL10分钟并有界5000；state 同时绑定 `HttpOnly; SameSite=Lax; Path=/api/auth/oidc` 短时 Cookie 防登录 CSRF。
- 自动供应（默认）生成确定性 `oidc_<hash>` 用户名与不可用于密码登录的随机占位 hash，事务创建用户及 `oidc_identities(issuer,subject)` 关联；邮箱域名/验证标志可强制，管理员邮箱或组 claim 仅决定**首次创建角色**，后续保留本地调整，不自动同步组或降权。已有 OIDC 身份不会被本地同名账号接管。停用用户拒绝登录。密码修改/用户删除由本地管理。
- 自动供应关闭时仅允许已存在身份，当前没有管理 UI 手工绑定 OIDC subject；需要预先由受控迁移/未来 SCIM 管理。没有单点登出、刷新令牌、SCIM、LDAP/RADIUS 或 per-request introspection；不冒称完整企业 IGA。
- 审计成功 `auth.oidc.login.success`（仅 issuer host/目标用户）与有界失败 `auth.oidc.login.failure`；不记录 token/id_token/claims 原文。测试使用本机回环 fake IdP（RS/ES/EdDSA、PKCE、state、nonce、签名、域名、组映射、失败与审计等19项），未连接真实外部 IdP。

## 5. 外部主密钥提供与轮换

### 5.1 启动时密钥来源 `VANTAGE_KEY_PROVIDER`

- `env`（默认）：读取 `VANTAGE_DATA_KEY`，行为与之前完全相同。
- `file`：读取 `VANTAGE_KEY_FILE` UTF-8；POSIX 若同组/其他用户可读（mode &077）拒绝启动；适合 systemd/容器 secret 挂载。
- `vault-kv`：启动时从 HashiCorp Vault **KV v2** 读取主密钥材料：`GET {VAULT_ADDR}/v1/{VAULT_KV_MOUNT}/data/{VAULT_KV_PATH}`，字段 `VAULT_KV_FIELD`（默认 `data_key`）。`VAULT_TOKEN` 只发往配置的 Vault；`VAULT_ADDR` 必须 HTTPS，可配私有 CA 文件 `VAULT_CA_CERT_FILE` 或 namespace；`VAULT_ALLOW_HTTP=true` 仅隔离测试。响应最大256KiB、超时、不跟随重定向/非200拒绝；错误不包含 token、响应体或密钥。返回材料交给现有 hex/base64/强口令解析与域分隔 AES-256-GCM。是启动引导密钥获取，不是在线每记录 Transit 加解密；Vault 不可达时 fail-closed 启动失败，不会悄悄退回其它来源。测试只连接本机 mock Vault/KV（含自签 CA），未连接真实外部 Vault。
- 启动日志仅显示 `data key source: env|file|vault-kv`，从不输出材料。

### 5.2 事务式数据密钥轮换

新增库 `server/key-rotation.ts` 与 CLI `scripts/rotate-data-key.ts`，命令：

```powershell
# 先停止 Vantage 并独立备份数据库/当前密钥
$env:VANTAGE_DB_PATH = 'D:\path\to\vantage.sqlite'
$env:VANTAGE_DATA_KEY_OLD = '<current key material>'
$env:VANTAGE_DATA_KEY_NEW = '<new 32-byte random hex/base64 or strong passphrase>'
npm run rotate-data-key
# 成功后更新 env/file/Vault 中的活动密钥为新值，再启动 Vantage
```

- 单一 `BEGIN IMMEDIATE` 事务内自动重加密：Compose 定义（旧密文或历史明文 YAML）、`vault_secrets` 全部密文、`users.totp_secret/totp_pending_secret`；各自使用原 AAD 域，旧密钥解密失败或任一密文损坏整体回滚，不产生部分轮换。新旧解析后相同拒绝。
- 提交后 `secure_delete` + `VACUUM` + `wal_checkpoint(TRUNCATE)` 清理被替换密文/旧明文页与 WAL；输出仅安全计数字段 `{rotated:true,composeStacks,vaultSecrets,totpSecrets}`。提交后若压缩失败会明确警告重加密已生效、需手动 VACUUM，不会谎称回滚。
- 这是“自动化、事务式、需停机/备份的引导轮换”，不是后台定时/零停机密钥轮换。现阶段没有多版本密钥环或 KMS 自动调度；要重新加密须先完成该命令并切换活动材料。恢复码是哈希不受轮换影响；Passkey 公钥/计数器不加密也不需轮换。测试覆盖旧/新 key、明文升级、错误旧 key回滚、尾表损坏整体回滚、计数、旧明文/旧密文清除与 CLI 安全输出。

## 6. 严格 UI 规范与界面变更

按用户 2026-12-27 规范重构所有现有 CSS 与新增身份界面：

- **零渐变**：删除全部 CSS/SVG linear/radial/conic gradient，包括 Logo、登录装饰、页面背景、进度条、面积图/折线填充；图表使用同色低透明度纯色。无渐变文字。
- **零毛玻璃/外发光**：移除全部 `backdrop-filter`、`drop-shadow`、`box-shadow`；模态/抽屉为平坦半透明中性遮罩，不加模糊。层级依靠细边框、色块与字重。
- **中性色 + 单一低饱和品牌色**：浅色暖米白 `#f7f7f4`、白色表面、炭黑 `#202421`、浅灰边框 `#e4e6e2/#d3d7d1`；强调为低饱和森林绿 `#3f6b5b`（悬停 `#345a4c`），暗色 `#161715/#1e201d` 同色系 `#8fb3a3`。危险/警告仅语义状态用克制深红/琥珀，不做多色装饰。
- **圆角/间距/排版**：按钮输入5px、卡片8px、徽标4px、弹层6px；仅状态点、开关滑块等真正圆形保留50%。4/8px 间距基准，标题左对齐；移除营销式居中大标题/多彩展板、彩色光晕与装饰性指标。原仪表盘侧栏布局、功能、演示数据标识与移动抽屉保留。
- **Lucide only**：品牌标改为纯色方印+Lucide Route/Network/Shield；Passkey=Fingerprint、恢复码=LifeBuoy、密钥=KeyRound/LockKeyhole、加载 LoaderCircle 等，无 Emoji。
- **多行密钥输入**：`/admin/secrets` 的密钥值是只写多行文本框（等宽、可垂直调整、长行横向滚动，不自带渐变/发光/大圆角），支持直接粘贴 PEM 私钥/证书、空格、制表符、内部和末尾换行；后端按字符原样加密，提交后表单立即清空、页面/API/审计均不回显。E2E 新增真实多行 PEM UI 保存与清除断言。
- **身份中心布局**：`/account/security` 不是等宽营销卡片，而是左侧紧凑账号/方式概览，右侧顺序为 TOTP、恢复码、Passkey 管理及恢复指引；登录页左侧受控访问说明 + 右侧单一表单/替代方式，全部左对齐；`/admin/secrets` 保持左侧写入表单/右侧元数据列表，说明引用语法。新 `identity.css` 独立使用同套实色令牌。
- 机械检查：`src/styles/*.css` 中 `gradient(`=0、`backdrop-filter`=0、`box-shadow/drop-shadow`=0、超出规范的圆角声明=0；全部 TSX 无 `linearGradient/radialGradient`/渐变填充引用。鼠标焦点以描边表达，不靠发光。

## 7. 验收与边界

- **后端自动化：215 测试，214通过、1跳过、0失败。** 跳过项为 Windows 上不适用的 POSIX 文件权限测试。新增 Phase3：恢复码/WebAuthn/step-up/策略/keys/OIDC。
- **真实 Chromium E2E：18/18 步通过，0 console/page/HTTP 错误。** Phase3新增：在 `http://localhost` 用 Chrome CDP 虚拟 CTAP2 认证器登记 Passkey、显示并确认10枚恢复码、重命名、无密码 discoverable 登录、Passkey-only 管理员完成真实高风险 Apply step-up 并确认最终接口描述生效、退出后用恢复码完成密码后挑战且剩余数量10→9。UI 全部页面截图与移动端无横向溢出通过。
- **构建**：`npm run build` 通过，生产无 source map；引入 WebAuthn 后 JS 约824KB，Vite只给 chunk 体积提示，不影响功能。
- **真实外部系统边界**：没有可用真实硬件 Passkey/TPM、真实企业 IdP 或生产 HashiCorp Vault；这些路径分别由 Chrome 虚拟认证器、真实软件 ES256 服务端测试、本机 fake OIDC IdP、本机 mock Vault（含自签 TLS）验证。首次生产启用前请在隔离环境用实际域名/证书/IdP/Vault 验收。
- **强制策略 UI**：后端对 optional/admins/privileged/all 均有自动测试，前端受限提示和登录跳转已实现；默认 E2E 在 optional 下运行，未把强制模式作为常驻默认，避免影响现有体验。
- **OIDC 产品边界**：通用 OIDC 已实现但没有企业特定厂商预设、SCIM 组同步、单点登出或 IdP 强认证映射；不是 LDAP/RADIUS 客户端。
- **密钥轮换边界**：离线事务命令不是零停机定时轮换；务必停服、备份数据库并独立保管新主密钥。测试密钥仅存在 gitignored `.lab-vyos/`，本文件不包含任何真实密钥。
