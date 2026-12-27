# 第二阶段安全演进：Secrets Vault、TOTP MFA 与独立域名部署

> 后续状态：恢复码、Passkeys/WebAuthn、强制 MFA、OIDC、外部密钥来源与轮换、严格 UI 已在 [PHASE3-SECURITY.md](PHASE3-SECURITY.md) 实现。本文保留第二阶段当时的模型与验收记录；下文“尚未提供 MFA 强制策略/恢复码/Passkey/OIDC”等边界以第三阶段文档为准。

日期：2026-12-27。本阶段接续 [AUDIT-REMEDIATION.md](AUDIT-REMEDIATION.md)，实现交接档路线图中的独立 Compose 密钥库、TOTP 双因素认证，以及 rootless Podman / 反向代理部署模板。仍不包含任何生产环境操作或真实凭据。

## 1. Compose Secrets Vault

### 1.1 安全模型

- 独立于 `composeYaml` 的 SQLite `vault_secrets` 表保存命名密钥，值以 **AES-256-GCM** 加密；随机 12 字节 IV、16 字节认证 tag、AAD 域分隔 `vantage.vault.v1`。主密钥来自 `VANTAGE_DATA_KEY`（64 位 hex、base64 32 字节或 ≥16 字符强口令 scrypt 派生），与 Compose 定义加密共用主密钥但 AAD 隔离，密文不能跨用途解密。
- API 和页面均**只写不读**：任何角色都不能通过 HTTP 取回明文。列表只返回名称、创建/更新时间、操作人用户 ID。明文仅在保存加密或部署解析的短暂内存期存在，不写审计、事件或错误消息。
- 名称 `^[a-z][a-z0-9_]{1,63}$`；值 1–16384 字符，保留首尾空白/换行/制表符，拒绝 NUL、其他控制字符与无效 UTF-16 代理项。第三阶段已将界面输入升级为只写多行文本框，可直接粘贴多行 PEM；提交后立即清除且永不回显（详见 [PHASE3-SECURITY.md](PHASE3-SECURITY.md)）。
- 未配置有效 `VANTAGE_DATA_KEY`：列表仍可查看元数据与删除无用条目，但创建/轮换/解析返回 `503 SECRET_VAULT_UNAVAILABLE`，**绝不降级明文**。错误/缺失密钥或密文被篡改时部署失败且不输出值或密文。
- 审计动作 `secret.created`、`secret.updated`、`secret.deleted`，只记录名称、操作人、栈引用数，不记录值。

### 1.2 Compose 引用解析

```yaml
services:
  db:
    image: postgres:16-alpine
    environment:
      POSTGRES_PASSWORD: ${SECRET:db_password}
```

- 仅在 Compose **environment 值**中解析，整值或嵌入均可，例如 `postgresql://app:${SECRET:db_password}@db/app`；同一值可含多个引用。不会在 command/entrypoint/labels/网络等其它字段展开，避免无意把秘密送入命令行或元数据。
- 语法严格 `${SECRET:name}`：名称非法返回 `SECRET_INVALID_NAME`，未闭合返回 `SECRET_INVALID_REFERENCE`；不会把拼错/非法引用静默当普通文本。
- 单遍解析、不递归：若秘密值本身含 `${SECRET:other}`，它是注入后的字面文本，不会展开 other。
- `POST /api/stacks/validate` 返回 `secretRefs: string[]`；缺失或保险库不可用时保持结构 `valid:true` 并给出中文 warnings，前端显示蓝色引用列表。实际 deploy/redeploy 在拆除旧容器或创建任何资源前先解析全部引用；缺少名称返回 `400 SECRET_NOT_FOUND`，无密钥返回 `503 SECRET_VAULT_UNAVAILABLE`，旧栈继续运行且定义不变。
- 数据库 `container.stacks.v1` 的 YAML 始终保留 `${SECRET:name}`，不存解析值；resolved 值只进入本次 `ContainerSpec.env`，demo 状态不持久化 env，实时引擎按部署语义传给容器。底层异常消息中的已解析秘密会被消除后才返回/存 `lastError`。
- 示例占位密码检查同时扫描原始 environment 和解析后的值：即使把示例弱密码放进保险库，也会被 `400 VALIDATION_ERROR` 拒绝且不回显值。
- 轮换密钥只更新 vault；**必须 redeploy 栈**才会把新值注入新容器，运行中的容器不会自动更新，也不会自动重启。删除仍被任意已保存栈引用的密钥返回 `409 SECRET_IN_USE` 与栈名；未被引用可幂等删除。
- 保险库价值在于把秘密从 Compose YAML、模板、diff/审计与共享定义中分离；它不替代引擎/宿主文件权限、容器镜像可信性或运行时秘密轮换策略。

### 1.3 API（仅 admin）

| 方法与路径 | 说明 |
| --- | --- |
| `GET /api/admin/secrets` | `{available:boolean,secrets:[{name,createdAt,updatedAt,createdBy,updatedBy}]}`，永不返回值 |
| `PUT /api/admin/secrets/:name` | 严格 `{value:string}`；新名称 201 `{created:true,secret}`，轮换 200 `{created:false,secret}` |
| `DELETE /api/admin/secrets/:name` | `{ok:true,name}`；被引用 409 `SECRET_IN_USE` + `details.stacks` |

写操作遵循 Cookie/CSRF 规则，operator/viewer 一律403并审计。页面 `/admin/secrets` 显示可用性、名称、更新时间、栈引用数与创建/轮换/删除表单；Secret 值提交后立即从组件状态清除。

## 2. TOTP 双因素认证

### 2.1 标准与密钥保护

- RFC 6238 / RFC 4226：HMAC-SHA1、6 位、30 秒周期、随机 160-bit Base32 密钥、±1 步时钟窗口、恒定时间比较、单次使用步骤防重放。
- 每用户可选启用。已启用用户的密码正确后**不会签发会话 Cookie**，仅获短时随机挑战令牌（库中只存 SHA-256 摘要，5 分钟 TTL，每挑战最多5次错误）；动态码正确才创建会话。密码错误、停用用户、缺失/错误主密钥都不泄露 MFA 状态或绕过。
- 绑定密钥与活动密钥用 `VANTAGE_DATA_KEY` 通过域分隔 AAD `vantage.mfa.v1` AES-256-GCM 加密存储，不落明文 DB/WAL/审计。绑定原始密钥只在 setup 响应出现一次，有效期10分钟；前端不存 localStorage，成功/离开/过期即清除。
- 启用后没有内置恢复码。恢复路径：① 另一名管理员在用户与权限页“重置 MFA”，清除 TOTP/挑战并撤销目标全部会话；② 唯一管理员丢失验证器时，在服务端轮换 `DASHBOARD_ADMIN_PASSWORD` 并重启 live：引导管理员密码变化会清除其 MFA、挑战与旧会话。首次启动 / demo 正常重启不会清除已启用 MFA；密钥缺失/错误时已启用用户得到 `503 MFA_UNAVAILABLE`，不会回退为仅密码登录。
- 每个动态码步骤在启用、登录、受保护 Apply、停用之间全局单次消费。刚用某窗口启用或登录后，应立即进行下一动作时可能需要等待下一个30秒动态码；UI 会显示验证码错误并允许重试。

### 2.2 登录与账户安全 UI

- `/login`：先校验用户名密码。已启用 MFA 返回 `LoginChallenge {mfaRequired:true,challengeToken,expiresAt,mode}`，登录页切换为“双因素验证”，输入 `6 位动态验证码` 后调用 TOTP 端点，成功才加载用户并进入原站内返回路径。默认 demo 账号未启用 MFA，一键登录/E2E 兼容保持。
- `/account/security`（所有已登录角色，侧栏“账户安全”）：查看 `available/enabled`；生成一次性 Base32 绑定密钥与 `otpauth://` 链接（无外部分依赖/二维码图片，可复制手动添加身份验证器）；输入当前动态码启用；停用需当前密码 + 当前动态码。不可用时提示配置 `VANTAGE_DATA_KEY`。
- `/admin/users`：每个用户显示 MFA 状态；已启用用户可由管理员重置 MFA。重置自己会撤销当前会话并跳回登录页。
- 用户可在合规身份验证器（Google Authenticator、Microsoft Authenticator、1Password、Bitwarden 等支持标准 TOTP 的应用）手动输入密钥；Vantage 不向这些第三方发送任何数据。

### 2.3 登录与自助 API

| 方法与路径 | 权限 | 说明 |
| --- | --- | --- |
| `POST /api/auth/login` | 公开 | 无 MFA 用户返回 `AuthInfo`+Cookie；已启用且密码正确返回 `LoginChallenge`，不建会话；错误密码仍统一401 |
| `POST /api/auth/login/totp` | 公开 + CSRF 头 | `{challengeToken,code}` → 成功写会话返回 `AuthInfo`；无效 `401 MFA_INVALID_CODE`（含剩余尝试次数）/`MFA_CHALLENGE_INVALID`；无密钥503 fail-closed |
| `GET /api/auth/mfa` | 已登录 | `{available,enabled}` |
| `POST /api/auth/mfa/setup` | 已登录 | 返回 `{secret,otpauthUri,expiresAt}` 一次；已启用409、无密钥503 |
| `POST /api/auth/mfa/enable` | 已登录 | `{code}` 验证 pending 密钥，返回 `{ok:true,enabled:true}`；现有会话保留，后续请求 `mfaEnabled:true` |
| `POST /api/auth/mfa/disable` | 已登录 | `{password,code}`；清 MFA 与挑战，保留当前会话 |
| `POST /api/admin/users/:id/reset-mfa` | admin | 清目标 TOTP/挑战并撤销其所有会话；审计 `user.mfa.reset` |

审计：`auth.login.mfa.challenge/success/failure`（失败有界防日志放大）、`auth.mfa.enabled/disabled`、`user.mfa.reset`。动态码、绑定密钥、challenge token、密码均不写日志/审计。TOTP 校验使用登录请求速率门与挑战尝试上限，但仍是本地账号方案，不替代网络访问控制。

### 2.4 高风险 VyOS Apply 保护

- 对已启用 MFA 的用户，`POST /api/changes/:id/apply` 必须带严格请求体 `{totpCode:"123456"}`。缺失/空白返回 `403 MFA_REQUIRED`（`details.mfaRequired:true`），无效/已复用返回 `400 MFA_INVALID_CODE`，无/错主密钥返回 `503 MFA_UNAVAILABLE`；校验通过并消费该时间步之后才执行真实或 demo 的变更应用，不产生半应用。
- `POST /api/changes/:id/confirm` **不要求第二个码**：Apply 已由同一受验证会话授权，确认只是保留已应用变更；使 UX 不需在同一30秒窗口输入两次不同码。若 Apply 业务执行失败，时间步仍已被消费，需等下一个动态码，属有意的防重放权衡。
- 前端变更抽屉显示“高风险操作保护已开启”；点击“应用更改”打开“高风险操作 · 验证并应用”模态输入动态码，成功后继续既有倒计时保留条；取消/无效不应用。未启用 MFA 的用户保留一键确认流程。发现本地 `mfaEnabled` 过期而服务端要求 MFA 时会切入验证模式并刷新用户状态。
- 中等风险与普通操作仍由角色/细粒度授权保护。**MFA 是逐用户可选启用，不是自动强制所有管理员**；生产应要求所有 admin 与具备 `changes.apply`/`compose.deploy` 的账号尽快在账户安全页完成绑定，并在用户管理页检查启用状态。

## 3. 独立域名 HTTPS、Rootless Podman 与部署模板

- 新运维指南 [ROOTLESS-PODMAN.md](ROOTLESS-PODMAN.md)：同 UID rootless Podman、`pasta`/`slirp4netns` 依赖、`loginctl enable-linger`、`podman.socket --user`、回环发布、VyOS 软路由 DNAT 风险、密钥/备份、验收清单。
- 模板：[Caddyfile.example](../deploy/Caddyfile.example)、[nginx-vantage.conf](../deploy/nginx-vantage.conf)、[vantage.service.example](../deploy/vantage.service.example)。模板不会被 Vantage 自动执行/安装；需替换域名、证书、UID并先用代理工具校验。推荐每个容器独立 DNS/证书，Vantage 控制台使用单独主机名与 `CONTAINER_PUBLIC_HOST`、`COOKIE_SECURE=true`、`TRUST_PROXY=true`。
- 这些模板没有在本次环境实际加载（当前仅 Windows 隔离环境，无生产代理/证书），属于经过静态复核的部署起点，不是已完成真实 TLS 签发的声明。

## 4. 验收结果

- TypeScript 前端/服务端严格检查通过；后端 **154/154**（原142 + Phase2新增12）。
- 真实浏览器 E2E **17/17，0 console/page/HTTP 错误**：新增步骤真实通过写入库密钥（列表/API不含明文、Compose validate 返回 `secretRefs`）、创建第二名管理员、自助生成并输入 TOTP 启用、退出后密码阶段无会话并出现挑战页、动态码登录、MFA保护的接口描述变更、无需第二码确认保留、最终路由器状态生效。移动端还覆盖账户安全页与管理员页面无权空态无横向溢出。
- 生产构建无 source map。E2E 仅使用临时数据库和内存/环境测试密钥，结束自动删除；真实 demo/lab 的 `VANTAGE_DATA_KEY` 存放于 gitignored `.lab-vyos/`，不进入提交或最终文档。
- 额外静态/运行时安全证据见 `tests/phase2-security.test.ts`：RFC 6238 标准向量、±1窗口/重放、vault AAD 域隔离、原始 SQLite/WAL无明文、缺失/错误 key fail-closed、解析值只进容器 spec、轮换后重部署注入新值、审计脱敏、挑战次数/过期、live 重启保留 MFA 与密码轮换恢复。

## 5. 边界与后续

- Secrets Vault 主密钥与 MFA 密钥依赖 `VANTAGE_DATA_KEY`；未配置时 UI 明确“不可用”，不会静默存明文。已启用 MFA 后丢失/更换错误主密钥会阻止登录/高风险 Apply，这是 fail-closed 设计；恢复需正确密钥或按 bootstrap 密码轮换流程重置该管理员 MFA。
- 轮换/删除主密钥不会重新加密已有数据；应使用原密钥启动、导出/重建或重新保存密文。备份必须包括单独保存的主密钥，否则无法恢复。
- 当前未实现恢复码、WebAuthn/Passkey、强制 MFA 注册策略、OIDC/SSO、外部 KMS/Vault 集成或自动轮换密码；这些是后续增强，不冒称已完成。
- 本次没有重新执行真实 VyOS 上篡改来验证 MFA Apply，因为 E2E/后端测试已覆盖真实应用逻辑；生产仍应先在隔离主机用实际管理员账号验收 TOTP 设备时钟同步、恢复流程与代理 TLS。
