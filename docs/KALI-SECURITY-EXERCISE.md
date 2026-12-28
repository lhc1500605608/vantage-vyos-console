# Kali WSL 安全攻防演练报告

日期：2026-12-28。范围：本机 Windows 的 **Kali GNU/Linux Rolling 2026.3 WSL2** 中，攻击者与 Go 原生 `vantage-api` 靶机均运行在 WSL 内；靶机只绑定 `127.0.0.1:8890`，使用临时数据库与每轮随机生成的强管理员/操作员/只读密码、独立数据密钥和接入令牌。**没有扫描、连接或修改生产路由器，也没有修改隔离 VyOS 实验机配置。** 演练结束后靶进程、临时数据库、测试凭据、生成的报告和下载工具均清理。

## 1. 演练场景与方法

模拟“真实使用中的单机管理面已设置强凭据、启用 RBAC/加密/审计，攻击者从管理主机本机发起攻击”。目标为当前仓库构建的静态 Linux Go API（`go/bin/linux-amd64/vantage-api`），demo 模拟路由业务但仍然运行真实的认证、限流、RBAC、加密、SQLite、HTTP 解析与静态托管代码。

- 初轮 Kali 最小镜像未预装扫描器且无 apt 索引；先以普通用户把独立工具下载到 `/tmp` 完成基础验证。随后使用用户提供的 Kali 测试账户提权安装当前 Kali 仓库工具并复测：**nmap 7.993、nikto 2.6.1、hydra 9.9、whatweb 0.6.4、wapiti 3.2.10、sqlmap、ffuf、gobuster、dirb**。未修改测试账户密码、未创建 root 密码或 SSH 密钥（仅本地提权扫描已够用）。系统安装的工具保留在 Kali 供后续授权测试；临时靶文件及下载缓存已删除。
- **nmap 6.49BETA1 static**：TCP connect 端口扫描；旧独立二进制与新版 NSE 不兼容，未运行 NSE/版本探针，HTTP 服务指纹由 curl 独立确认。
- **ffuf 2.1.0**：49 个常见敏感路径、接口与管理后端路径的内容发现，12 线程、80 req/s 上限、过滤404。
- **sqlmap 1.10.4**：登录后的流量检索端点 `GET /api/audit/flows?range=24h&pageSize=5&search=test`，SQLite、level 1、risk 1、批量 BEUSTQ；同时用自写探针测试检索、ID 与登录的 SQLi。
- **自写 Kali Python 标准库 HTTP 套件**（`security/kali/attack-http.py`）：强密码认证、Cookie、会话伪造、RBAC 越权、CSRF/Origin、路径穿越、SQLi/XSS、Vault、镜像引用、系统诊断命令注入、WoL、Compose 危险字段、请求体/解析、Bearer 冒充、登录暴力破解与 XFF 伪造。
- **自写 MFA/静态数据/解析套件**（`security/kali/attack-mfa.py`）：会话注销撤销、TOTP 密码阶段无会话、错误码/重放、恢复码单次使用、原始 SQLite/WAL 密文检查、Vault 只写与静态加密、审计脱敏、重复/冲突 HTTP 长度头。
- 靶机密码为高熵随机值且从未写入磁盘外的报告；`/api/meta` 不返回这些强口令演示账号。所有测试数据仅存在 WSL `/tmp` 的 gitignored/临时路径。

## 2. 实测结果总览

| 引擎/套件 | 实测结果 |
| --- | --- |
| nmap TCP connect | 范围内仅 `8890/tcp open`；无其他被测端口。nmap 旧 services 数据把它标为 `ddi-tcp-3`，随后 HTTP 指纹确认是 Vantage；不是服务版本泄漏 |
| ffuf 内容发现 | 49 词，24 个被过滤后命中：仅公开 `/api/health`、`/api/meta`、`/index.html`、`/favicon.svg` 为200；其余命中均为预期受保护 `/api/*` 的401。`.env`、`.git/config`、`backup`、`swagger`、`openapi.json`、`server-status` 等未暴露；不存在的 `/api/swagger` 等也被统一401而非泄露路由差异 |
| sqlmap | 测试 `range`、`pageSize`、`search`，**所有参数均不可注入**（`all tested parameters do not appear to be injectable`）；畸形 `range/pageSize` 被400拒绝 |
| Kali HTTP 安全套件 | **132 / 132 通过，0 个失败断言** |
| Kali MFA / at-rest / parser 套件 | **29 / 29 通过，0 个失败断言** |
| 攻击后可用性 | 进程未崩溃，`/api/health` 仍返回 `{"mode":"demo","status":"ok"}`；单靶进程 RSS 约68MiB（本机 WSL 未设置生产 unit 的 GOMEMLIMIT/GOGC，故不使用其评估部署内存） |

**没有发现可确认的高/中/低危可利用漏洞。** 下面记录确认有效的防御和少量非漏洞加固观察，不把测试脚手架预期错误当成产品漏洞。

### 2.1 提权安装当前版 Kali 工具后的补充复测

重建全新临时数据库与随机强凭据后，在同一隔离 WSL 靶机 `127.0.0.1:8890` 补跑：

| 工具 | 补充实测 |
| --- | --- |
| **nmap 7.993** | `-sT -sV -Pn -p 8890 --version-light --script=banner,http-title,http-headers`：`8890/tcp open http Golang net/http server`；NSE读取到 CSP、Permissions-Policy、Referrer-Policy、X-Content-Type-Options、X-Frame-Options，无 Server 版本头。WSL loopback 下 raw SYN 扫描结果不稳定，故采用 TCP connect 扫描为准 |
| **Nikto 2.6.1** | 75秒上限内实际完成 **8,131 requests，0 errors，1 informational item**：仅提示明文 HTTP 响应缺少 `Strict-Transport-Security`。HSTS 按 RFC 只能由 HTTPS 响应下发，本地 loopback HTTP 靶属预期；生产在 HTTPS 反代层开启。未报告危险文件、过时组件、CGI、管理后台泄漏等 |
| **WhatWeb 0.6.4** | `/login` 默认探测因非浏览器 Accept 返回404 JSON（浏览器 Accept 实测200 HTML），仍正确观察到 CSP、Permissions-Policy、Referrer-Policy、X-Content-Type-Options、X-Frame-Options=DENY；无应用框架/版本冗余泄露 |
| **Wapiti 3.2.10** | 认证后对 `/api/audit/flows?range=24h&pageSize=5&search=test` 运行 `sql,xss,backup,redirect,crlf,exec` 模块，85秒上限内完成：**0 vulnerabilities、0 anomalies**（内部错误0、资源消耗0）。自动爬虫 `scanned_pages=0` 因 JSON API 无 HTML 表单/链接，覆盖有限；SQL/XSS盲点由前文的显式探针与 sqlmap 补足 |
| **Hydra 9.9** | 自定义 `http-post-form` 模块发送 JSON、`Content-Type: application/json`、`X-Vantage-Client`、`Origin`，成功条件S=200、401按失败处理。已知正确强凭据文件验证插件：`1 of 1 target successfully completed, 1 valid password found`；随后对 viewer 使用12个错误口令：`0 valid password found`，未误把401/限流响应当作成功。正确强凭据仅用于证明扫描器语法有效，不是泄漏或绕过 |
| **ffuf（Kali 安装版）+ dirb小字典** | 追加 dirb small 词表探测仅命中受保护 `/api` 的401，无额外公开管理/备份文件 |

Nikto 的 HSTS 信息项与 WhatWeb 的404仅说明本地 HTTP 验收边界，不升级为漏洞；真实部署仍必须在 TLS 终止层配置 HSTS 与安全 Cookie。

## 3. 认证、会话与权限边界

- 三个角色使用随机强口令登录均200并签发随机会话；错误口令与不存在用户不产生会话。
- `vantage_session` 实测：`HttpOnly`、`SameSite=Strict`、`Path=/api`；直接 loopback HTTP 下不带 `Secure`（设计上仅 HTTPS/显式配置启用，生产必须经 HTTPS 反代并设 `COOKIE_SECURE=true`）。响应无 `Server` 版本头。
- 注销后重放旧 Cookie 无法恢复身份；登录再次签发不同随机会话。随机、任意字符串、伪造三段 JWT/`alg:none` 风格 Cookie 均未认证；Cookie API 不接受 Basic Auth。
- `viewer`：12 类受保护写/管理探测全部403，包括管理用户/密钥/审计、读取运行配置、删除容器、清理镜像、部署校验、重载应用、诊断、WoL、暂存变更、修改审计设置；尝试删除 `vantage-adguard` 后 demo 仍保留3个容器。读容器列表正常200。
- `operator`：管理 API、运行配置、镜像清理、重载应用等均403；只读容器列表与 demo 诊断200正常。`/api/stacks/validate` 是只读预检、`/api/audit/settings`写权限属于设计允许的角色范围，不应误判为越权；真实部署/下线写接口仍受 `compose.deploy` 限制并通过既有 RBAC/E2E测试。
- 未认证访问业务接口（interfaces、admin users/secrets、config/running、audit flows、changes、containers）全部401；未知 `/api/...` 也返回 JSON401，不回落 SPA HTML。

## 4. CSRF、浏览器与输入边界

- 仅携带有效管理员 Cookie 而不带 `X-Vantage-Client: web` 的注销写请求返回 `403 CSRF_FAILED`；带自定义头但 `Origin: https://evil.example` 返回403；正确来源但 `Content-Type: text/plain` 返回415。被拒绝请求没有注销/修改会话。
- 同源 + 自定义头 + JSON 的正常暂存请求201，证明防护不是简单阻断全部写操作；随后合法放弃，队列清空无残留。
- 跨域 GET/OPTIONS 均未返回 `Access-Control-Allow-Origin`，恶意 Origin 不获授权。
- 静态响应实测含强 CSP（`default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; form-action 'self'`）、`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer`、`Permissions-Policy: camera=(), microphone=(), geolocation=()`；API `Cache-Control: no-store`。
- 登录 SQLi、流量检索 SQLi、流量 ID 注入均无认证绕过/数据倾倒/SQLite 报错；4类检索探针全部200、返回正常列表且耗时低于计时阈值（实测显示0.00s级），sqlmap 无注入。复杂 payload 被参数绑定处理。
- 描述字段提交 `<img onerror>` + `<script>` XSS 载荷只进入合法 JSON（`Content-Type: application/json`），原始 `<script>` 标签被 Go JSON 编码转义，暂存后立即放弃未应用；现有 React 默认文本转义，未启用危险 HTML 注入。属于存储型 XSS 输入面的防御验证，未进行真实浏览器脚本执行（本靶机由 Kali 发起 HTTP 攻击）。
- `/api/meta` 仅返回产品/版本/mode 与空 demoAccounts；管理员/操作员/只读/数据/接入令牌五类强测试凭据均未出现在响应中。

## 5. 注入、路径、危险配置与资源边界

- **路径穿越/敏感文件**：编码的 `../`、`%2e%2e`、反斜杠、`/.env`、`/assets/../`、`/proc/self/environ`、guardd 状态/环境/管理 socket 路径无一返回文件内容。带 `Accept: text/html` 的无扩展名穿越样式路径返回的是仅664字节的 React `index.html` SPA fallback（软404）；API 相似路径返回401/404；`/proc/self/environ` 同样只有 SPA index，无 `root:`/环境变量泄漏。
- **镜像引用**：`redis:7;id`、`$(id)`、换行注入、内网 URL、`../../etc/passwd`、`--help`、空引用全部400 `VALIDATION_ERROR`，未生成拉取任务。
- **诊断命令注入**：对 `;touch`、`&& id`、`$(touch)`、反引号、换行、参数样式目标全部400且证明文件不存在；demo 探针本身不执行系统命令，live执行路径另有固定 argv/严格目标校验与 Go 单测。
- **WoL**：伪造 MAC `FF:FF:FF:FF:FF:FF` 与 loopback 广播目标均400，没有发送真实广播包。
- **Compose**：`privileged: true`、`network_mode: host`、宿主根挂载 `/:/host` 的 YAML 被判 `valid:false`，未创建栈或启动容器。
- **Vault**：合法写入201，列表仅返回名称元数据不回显值；大写、短名、连字符、编码斜杠/空字节等非法名称被400/404拒绝。HTML 样式值不会回显。
- **请求边界**：1,050,079字节 JSON 返回413；破损 JSON、万级深嵌套 JSON 返回400（修复测试顺序后不再被前一个未清理暂存导致的409遮挡）；冲突/重复/负数 Content-Length 与 Content-Length+Transfer-Encoding 探测均被 Go HTTP 解析器以 `400 Bad Request` 拒绝，没有拆成第二请求。未知 API 返回 JSON401，不返回 SPA源码；TRACE 被403阻断。
- **Bearer/接入**：`/api/ingest/flows` 缺令牌或错误令牌401，即使带有效管理员 Cookie 也不能替代 Bearer；有效令牌但未知字段/空批次返回400，严格 schema拒绝。

## 6. 登录爆破、限流与多因素

- 从独立 loopback 对端 `127.0.0.23` 对 viewer 连续18次错误口令：前5次401，随后13次429，从未200。
- 每次更换不同 `X-Forwarded-For` / `X-Real-IP` 再试8次仍全部429，证明默认不信任伪造转发头，按真实 socket peer 限流。
- 达到限流后，同一攻击对端提交**正确** viewer口令也返回429且不发 Cookie；换另一 loopback 对端正常用 operator 登录仍200，说明封禁作用域是攻击来源而不是全局拒绝服务，且不会为猜测口令开后门。
- 用真实标准 TOTP 对管理员演练：启用后密码阶段200只返回挑战、无会话 Cookie；5次错误码全401且挑战用尽后 `MFA_CHALLENGE_INVALID`；正确当前码才200发 Cookie。**同一时间步正确码重放被401 `MFA_INVALID_CODE` 拒绝**，密码挑战不因重放发放会话。
- 10枚恢复码格式正确；小写/无分隔输入规范化后能用一次并签发会话，再用同一枚被401拒绝；`/api/auth/mfa` 方法列表只含已登记的 TOTP/recovery。演练最后用密码+下一时间步动态码成功停用 MFA，确认可恢复干净测试状态。
- 管理员强口令、Base32 TOTP 种子、恢复码明文均未出现在原始 SQLite/WAL 合并字节（约1.94MB，覆盖库+WAL+SHM）；仅存 scrypt 哈希、加密 TOTP 与恢复码哈希。恢复码/口令明文也未出现在审计 API 响应中。
- Vault 临时密文探针写入后，列表/no-store元数据不含值；重新读取 SQLite+WAL约1.97MB也找不到唯一明文，随后删除。与专用单元测试的 AAD 域分隔/篡改失败关闭一起构成静态加密证据。

## 7. 非漏洞观察与加固建议

1. **SPA 软404**：浏览器导航式 `Accept: text/html` 对未知无扩展名路径统一返回200 `index.html`，包括编码穿越样式路径。它不暴露文件，是常见 SPA fallback；若前置 WAF/反代需减少扫描噪声，可在代理层拒绝不规范编码路径与点段，或未来仅对已知前端路由集合回退。
2. **CSP 的 style-src 仍允许 `'unsafe-inline'`**：这是 React 内联 style 属性所需，script-src 已是严格同源且无 inline/eval。若追求更严 CSP，可逐步迁移动态内联样式到 class/CSS 变量后移除该豁免；不是已证实 XSS。
3. **HTTPS 终止不在本次本地 loopback 靶范围**：生产应仅在 LAN/VPN/管理网络暴露控制面，经独立域名 HTTPS 反代，启用 `COOKIE_SECURE=true`、HSTS（代理层）与受控 `TRUST_PROXY=true`；不要直接把明文 HTTP 管理口暴露到不可信网络。Go unit 已覆盖 explicit Secure cookie 配置。
4. **暴力破解防护是限流不是永久封号**：实测按真实来源限流且封禁期间正确口令也429，对其他来源仍可用；生产还应加网络层管理面白名单/VPN、强随机密码与 MFA。攻击者能伪造真实源 IP 的分布式场景超出本地测试。
5. **本次不是穷尽式渗透/DoS 认证**：未做高流量带宽耗尽、TLS 配置扫描、真实浏览器 DOM XSS 执行、真实 OIDC/WebAuthn/Tailscale/WoL 外设、容器逃逸、guardd/TUI 二进制 fuzz 或在真实 VyOS 上攻击；sqlmap 仅限一个认证端点 level1/risk1。Go 侧已有独立单测覆盖模拟 OIDC、WebAuthn 虚拟认证器、AAD 篡改、路径/命令校验。上线前如需要应另行获得授权做带外证书、代理和基础设施渗透测试。

## 8. 可复现资产

- [HTTP 攻击套件](../security/kali/attack-http.py)、[MFA/静态数据/解析套件](../security/kali/attack-mfa.py)、[运行说明](../security/kali/README.md)。
- 仅用于临时 WSL 靶机；凭据从 `/tmp/vantage-kali-target/lab.env` 读取且从未写入仓库或最终报告。演练结束已删除靶进程、数据、环境文件、工具及下载缓存并终止本次启动的 Kali WSL；Windows 侧临时日志也已清理。
