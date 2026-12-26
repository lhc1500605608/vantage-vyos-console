# Vantage 虚拟攻防演练与安全审查报告

- **日期**：2026-12-26
- **对象**：本地 Vantage — VyOS Network Console（源码 + 隔离 demo 实例）
- **授权与边界**：用户明确要求在本机测试环境进行虚拟攻防。红队只访问分配给自己的 `127.0.0.1` demo 端口；蓝队只做只读源码审查或在专属 demo 端口验证防护。未对生产网络、真实路由器 `172.27.47.200` 的 live 实例或外部主机发起攻击流量。所有测试数据位于可丢弃的临时数据库。未进行大规模 DoS、持久化破坏或外网回连；XSS 证明只用无害的本地标记，不使用真实恶意载荷。
- **子代理分工**：`red-api`（灰盒 API 渗透）、`red-web`（无头 Chrome 客户端攻防）、`blue-code`（防守源码审查与补丁复审）、`blue-controls`（防护控制/审计/并发实测）。主代理负责环境隔离、复核、修复与回归。

## 1. 结论

演练发现的 **2 项高危、3 项中危/中高及多项低危问题均已修复并经过针对性复测**，包括真实上机验证过的凭据/数据隔离绕过、配置脱敏绕过、跨模式合成流量残留、持久客户端拒绝服务、状态机竞态和限流绕过。未发现可复现的 XSS、SQL 注入、跨角色越权或会话令牌泄露。

残余风险主要是**有意的 demo 弱默认口令**、**账号级临时锁定可被用于可用性攻击**以及**不带 Origin 的非浏览器 API 调用仍被接受**；它们的使用前提、缓解措施和接受理由见第 4 节。

## 2. 发现、修复与复测

| 编号 | 来源/严重度 | 问题与实际影响 | 修复 | 复测/自动化证据 |
| --- | --- | --- | --- | --- |
| SEC-01 | 红队 API · Medium | 登录限流按来源+用户名计数；轮换任意新用户名即可不断触发同步 scrypt，单请求约 42 ms，可耗尽单线程与撑大 Map | 新增每来源每分钟 30 次总登录尝试门限（成功也计数）；保留来源+账号 5 次，新增来源失败 20 次、全局账号 20 次；Map 有界且不淘汰仍锁定项 | 红队复测：轮换 20 个用户名后第 21 次 429；换源仍受账号保护；正常账号/已登录管理员不受与己无关的锁定影响。`tests/auth.test.ts` |
| SEC-02 | 红队 Web · Medium | 经 Bearer ingest 写入 `category:"constructor"` 后，概览、流量、洞察、终端抽屉把继承的 `Object` 构造函数当 React 图标组件，整页白屏（React #31），API 仍 200 | `CATEGORY_ICONS` 改 `Map`；`CATEGORY_COLORS` 用自有属性判断；全局 `ErrorBoundary` 防止单条坏数据清空 `#root` | 红队复测干净实例写入 `constructor`、`__proto__`：图标安全回退，类别按文本显示，全部页面 0 pageerror；E2E 新增攻击回归步骤 |
| SEC-03 | 蓝队源码 · High | live 复用 demo 数据库时只 upsert 配置管理员，不清旧用户/会话；旧 `admin/admin`、operator/viewer 或旧会话可在 live 鉴权 | live `seedUsers` 在事务内删除全部会话、删除非配置账号并重建唯一管理员；登录角色始终由服务端固定 | `tests/security.test.ts`：同库先 demo 后 live，只剩新管理员、旧 Cookie 失效、旧默认口令 401、新口令成功 |
| SEC-04 | 蓝队源码 · High | `show configuration commands` 脱敏正则贪婪匹配，带空格的口令/密钥原样泄露；RADIUS、OTP 等非 API `key` 未覆盖；畸形尾随词可让真实口令被当作路径输出 | shell 词法解析引号内多词值；敏感叶、敏感后缀、通用非公钥 `key`、容器环境值；任意更短前缀已呈敏感形态即整行 `<redacted-unparseable>` fail-closed | `tests/security.test.ts` 覆盖空格口令、转义单引号、RADIUS key、OTP key、TLS crypt key、容器值、未闭合引号、尾随词与公钥保留；蓝队复审后补齐通用 key/容器值遗漏并测试通过 |
| SEC-05 | 蓝队源码 · 中高 | `stage`/`apply`/`confirm` 在 `await` 前只做普通查询；并发可双暂存、重复下发或使丢弃与应用交错，路由器已变而本地状态不一致 | `ChangeService` 异步互斥串行化全部状态转换与过期处理；条件 UPDATE 校验 `changes===1`；`discard` 异步化；过期路径防重入 | 8 路并发 stage 仅 1×201；4/8 路 apply、confirm 仅 1×200；红队/蓝队独立实测及 `tests/security.test.ts` |
| SEC-06 | 蓝队源码 · 中高 | 原限流仅按 IP+用户名；换名可绕过 CPU 防护，固定账号可分布式猜测 | 同 SEC-01 的分层门限；锁定/拒绝事件进入审计并做每来源每分钟 5 条门控的限流日志，防日志放大 | 蓝队复测 D2 通过：`auth.login.throttled`、`authz.denied`、`csrf.rejected` 有记录，满额后只拒绝不再增审计，未记录提交的口令/令牌 |
| SEC-07 | 蓝队源码 · Medium | NetFlow v5 默认监听 `0.0.0.0`、无来源限制/时间窗/速率；可达 UDP 发送者可污染流与审计库 | 默认 `127.0.0.1`；非回环 IPv4 监听强制 `NETFLOW_ALLOWED_SOURCES`；仅接受一年内且不超前 5 分钟的时间戳；每秒最多入账 1000 条；明确拒绝不支持的 IPv6 绑定 | `tests/security.test.ts` 配置边界与 `tests/audit.test.ts` 时间戳；未对真实 UDP 网络做压力测试 |
| SEC-08 | 蓝队源码 · Medium | demo 边界只靠约定：拼错 `VYOS_MODE` 静默进入弱口令 demo；非回环可无意暴露；`/api/meta` 匿名回显自定义演示密码 | 未知模式报错；demo 默认仅回环，远程需 `DEMO_ALLOW_REMOTE=true` 且覆盖全部三账号默认密码；`/api/meta` 只列内置公开凭据，不回显自定义密码 | 配置守卫与自定义 meta 测试通过；文档、`.env.example` 同步 |
| SEC-09 | 蓝队源码复审 · Medium | demo→live 虽清账号，但未清合成 flows、变更、审计、设置；live 会把模拟遥测当真实记录展示，closeout 时又发现此遗漏 | `prepareDatabaseMode` 用模式标记与 legacy `demo.state.v1` 检测；demo→live 启动事务清 `flows/changes/audit_log/settings/kv`；live 库或已有真实数据拒绝原地启动 demo | 带合成流量/变更的 demo 库切 live 后各表为 0、live 查询无合成流量，live→demo 被拒；`tests/security.test.ts` |
| SEC-10 | 红队 API · Low | `/api/admin/audit?page=1.5`、`1e309` 及 `/api/audit/flows` 极值分页传入 SQLite 导致 500 | 分页统一严格正安全整数校验，`pageSize` 封顶，非法返回 400 `VALIDATION_ERROR` | 红队复测各 10 种畸形分页全部 400；蓝队 D5 通过 |
| SEC-11 | 红队 API · Low | 不支持字符集、坏 gzip/压缩编码落入通用 500，可制造匿名错误日志噪声 | 错误边界映射 body-parser 的 4xx 状态：415 字符集/编码不支持、400 无效内容、413 过大，不输出堆栈 | 红队复测 iso-8859-1/compress 为 415、坏 gzip 为 400；`tests/security.test.ts` |
| SEC-12 | 红队 API / 蓝队 · Low | 敏感 API 无防缓存头；缺失 `.js` 等静态路径返回 SPA HTML 软 404 | 全部 `/api` 响应 `Cache-Control: no-store`；SPA fallback 仅用于无扩展名的导航路径，资源扩展名返回 404 | 红队复测 D4；E2E 正常资源无错误。第三方缓存落盘未做取证（仅验证响应头） |
| SEC-13 | 红队 Web · Low | 未登录打开 `//evil.example/path` 后登录，恶意 pathname 被当作返回目标传给 React Router，抛 `External navigation is not allowed`，`#root` 清空；非 XSS/外联，是客户端健壮性问题 | `shared/navigation.ts` 的 `safeInternalPath` 仅允许规范化同源站内路径，拒绝协议相对、反斜杠、控制字符与绝对 URL；内部深链保留；全局 ErrorBoundary 兜底 | 红队与 E2E 复测：恶意路径登录落 `/` 正常，`/traffic?q=…` 保留且正常；单测覆盖多种绕过 |

### 确认有效的防护（节选）

- 会话令牌 32 字节随机、Cookie `HttpOnly; SameSite=Strict; Path=/; Max-Age=43200`，数据库仅存 SHA-256；伪造/篡改/登出后重放均 401，多会话只撤销当前令牌。
- viewer/operator 读审计或运行配置为 403；viewer 所有写操作 403；operator 不能 apply/confirm，也不能丢弃他人暂存；夹带 `role`、`actorId`、`__proto__` 等字段被严格 schema 拒绝或按原角色处理。
- 红队尝试在规则/NAT/路由描述、接口描述、失败登录名、ingest 全字段、搜索、抽屉、toast、diff、审计、配置中注入 HTML/SVG/script/javascript: 均按字面显示，无危险 DOM sink；CSP 阻止内联脚本与事件处理器，XFO 与 `frame-ancestors` 阻止嵌入。
- SQL 全部参数化/固定白名单拼接；恒真、联合查询、LIKE 通配等筛选载荷未改变结果集；`instr` 搜索无注入。
- CSV 下载 BOM、引号/换行转义正常；`= + - @` 及前导空白后公式起始字符被前缀单引号中和。未实际用 Excel/WPS 打开验证。
- `npm audit`（含开发依赖）对当前锁文件报告 0 个已知漏洞；251 个依赖来自配置 registry 且带 integrity，安装脚本仅 esbuild/fsevents。该结果不保证覆盖未公开漏洞。

## 3. 复测汇总

- 红队 API 修复版：F-01/F-02/F-03/F-04 全部复测生效；并发/RBAC/CSRF/注入无回归。
- 红队 Web 修复版：原型键类别在干净实例不再造成白屏；外部返回路径落根、内部路径保留；XSS 尝试仍全部失败。
- 蓝队防护复测：D2 审计、D3 精确 MIME、D4 no-store、D5 分页全部通过；正常登录、RBAC、导出、并发正常。
- 蓝队源码复审：主修复成立；其追加发现的跨模式遥测残留、通用 key 脱敏尾随词、IPv6 绑定已再修复。
- 最终自动化：**后端 31/31 通过；浏览器 E2E 12/12 步通过，0 条控制台/页面/HTTP 错误**。真实 VyOS 2026.11 的可信测试机验收见 [LIVE-DEPLOYMENT.md](LIVE-DEPLOYMENT.md)，本次攻防流量没有发往该设备。

## 2.1 新增防火墙对象与诊断功能的安全复核

- **对象与规则编辑**：对象名限定字母开头 `[A-Za-z0-9_.-]`，成员按类型严格解析 IPv4/范围、CIDR、端口/范围、单播 MAC，最多 128 成员并去重；对象类型/名称创建后不可变。所有引用必须存在且类型匹配，被引用对象禁止删除；托管的安全封禁/隔离规则禁止直接编辑；默认动作只能 `accept|drop`，降低为 `drop` 标记高影响；所有写入仍走类型化暂存/应用/确认和实时配置指纹回滚。
- **诊断命令执行**：仅 `admin/operator`，viewer 403；每来源每分钟 20 次并写审计。目标严格限制为 IP 或 RFC 主机名，拒绝 URL、空格、以 `-` 开头的参数注入载荷与 shell 元字符；Ping/Traceroute 使用 `execFile(file, fixedArgs, {timeout,maxBuffer})`，不经 shell/字符串拼接，固定参数、限制 1–4 次或最多 16 跳；TCP/DNS 使用 Node 原生 API，TCP 不发送应用数据。Windows 本地化输出只作解码与数值解析，不执行任何输出内容。
- **诊断能力边界**：live 模式下管理员/操作员可让 Vantage 主机向内网地址发起 DNS/TCP/ICMP 探测，这是排障工具的预期能力而非匿名 SSRF；只应向可信运维人员授予 operator/admin。探测来源是控制台主机，不能当作路由器本机视角或安全扫描器。demo 始终 `simulated:true` 且不发包。

## 4. 残余风险与部署建议

1. **演示弱口令（已接受，仅 demo）**：按用户要求本机便捷登录为 `admin/admin`，另两账号仍为内置公开演示口令。它们可被 `/api/meta` 或登录页取得，且现在仍受全局限流；这**不是生产凭据**。demo 默认只监听回环，非回环远程模式必须显式开关并替换全部密码。live 模式完全忽略这些账号，仍要求至少 12 位管理员密码。
2. **限流可用性权衡**：单来源对管理员错密 5 次会锁该来源的新登录 15 分钟（共享 NAT 出口的所有用户受影响）；分布式来源累计 20 次可触发全局账号保护。已有管理员会话不被撤销，等待 15 分钟或重启服务可清空内存计数。对高可用生产入口，建议放在受信反向代理后按真实客户端限速、启用告警并保留带外恢复；如安全策略不接受硬锁定，可在部署层调整/移除账号全局门限并配合 MFA/网络 ACL（本版本未内置 MFA）。
3. **缺失 Origin 的非浏览器请求**：带错误 `Origin` 被拒；不携带 `Origin` 但为 `application/json` 的脚本请求被接受以保持 API 可用。现代浏览器跨站 JSON 请求需 CORS 预检（未启用 CORS），Cookie 又为 `SameSite=Strict`，因此未证明可利用。若组织要求强制 Origin 或 CSRF token，建议在反向代理统一注入/校验额外头或后续版本引入显式 API 凭据。
4. **遥测信任边界**：NetFlow v5 本身无认证，来源白名单只能降低误收/伪造，不能抵御能伪造源地址的链路攻击者；UDP 端口仍须由主机防火墙限制在管理/路由网段。HTTP ingest bearer 令牌一旦泄露可被重放灌入记录（有严格 schema、时间窗、每批 500 条上限，但无幂等去重）；请用 HTTPS、长随机令牌、最小权限采集器主机并定期轮换。
5. **浏览器缓存与样式**：CSP `script-src 'self'` 较严格，但 React 内联样式需要 `style-src 'unsafe-inline'`；未使用 nonce 或 hash 白名单。脚本侧仍只有 `script-src 'self'`。HTTP 回环测试 Cookie 无 `Secure`、无 HSTS 属预期，HTTPS 远程部署必须设 `COOKIE_SECURE=true` 并经可信代理。
6. **未覆盖范围**：本次动态攻击针对 demo mode，未对 live VyOS 连接器、真实 TLS 终止、SOC 告警系统或长期资源耗尽进行红队测试；live 的代码审查与真实设备功能验收是两项互补证据，不等同于对物理硬件的安全认证。
