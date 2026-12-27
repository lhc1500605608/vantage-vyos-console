# Vantage 虚拟攻防演练与安全审查报告

- **日期**：2026-12-26
- **对象**：本地 Vantage — VyOS Network Console（源码 + 隔离 demo 实例）
- **授权与边界**：用户明确要求在本机测试环境进行虚拟攻防。红队只访问分配给自己的 `127.0.0.1` demo 端口；蓝队只做只读源码审查或在专属 demo 端口验证防护。未对生产网络、真实路由器 `172.27.47.200` 的 live 实例或外部主机发起攻击流量。所有测试数据位于可丢弃的临时数据库。未进行大规模 DoS、持久化破坏或外网回连；XSS 证明只用无害的本地标记，不使用真实恶意载荷。
- **子代理分工**：`red-api`（灰盒 API 渗透）、`red-web`（无头 Chrome 客户端攻防）、`blue-code`（防守源码审查与补丁复审）、`blue-controls`（防护控制/审计/并发实测）。主代理负责环境隔离、复核、修复与回归。

> **2026-12-27 后续整改（优先于下文历史残余描述）：** 外部 Gemini 审计档 VULN-01～12 与多用户细粒度授权已落地，当前基线为后端 **215测试/214通过/1 Windows跳过/0失败**、E2E **18/18**、生产构建无 source map，并通过隔离 VyOS VM 真实 Podman/nftables/加密落盘/Linux 0600/0700 复验。逐项映射、实测证据与剩余边界见 [AUDIT-REMEDIATION.md](AUDIT-REMEDIATION.md)；随后已落地加密 Secrets Vault、TOTP MFA（挑战登录 + Apply 保护）与 rootless/独立域名 HTTPS 模板，见 [PHASE2-SECURITY.md](PHASE2-SECURITY.md)；第三阶段补齐一次性恢复码、WebAuthn/Passkeys（无密码登录、密码第二因素、Apply step-up）、`MFA_ENFORCEMENT` 强制注册策略、通用OIDC PKCE SSO、Vault KV/file启动密钥来源与事务轮换，并按严格规则完成零渐变/零模糊/零投影的UI重构，见 [PHASE3-SECURITY.md](PHASE3-SECURITY.md)。外部IdP/Vault仅本机mock验证，没有LDAP/RADIUS/SCIM或零停机定时轮换。下文保留首轮演练历史，其中“Cookie Path=/”“缺省非浏览器写请求可无自定义头”“单一管理员角色静态模型”“Compose 明文保存”等旧描述已被本次整改替代；MFA/OIDC/SSO 等中长期路线仍未实现。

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
- 最终自动化：**后端 91/91 通过；浏览器 E2E 15/15 步通过，0 条控制台/页面/HTTP 错误**。真实 VyOS 2026.11 的可信测试机验收见 [LIVE-DEPLOYMENT.md](LIVE-DEPLOYMENT.md)，本次攻防流量没有发往该设备。

## 2.1 新增防火墙对象与诊断功能的安全复核

- **对象与规则编辑**：对象名限定字母开头 `[A-Za-z0-9_.-]`，成员按类型严格解析 IPv4/范围、CIDR、端口/范围、单播 MAC，最多 128 成员并去重；对象类型/名称创建后不可变。所有引用必须存在且类型匹配，被引用对象禁止删除；托管的安全封禁/隔离规则禁止直接编辑；默认动作只能 `accept|drop`，降低为 `drop` 标记高影响；所有写入仍走类型化暂存/应用/确认和实时配置指纹回滚。
- **诊断命令执行**：仅 `admin/operator`，viewer 403；每来源每分钟 20 次并写审计。目标严格限制为 IP 或 RFC 主机名，拒绝 URL、空格、以 `-` 开头的参数注入载荷与 shell 元字符；Ping/Traceroute 使用 `execFile(file, fixedArgs, {timeout,maxBuffer})`，不经 shell/字符串拼接，固定参数、限制 1–4 次或最多 16 跳；TCP/DNS 使用 Node 原生 API，TCP 不发送应用数据。Windows 本地化输出只作解码与数值解析，不执行任何输出内容。
- **诊断能力边界**：live 模式下管理员/操作员可让 Vantage 主机向内网地址发起 DNS/TCP/ICMP 探测，这是排障工具的预期能力而非匿名 SSRF；只应向可信运维人员授予 operator/admin。探测来源是控制台主机，不能当作路由器本机视角或安全扫描器。demo 始终 `simulated:true` 且不发包。

## 2.2 Podman、应用/插件、WireGuard、Tailscale 与 WoL 安全复核

- **运行时权限（已由整改升级）**：容器引擎 socket（Podman rootful/rootless）本身是高权限管理面。默认管理员全部；operator 仅托管容器/栈启停重启与日志；非托管容器读取/日志/启停/删除及镜像网络卷写、Compose 部署、VyOS apply 由管理员逐项授权，viewer 默认无附加权限。非管理员视图脱敏命令行凭据、宿主路径/引擎端点和 Tailscale 公网信息。连接到不可信或被攻陷的 Podman socket 等价于容器宿主权限失陷；应使用专用低权限 Vantage 服务账号、rootless Podman socket、文件系统 ACL 和受信管理网。实时 TCP 默认拒绝，非回环明文需显式实验开关。
- **声明式插件边界**：`appManifestSchema.strict()` 拒绝未知字段，明确没有 privileged、host 网络、设备、任意 command/entrypoint、宿主路径 bind、compose、hooks、脚本或远程 UI 注入。仅命名卷、桥接端口、固定镜像引用；镜像名/路径/端口/env/卷路径均校验并去重。**镜像仍是会运行的第三方代码且并非强沙箱**；内置模板用滚动 tag 便于体验，生产建议固定 digest 并审查镜像来源。重新扫描仅管理员并写审计，坏清单跳过并报告。iStoreOS ipk/apk/LuCI/.run 不执行，结构不兼容证据见 [ISTORE-COMPATIBILITY.md](ISTORE-COMPATIBILITY.md)。
- **密钥与命令边界**：App 安装的密码型 env 只随创建请求传给引擎，demo 不写入 SQLite，API/标签/审计只显示掩码；测试验证安装响应、应用列表、审计与持久化状态均不含测试密钥。`TailscaleService` 只执行固定无 shell 的 `status --json`，解析白名单字段，丢弃 PublicKey/PrivateKey/AuthKey 等。WoL 只发送固定 102 字节魔术包至 UDP 9，仅 admin/operator、每来源每分钟 10 次并审计；禁止组播/回环广播，无任意端口/载荷。
- **WireGuard 私钥 hygiene**：本版不接收/创建/返回接口私钥或 PSK，只读配置里的私钥仅在内存派生公钥且不回显；Peer 公钥做 X25519 32 字节 Base64 校验，Allowed IPs/Endpoint/Keepalive 严格规范化，重复名称/公钥拒绝。编辑仅写受管叶子并保留 PSK/未知配置，仍走管理员应用/限时确认/回滚。公钥、Allowed IPs 与 Endpoint 对已登录只读用户可见，部署者应按运维人员范围控制账号。
- **真实设备复核发现**：对隔离 VyOS 2026.11 实测时发现 rolling 的 WireGuard Endpoint 已拆分为 `address|host-name` + `port`，旧单叶写法被设备拒绝。已按真实设备响应修正写入与解析、更新回归测试并完成新增/修改/清空/域名/删除全流程；实验接口 `wg88` 与探测用 peer 已从运行和启动配置清理。未进行真实 Podman 安装/Tailscale tailnet/WoL 局域网发包，仅有 mock/解析/降级验证，部署到生产前应先在隔离主机做这三项验收。
- **容器删除与数据**：默认卸载保留命名卷，只有管理员显式勾选才删除应用专属命名卷。live `v=1` 不足时由 Vantage 额外按托管标签删除命名卷，避免“提示已删除但数据残留”或误删非托管卷。日志仅以 React 文本节点/`<pre>` 呈现，不执行 HTML/ANSI 控制指令。

## 2.3 Docker 商店、镜像拉取与 Compose 安全复核

- **镜像拉取**：仅管理员可创建任务，引用限长300、小写仓库/tag或digest正则，拒绝空格、shell 元字符、附加字段；无用户输入命令、无 registry 凭据。任务 ID 为服务端随机 UUID，查询限 admin/operator；相同引用活动任务合并，最近最多50条。错误由适配器脱敏且 API 仅返回截断的简短消息；进度通过白名单数值映射，不向前端注入引擎原始对象。演示不访问网络；真实拉取只发送固定 Docker/Podman compat `/images/create` 编码参数。
- **占用与健康**：实时占用仅由引擎 Size/SizeRw/UsageData 推导，未知项 flags 明示，不以 0 或宿主容量冒充；健康只读引擎状态，不增加可被滥用为 SSRF 的任意 URL 主动探测。demo 合成占用/健康在 UI 标注模拟。
- **Compose 安全子集**：YAML 最大128KB、唯一键、拒绝解析警告/歧义、使用 `yaml` 安全核心 schema，`toJS` 限别名；不使用 `eval`/JS 对象反序列化/`dangerouslySetInnerHTML`。顶层/服务/网络/卷字段白名单，`privileged`、host namespace、capabilities、设备、security_opt、构建、extends、宿主 bind、外部卷、driver_opts、非 bridge/local 驱动等直接拒绝。端口仅固定数字，名称/长度/必填/重复/环依赖/引用完整性全部校验；保留 `vantage.*` 标签防篡改归属。`command/entrypoint/healthcheck` 只在目标容器内运行，不经 Vantage 宿主 shell。Compose 仍等同管理员可运行容器镜像，必须信任镜像并最小权限。
- **权限与敏感信息（已由整改升级）**：默认 admin 拥有全部；operator 默认仅 `containers.managed.operate`，非托管容器权限、Compose 原始 YAML/部署、VyOS apply 需显式授权；viewer 默认无附加权限，仅个别低风险项可授予。Compose 定义只向 admin 或 `compose.yaml.read` 返回，配置 `VANTAGE_DATA_KEY` 后以 AES-256-GCM 加密落盘（历史明文可读并按首次保存升级）；未配置 key 时仍为明文兼容，旧明文页/WAL 残留需轮换密钥或重建库。审计不记录 env。示例占位密码必须修改，否则拒绝部署。商店密码 env 仍不回显、不写 SQLite。详见 [AUDIT-REMEDIATION.md](AUDIT-REMEDIATION.md)。
- **编排回滚与资源**：部署前预检端口/名称冲突；中途失败仅回滚本次新建容器/卷/网络，保留 failed 定义与安全 lastError；重新部署先校验新 YAML，无效不中断旧栈；下线默认保留命名卷，显式勾选才删除。固定 `vantage-stack-*` 命名并限制长度，避免误删其它卷；栈容器不计入商店已安装应用。默认保留网络/卷是数据保护设计，不把“下线”等同于清空持久化数据。
- **真实验收与边界**：除 demo/浏览器与49项 mock 外，2026-12-27在隔离 VyOS VM 的 rootful Podman 5.8.8 通过 SSH 加密隧道真实验证拉取、真实健康状态、Compose 部署/停止/启动/下线、占用与运行中容器安全删除。测试中发现并修复 Podman 运行中容器不能直接删除（现先 stop 再 remove）、兼容列表缺少 health（仅对 Vantage 托管运行容器补充 inspect）、实时端口名称映射导致 webUrl 为空。验收后测试 VM 已删除测试镜像/容器/卷/网络并停止临时 Podman API，恢复临时 DNS/默认路由；未访问生产。真实 VM 的 rootless bridge 因缺少 pasta 未通过，且 conmon 宿主端口转发超时，rootful Compose 真实证据不包含所有模板的公网端口可达性；生产前仍需按实际 rootless/rootful 网络与 SQLite 权限验收。

## 4. 残余风险与部署建议

1. **演示弱口令（已接受，仅 demo）**：按用户要求本机便捷登录为 `admin/admin`，另两账号仍为内置公开演示口令。它们可被 `/api/meta` 或登录页取得，且现在仍受全局限流；这**不是生产凭据**。demo 默认只监听回环，非回环远程模式必须显式开关并替换全部密码。live 模式完全忽略这些账号，仍要求至少 12 位管理员密码。
2. **限流可用性权衡**：单来源对管理员错密 5 次会锁该来源的新登录 15 分钟（共享 NAT 出口的所有用户受影响）；分布式来源累计 20 次可触发全局账号保护。已有管理员会话不被撤销，等待 15 分钟或重启服务可清空内存计数。对高可用生产入口，建议放在受信反向代理后按真实客户端限速、启用告警并保留带外恢复；本版限流键使用不可伪造 socket 对端（忽略 XFF），因此反代后用户会共享代理桶，需要代理层按真实客户端限流。如安全策略不接受硬锁定，可在部署层调整/移除账号全局门限并配合 MFA/网络 ACL（本版本未内置 MFA）。
3. **CSRF（整改后）**：带错误 `Origin` 仍被拒；所有非机器 Bearer 写请求（含 DELETE 和无 Origin）默认还必须带 `X-Vantage-Client: web`，前端 `api()`/下载统一携带。`CSRF_REQUIRE_HEADER=false` 仅为兼容旧脚本的显式降级，不建议生产关闭。机器 ingest 以独立 Bearer 认证并限流，不使用 Cookie。自定义头不是抗恶意脚本的 token，而是阻止跨站简单表单/DELETE 的纵深措施；高危生产环境仍建议逆代 TLS/HSTS、网络 ACL 与 MFA。
4. **遥测信任边界**：NetFlow v5 本身无认证，来源白名单只能降低误收/伪造，不能抵御能伪造源地址的链路攻击者；UDP 端口仍须由主机防火墙限制在管理/路由网段。HTTP ingest bearer 令牌一旦泄露可被重放灌入记录（有严格 schema、时间窗、每批 500 条上限，但无幂等去重）；请用 HTTPS、长随机令牌、最小权限采集器主机并定期轮换。
5. **浏览器缓存与样式**：CSP `script-src 'self'` 较严格，但 React 内联样式需要 `style-src 'unsafe-inline'`；未使用 nonce 或 hash 白名单。脚本侧仍只有 `script-src 'self'`。HTTP 回环测试 Cookie 无 `Secure`、无 HSTS 属预期，HTTPS 远程部署必须设 `COOKIE_SECURE=true` 并经可信代理。
6. **未覆盖范围**：本次动态攻击针对 demo mode，未对 live VyOS 连接器、真实 TLS 终止、SOC 告警系统或长期资源耗尽进行红队测试；live 的代码审查与真实设备功能验收是两项互补证据，不等同于对物理硬件的安全认证。
