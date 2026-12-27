# 安全审计整改与验收报告（2026-12-27）

来源：外部 Gemini 安全交接档 `vantage_security_handoff_report.md`。本轮对 **VULN-01 ～ VULN-12** 完成代码修复，并落地其中的多用户 + 细粒度容器授权设计。未连接生产服务器；真实动态验收只使用本机 demo、隔离 `172.27.47.200` VyOS 2026.11 测试 VM 与临时容器。

## 1. 修复总览

| 编号 | 级别 | 状态 | 修复与验证证据 |
| --- | --- | --- | --- |
| VULN-01 Cookie 跨端口 | P0 | 已修复并实测 | `createSession`/`destroySession` 统一 `Path=/api; HttpOnly; SameSite=Strict`（HTTPS 时 `Secure`），不设 Domain；`server/auth.ts`。真实 live 登录响应与 E2E `context.cookies('/api')` 均确认。`CONTAINER_PUBLIC_HOST` 返回 `/api/apps`，新 `containerUrls` 优先独立主机名；未配置时只回环调试回退并提示独立域名/HTTPS。 |
| VULN-02 容器默认 0.0.0.0 / Redis 示例弱密码 | P0 | 已修复并实测 | 商店安装 `bindIp` 严格 IPv4，默认 `CONTAINER_DEFAULT_BIND_IP=127.0.0.1`，拒绝组播/保留/广播，允许显式 `0.0.0.0`；UI 监听地址预设/自定义与 DNAT 风险提示。Compose 隐式短/长端口默认 `127.0.0.1`，显式通配有警告。3 个示例端口全部回环，Redis 示例 `REDIS_ARGS` 加 `--requirepass change-this-redis-password`；未改示例占位密码部署/重部署返回 `400 VALIDATION_ERROR`。真实 VM 部署隐式 `16379:6379` 后 Podman 返回 `127.0.0.1:16379`，nftables `NETAVARK-HOSTPORT-DNAT` 实际含 `ip daddr 127.0.0.1 tcp dport 16379`。 |
| VULN-03 SQLite 明文与权限 | P0 | 已修复并实测 | `openDatabase`/`secureDatabaseFiles` 在 POSIX 强制目录 `0700`、DB/WAL/SHM `0600`，发现过宽自动修复并告警；Windows 非 POSIX 跳过 chmod 并给出 icacls 指引。`VANTAGE_DATA_KEY` 支持 32 字节 hex/base64 或 ≥16 字符口令 scrypt 派生，Compose `composeYaml` 用 AES-256-GCM（随机 12 字节 IV、16 字节 tag、固定 AAD）输出 `enc:v1:<iv>:<tag>:<ciphertext>`；错/缺 key 或篡改拒绝，不静默明文回退。真实 live 新库 + key 部署含唯一测试秘密的栈，扫描 SQLite/WAL/SHM 原始字节无明文，KV 为 `enc:v1:`；Linux Node 容器执行同一编译代码实测目录 `700`、DB/WAL/SHM `600`。 |
| VULN-04 RBAC/敏感字段 | P1 | 已修复并实测 | 8 项权限、数据库 `user_permissions`、多用户管理 UI/API。默认 operator 仅 `containers.managed.operate`；非托管 read/logs/operate/admin、Compose YAML/deploy、VyOS changes.apply 由管理员逐项授予。托管/非托管操作与日志服务端按标签与权限决定并审计 403。非管理员命令行凭据脱敏、宿主挂载路径与 engine endpoint 隐藏；非管理员 Tailscale 隐藏 account/currentAddress。真实 live 创建 operator 仅得 managed.operate，默认 `/api/stacks` 的 `composeYaml=null` 且无秘密、down 403；同会话管理员授予 `compose.yaml.read` 后立即读到 YAML。 |
| VULN-05 配置脱敏遗漏 | P1 | 已修复 | `redact.ts` 跨行引号状态机将未闭合密钥续行替换 `<redacted-continuation>` 至闭合或下个合法 set；`private` 优先敏感；公钥豁免仅 `public-key` 与精确 SSH 公钥路径，非 SSH `public-keys ... key` 保守脱敏；补 `psk`、`*-hash`、各 scheme URI 内嵌密码。专项 9 项 + 旧安全用例通过。 |
| VULN-06 并发重复部署/安装 | P1 | 已修复 | 新 `AsyncMutex` FIFO、异常不毒化队列；`StacksService` deploy/redeploy/down/lifecycle 与 `AppCenterService` install/uninstall/removeContainer/appAction 串行化；失败 deploy 不再重复追加。30ms 延迟并发4路同名部署实测严格 1×201 + 3×409，仅1条持久记录；并发安装仅一个实例/端口赢家。 |
| VULN-07 防火墙托管标签伪造/单链 | P1 | 已修复 | `descriptionSchema` 拒绝 `[VP:sec:*]`/`[VP:client:*]`；toggle/delete 与 edit 统一对 `managedBy` 返回 `409 MANAGED_RULE`，安全中心成对解封助手仍可用；live/demo 活动封禁只计托管且 action=drop，缺 forward/input 对时标 `degraded` 和 warning。 |
| VULN-08 恢复误记成功/阻塞启动 | P1 | 已修复 | 回滚核对异常现设失败 note（带带外检查提示）并写 `change.reverted` result=failure。live `initialize()` 先占变更互斥锁再后台恢复，及时返回使 HTTP 登录/健康可用，恢复期间新 stage/apply 被锁定串行等待；提供 `whenIdle()`，应用 close 等待后再关 DB。故障注入 live/demo 均验证。 |
| VULN-09 占位凭据/遥测限流/审计清理 | P2 | 已修复 | 启动拒绝 `INGEST_TOKEN`、`VYOS_API_KEY`、`DASHBOARD_ADMIN_PASSWORD` 的公开占位串；INGEST_TOKEN ≥24 字符。HTTP ingest 每秒入库行配额默认2000；认证失败有界限流+`ingest.auth.failure`；CSV 导出每账号每分钟5次并 `flows.export.throttled` 审计；`audit_log` 默认180天/200000行可配置清理，不影响 flows/changes。 |
| VULN-10 WoL 组播/保留段 | P2 | 已修复 | `validateDirectedBroadcast` 用整数判定，允许 limited broadcast 与合法定向 `.255`，拒绝 224/4、240/4、127/8、0/8、169.254/16 和非广播地址；8项专项测试含服务层。 |
| VULN-11 纵深加固 | P2 | 已修复 | 前端两条 fetch 路径强制 `X-Vantage-Client: web`；服务端非 Bearer 写请求（包括 DELETE、无 Origin）默认要求该头，`CSRF_REQUIRE_HEADER=false` 仅显式降回 Origin 模式。限流键使用 socket peer 而非可伪造 XFF，旧“轮换 XFF 绕过”断言已修为仍被限流。诊断 ping/tracert 与 tailscale 使用固定绝对可执行路径/候选，无 PATH 回退（非标准 tailscale 安装请给绝对 TAILSCALE_BIN）。`npm run build` 不再生成 esbuild source map；需要时 `npm run build:debug`。 |
| VULN-12 回滚指纹空节点 | P2 | 已修复 | `CONFIG_CONTAINERS` 补入 group、address-group、network-group、port-group、mac-group、peer；末对象删除后遗留空节点不再造成软回滚指纹失配，非空对象仍影响指纹；新增专项测试。 |

## 2. 多用户与权限模型

- 权限权威定义：`shared/permissions.ts`。管理员隐式全部权限；operator 默认 `containers.managed.operate`；viewer 默认无附加权限。
- 可授予项：`containers.managed.operate`（可给 operator/viewer）、`containers.unmanaged.read`（可给 operator/viewer）、`containers.unmanaged.logs`/`operate`/`admin`（operator）、`compose.yaml.read`/`compose.deploy`、`changes.apply`（operator）。管理员在 UI 可取消 operator 默认项，实现完全逐项授权。
- 每次请求 `resolveSession` JOIN enabled 用户并重新读取授权表，所以授权/撤销/降权无需重登立即生效；停用、重置密码、改角色主动删除该用户会话。密码至少12字符，scrypt 加盐哈希，不在响应或审计。
- 管理员 API：`GET/POST /api/admin/users`、`PUT /api/admin/users/:id/permissions`、`POST /api/admin/users/:id/reset-password`、`PUT /api/admin/users/:id/status`。审计 `user.created/permissions.updated/role.updated/password.reset/enabled/disabled`。禁止停用/降权自身及最后一个启用管理员。
- live 引导管理员由环境变量首次创建/修复；正常 live 重启保留 UI 用户与会话，环境密码变更仅更新该引导账号并撤销其会话；demo→live 迁移清空旧演示用户/会话。demo 正常重启仍重置内置演示账号为演示角色/密码，自定义用户保留。
- `/admin/users` 是第16个页面；非管理员不可见导航，直接访问显示403。

## 3. 容器、Compose 与 Tailscale 视图边界

- `GET /api/containers`：管理员原始；其他角色始终脱敏命令中的密码/token/secret/key 参数、`-e` 环境赋值、URI 凭据、卷 mountpoint 和 engine endpoint，默认只返回带 `vantage.managed=true` 或 `vantage.compose=true` 的托管容器；仅显式 `containers.unmanaged.read` 才可见非托管项。
- 容器日志/生命周期按目标标签判定权限；未知目标在无适用权限时同样403，不泄漏存在性。删除原始托管容器仍仅管理员；委托 `containers.unmanaged.admin` 可删非托管容器/管理镜像网络卷。
- Compose 原始 YAML 仅管理员或 `compose.yaml.read`；默认 operator 得到 `composeYaml:null` 且 UI 不展示编辑原文；生命周期 `managed.operate`，部署/重部署/下线 `compose.deploy`。
- 新安装应用/Compose 隐式端口回环；独立访问主机名 `CONTAINER_PUBLIC_HOST` 优先于当前 window hostname。界面明确建议为控制台与各应用分配独立 HTTPS 域名，不能把 Path 收窄当成跨端口隔离的唯一措施。
- `/api/tailscale` 非管理员 account/currentAddress 清空；UI 用“未提供或已脱敏”显示。

## 4. 自动化与真实环境验收

- `npm run typecheck`：前后端通过。
- `npm test`：**142/142 通过**，新增 5 个审计专项文件共51项：`audit-auth-permissions` 10、`audit-redaction` 9、`audit-firewall-state` 9、`audit-compose-hardening` 15、`audit-hardening` 8。
- `npm run build`：通过；生产 `dist`/`dist-server` 不含 `.map`，旧 map 已清理。
- `npm run test:e2e`：**16/16 通过，0 console/page/HTTP errors**，包括 Cookie Path、默认/通配绑定地址 UI、用户管理 UI 创建最小权限 viewer、其即时可操作托管容器、403 用户管理页、默认 viewer 仍只读、390px 全部测试路由无横向溢出。
- 真实 rootful Podman 5.8.8（隔离 VyOS VM，经 SSH 隧道）：加密落盘、隐式端口实际回环 + nftables `daddr 127.0.0.1`、真实 Redis HEALTHCHECK healthy、占位密码拦截、live 多用户默认最小权限与授予即时生效、真实栈下线删除运行容器/卷。测试后 VM 容器/镜像/卷为0，临时 Podman API、SSH 隧道、scratch 数据和随机测试密钥已清除，DNS/默认路由恢复。
- Linux 文件权限在 VM 的临时 Node 22 Alpine 容器中执行打包后的真实 `secureDatabaseFiles` 验证：`{"platform":"linux","dir":"700","db":"600","wal":"600","shm":"600"}`，镜像随后删除。

## 5. 残余风险与未纳入本轮范围

1. **旧明文残留**：启用 `VANTAGE_DATA_KEY` 只保证新保存/升级后的 Compose 定义加密；此前已写入的明文页、WAL、备份或文件系统快照不会自动擦除。曾存真实密钥应轮换或重建数据库；密钥须独立妥善备份，丢失不可恢复。
2. **Windows NTFS 局部限制**：本机 `data/` 及文件、`.lab-vyos/` 顶层凭据/交接档 ACL 已收紧为 Tango/SYSTEM/Administrators。旧 `.lab-vyos/data/` SQLite 文件由 `BUILTIN\\Administrators` 拥有且继承旧 ACL，当前非提权会话无法修改其 DACL；需在管理员 PowerShell 执行：
   ```powershell
   takeown /F .lab-vyos\data /A /R
   icacls .lab-vyos\data /inheritance:r /grant:r "TANGO-DESKTOP\Tango:(OI)(CI)F" "NT AUTHORITY\SYSTEM:(OI)(CI)F" "BUILTIN\Administrators:(OI)(CI)F" /T /C
   ```
   该目录仅本地 lab 数据，不含生产文件。生产 Linux 应依赖代码的0600/0700并让服务账号独占目录。
3. **代理后限流**：为避免伪造 XFF，限流按 socket 对端；在反向代理后所有用户共享代理桶。应在可信反代做每真实客户端限流并限制 Vantage 只接受该代理连接，再显式 `TRUST_PROXY=true`。
4. **Podman/环境边界**：真实验收是 rootful Podman，精简 VM rootless bridge 缺 `pasta/slirp4netns`；未对所有模板/宿主机做逐一 live 安装，也未做压测。File Browser 上游已归档，保留带风险提示不推荐生产。
5. **路线图未全部实现**：TOTP/OIDC/SSO、独立 Secrets 占位引用、镜像 digest 供应链治理、Caddy/Nginx 自动 TLS 模板、实时 CPU/内存/op-mode 指标等属于审计档中长期方向，未声称已完成。本轮已完成可落地的 VULN-01～12 与多用户授权第一阶段。
