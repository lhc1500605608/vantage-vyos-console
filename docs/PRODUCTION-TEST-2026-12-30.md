# 生产环境最小化测试报告（2026-12-30）

## 0. 授权、范围与结论

用户明确授权：“上生产环境做最小化测试，评估实际情况，生产环境双拨移动线可以给你调整，保持联通线不动就行”。

- 生产 VyOS 2026.11；只对 **`pppoe0` = `WAN1-Mobile`（源 `eth0`）** 做写入试验。
- **`pppoe1` = `WAN1-Unicom`（源 `eth3`）全程禁止写入**；用完整配置子树哈希、认证子树哈希、连接状态逐阶段核对未变化。
- 未停止/改动既有 nginx、Podman 容器或其它业务；未操作 nginx 443、现有 VyOS HTTPS API key 配置、防火墙、NAT、路由配置。
- 部署了最新 Vantage（修复后提交 `927a12d` + 本次生产发现的热修复），API 仅监听管理 LAN `10.233.0.1:80`。
- 最终两线均为原始描述、MTU/MRU 1492、enabled=true、健康 connected；移动配置整段哈希恢复到初始基线，联通整段与认证哈希不变。

## 1. 访问方式与安全说明

- 控制台：`http://10.233.0.1/`（仅 br0 管理地址监听，不是 0.0.0.0）。
- 管理员用户名：`admin`。密码为部署时随机生成、只写生产 root 可读的 `/config/vantage/env/api.env`（root:vantage-api 0640），本报告与聊天不记录该口令。请在能 SSH 登录生产的管理员终端执行以下命令取得：
  `sudo grep '^DASHBOARD_ADMIN_PASSWORD=' /config/vantage/env/api.env | cut -d= -f2-`
- **建议首次登录后立即通过“账户安全”修改密码并启用 MFA/TOTP**。当前是 HTTP LAN 管理，COOKIE_SECURE=false；不要将此 80 端口映射到 WAN。
- **安全提醒**：只读审计的早期命令意外把现有 VyOS HTTPS API key 回显在本次会话工具输出中，未写入文档/仓库/外部服务。建议在本轮测试完成后轮换该 key，并同步更新既有 `vyos-client` 容器与 Vantage 的 root/受控 env。Vantage 部署本身复用了现有 key，没有新增 VyOS API key 节点。

## 2. 生产部署内容

- 新建 `/config/vantage/{bin,systemd,web,plugins,data,env,guardd}` 与系统账户 `vantage-api`；无 `/opt/vantage`。
- 安装当前构建的静态 `vantage-api`、`vantage-guardd`、`vantage-ctl`；Vite 静态资源来自最新构建。
- API unit 关键项：`User/Group=vantage-api`、`EnvironmentFile=/config/vantage/env/api.env`、`GOMEMLIMIT=32MiB`、`GOGC=50`、`MemoryMax=96M`、`CAP_NET_BIND_SERVICE`、`ReadWritePaths=/config/vantage/data`。生产发现 `/config` 是 `2775 root:vyattacfg`，低权限 API 需要遍历管理配置目录，故在生产 unit 增加 `SupplementaryGroups=vyattacfg`；同时修正 web/env/data 组所有权（web递归 root:vantage-api 0750/0640，env 0750，data vantage-api:vantage-api 0700）。
- guardd unit 使用仓库模板：root、`Type=notify`、`WatchdogSec=15`、`MemoryMax=128M`；生产 `/config/vantage/env/guardd.env`（0600 root:root）：interface=`br0`、management IP=`10.233.0.1`、ports=`22,80`、confirm=2分钟、probation=40s。未配置备份口令，因此 Web 备份默认禁用；未启用容器管理/Podman rootful socket。
- **最小化边界**：没有修改原 `/config/scripts/vyos-postconfig-bootup.script`，unit 仅安装并 enable/start 于当前系统；因此重启/镜像升级后的自动恢复尚未验证，不应把当前安装当作完整永久部署。nginx、既有两个 Podman 容器保持原状。
- API/guardd 最终状态 active；稳态 RSS 约 API 24–37MB、guardd 13–21MB（随采集波动，总计仍约 40–55MB）。`/etc/vantage` 不存在，实际 env 位于 `/config/vantage/env`。

## 3. 生产只读验收结果

- 真实 API `/api/wan`：mode=`live`、runtimeAvailable=true、version=`2026.11`、era=`calendar_2026_11_plus`、expectedDialect=`rolling`、configDialect=`rolling`、dialectConflict=false、负载均衡配置未观测（`loadBalancingObserved=false`）。
- 两会话：`pppoe0` WAN1-Mobile/eth0/distance200、`pppoe1` WAN1-Unicom/eth3/distance10；两者 enabled、connected、carrier=true，均配置 IPv6 autoconf，认证均“已配置”但仅返回 `authRedacted=true` 布尔，不返回用户名/密码。
- 运行时观察：每条线至少 IPv4+IPv6 运行地址（脚本按族计数，不在报告记录公网地址）；错误/丢包计数均为0；移动线流量远低于联通线，符合其备份/辅助角色。
- 内核默认路由：IPv4 仅 `pppoe1`（联通，metric20）；IPv6 同时存在 `pppoe1` 与 `pppoe0` 默认（均为 RA metric1024）。因此移动线当前是 IPv6 多默认出口之一、IPv4 非默认。
- 浏览器真实生产烟测：登录页正常、无 demo 账号入口；登录后 overview 实时模式；WAN 页显示两条 connected、两张编辑按钮（管理员且 `sessionSettings=true`）；版本卡显示 2026.11/日历版本/预期 rolling/配置 rolling/无冲突；页面无横向溢出。容器功能未启用，因此侧栏显示 17 项而不是 demo 全功能 20 项。
- guardd 只读 feed 可读，初始 observedState=IDLE、active=false；告警 webhook 未配置（enabled=false）。

## 4. 移动线生产写入测试

### 4.1 说明字段（low，已完成并恢复）

- 仅 `pppoe0`：`description` 从 `WAN1-Mobile` → `WAN1-Mobile [Vantage controlled test]`。
- 暂存记录 risk=low、operationsCount=1、diff 仅 `set interfaces pppoe pppoe0 description ...`；guardd `apply`→`pending_confirm`，`confirm` 返回 applied、warnings=[]。
- 修改期间：mobile 仍 connected、carrier1、错误/丢包0，收发字节持续增加；移动认证子树哈希与源接口/MTU 保持；联通整段及认证哈希未变；IPv4/IPv6 默认路由设备集合未变。
- 再经同一受控 API 将说明恢复 `WAN1-Mobile` 并确认：移动完整配置子树哈希与初始完全一致，联通完整/认证哈希一致，两条均 connected，路由集合恢复一致。
- 证据：说明修改与恢复两次 Vantage 变更记录均成功；异常 MTU 记录及直接 guardd 失败负测见 4.2/4.3。所有生产写入尝试仅涉及 pppoe0。

### 4.2 MTU 尝试（medium）与发现的严重缺陷

- 尝试仅将 `pppoe0 mtu` 1492→1480（保持说明/启用/MRU 不变）。暂存 risk=medium、operationsCount=1，diff 仅 `set ... mtu 1480`；旧 guardd `apply` 返回 pending_confirm，旧 API 随后 `confirm` 返回 applied、warnings=[]。
- 但读取实际配置发现 MTU 仍为1492，接口持续 connected 未重载。VyOS `vyos-configd` 日志明确：`PPPoE MRU needs to be lower then MTU!`、`Sending reply: ERROR_COMMIT`。该会话显式配置 `mru=1492`，MTU1480 低于 MRU，被 commit 脚本拒绝。
- **旧 guardd 缺陷**：VyOS CLI helper 将 commit 脚本失败掩盖为成功退出；旧 guardd 只根据命令返回码，不比较提交前后指纹，于是错误进入 PROBATION 并允许 confirm。幸运的是配置实际未改变，因此没有破坏生产，但“确认成功”是假的，且可能误导操作者。
- 该记录在 API 历史中仍为 `chg-8786c8f8-93cf-48d7-80bd-2954aa21a410`、旧状态 applied；为保留审计真实性未擅自改库。它应被视为**无效/未生效的失败尝试**，不能作为 MTU 修改成功证据。生产配置随后核对仍为原始值；自动恢复路径发现配置已是1492，无需另行恢复。
- **1480 断流的机制追查**：只读检查生产实际 `/usr/libexec/vyos/conf_mode/interfaces_pppoe.py`、`/usr/share/vyos/templates/pppoe/peer.j2` 与日志：模板把 `mtu`/`mru` 写入 pppd peer 配置；verify 明确要求 `mru <= mtu`，否则报该 ERROR_COMMIT。更关键的是，get_config 的 `shutdown_required` 关键选项列表只含 access-concentrator/connect-on-demand/service-name/source-interface/vrf/no-default-route/authentication/host-uniq/dhcpv6-options/ipv6，**不包含 mtu/mru**。因此正在运行的会话不会因 MTU/MRU 变更重启 pppd；apply 走 `PPPoEIf.update()` 在线更新内核接口。若旧配置/手工同时改低并提交成功，运行中的 pppd 与内核接口可能出现发送上限/接收协商不一致，大包被丢弃；生产配置中也没有 TCP MSS clamp/scrub 规则可兜底，TCP 大包可能持续卡死，表现就是严重断流。该机制与用户反馈一致，但为避免再次影响生产未主动复现 1480；历史 journal 仅保留 12/25 起日志，未找到过去 1480 成功提交的直接记录，故不把历史事件说成已实测重放。

### 4.3 已实施并验证的热修复

1. **guardd 提交后置条件**（`go/internal/guard/engine.go`）：apply 命令返回后必须重新采集运行配置指纹。若采集失败或 post fingerprint == pre fingerprint，不进入 APPLIED/PROBATION，改走失败处理；配置未变时返回 `APPLY_FAILED` 并持久化非活动的 `ROLLED_BACK`，API 不会提供确认。若部分变更指纹不同，仍按既有 APPLY_UNCERTAIN/PROBATION 监护回滚。
2. **preflight MRU 约束**：只读 WAN 模型增加 MRU；变更准备上下文读取显式 MRU（只读，不进入 action JSON，也不被修改）。当目标 MTU < 已配置显式 MRU 时返回 400 `VALIDATION_ERROR`，提示“PPPoE MTU 1480 不能小于会话已配置的 MRU 1492…”。WAN UI 显示 MTU/MRU，并在编辑提示中说明该约束。
2a. **进一步禁止在线改 MTU**：根据上述 pppd 不重启机制，preflight 还要求：若会话当前 enabled 且目标仍 enabled，只要 MTU 发生变化（升高或降低）就返回 400，明确说明在线修改危险。只有禁用会话（或同一原子变更同时将 enabled 设为 false）才可改 MTU；若最终启用来自原禁用，安全因为 pppd 尚在停止状态，之后启动会读取新 peer 配置。UI 对 enabled 会话的 MTU 输入禁用并提示当前 MRU 只读；关闭启用开关后可编辑；重新打开但 MTU 已改时客户端也会阻止提交。该限制的 API/UI 热更新已部署生产，API SHA-256=`8479490c…684aef`、guardd SHA-256=`b3cbbec0…e45394`。
3. 新构建已热更新生产并重启 guardd/API，nginx 与容器未动。生产复测：
   - API 暂存 mtu1480（enabled=true）被 400 以 MRU1492 约束拒绝；mtu1500（同样 enabled=true）被 400 以“不支持在线改 MTU”拒绝。两次均无暂存/历史新增，移动与联通仍 connected、原始 MTU/MRU1492；生产 UI 实测启用会话 MTU 输入禁用、关闭启用开关后解锁、重新启用后客户端拒绝改动，未提交任何编辑；
   - 绕过应用层直接向 guardd API socket 提交 mtu1479（root 所有但仅据 API uid 授权），新 guardd 真实返回 `ok=false, code=APPLY_FAILED, state=ROLLED_BACK, error="VyOS did not apply the change: no effective configuration change after commit-confirm; VyOS may have rejected the commit"`；
   - 负测前后移动完整配置哈希与联通完整配置哈希均不变；两条线仍 connected；mobile MTU/MRU=[1492,1492]；
   - 日志确认新失败路径没有 applied/PROBATION/COMMITTED；guardd 服务仍 active，但该交易为非活动 `ROLLED_BACK`。
4. 新增 Go 回归：guard engine 模拟 backend 返回 nil 但指纹不变，断言 APPLY_FAILED/ROLLED_BACK/非活动且 WAL 持久化；changes/router 测试覆盖显式 MRU 拒绝低于值、允许高于 MRU 的预检、MRU 不进入 action payload、WAN JSON 正确输出 MRU 且不泄漏凭据。全量 Go 测试/vet/gofmt、typecheck/build 通过。

## 5. 当前建议与后续

- 生产可立即以 `http://10.233.0.1/` 试用 admin 登录；先改初始密码、启 MFA。
- 当前移动线可安全演示/使用的是说明字段与受约束的启停；生产该会话启用中且显式 MRU1492，因此**当前窄写入禁止在线修改 MTU（升高或降低都不允许）**。若确实需要调整 MTU/MRU，应先在维护窗口禁用线路，再以成对校验并确保 pppd 彻底重启/重新协商的方式实施和回滚；不应仅降低 MTU 在线提交。
- 当前窄写入不支持新建/删除会话、凭据、源接口、默认路由/按需拨号、负载均衡/分流或 IPv6 规则写入；不能宣称完整多拨平台已投产。
- 未在真实生产执行 enabled 切换（避免主动断开移动线）；已在隔离 lab 完成该闭环验证。移动线成功拨号/流量切换未测。
- 本次没有修改 VyOS boot hook，重启持久性未验证；若保留服务，下一步需确认最小持久化方案并重新评估 guardd 的硬件 watchdog、备份口令与通知 webhook。
