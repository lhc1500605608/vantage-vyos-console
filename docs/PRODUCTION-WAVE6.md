# 第六波：现有 PPPoE 会话的受控窄写入

日期：2026-12-30。范围：这是多拨写入的第一个安全切片，不是完整多拨编排；没有部署或写入生产。已在隔离 lab 用可丢弃的默认禁用测试会话验证真实暂存、应用、确认、超时自动回滚以及受控启用后禁用回原状态，详见第5节。

## 1. 已开放的写入范围

仅支持修改 **运行配置中已存在的** `interfaces pppoe <pppoe数字>` 会话的三个标量叶子：

| 字段 | 约束 | 对应 VyOS 操作 | 风险 |
| --- | --- | --- | --- |
| `description` | 最多 60 字符、单行、可空；空字符串清除配置 | `set/delete interfaces pppoe <name> description` | 仅说明变更 low |
| `mtu` | 整数 576–9000；`null` 恢复 VyOS 默认 | `set/delete interfaces pppoe <name> mtu` | medium |
| `enabled` | 布尔值；禁用写位值标记，启用删除标记 | `set/delete interfaces pppoe <name> disable` | high |

原因：说明、MTU、`disable` 对当前 rolling 新旧语法均为通用会话元数据/生命周期叶子；本次不触碰可能随方言变化的认证、默认路由、拨号、IPv6 或地址子树。

**明确不开放**：新建会话、删除会话、用户名/密码或任何密钥、源接口、默认路由、distance、on-demand/idle/holdoff、IPv6、地址、拨号/断开、负载均衡或分流策略。

## 2. 变更中心与 API 契约

新变更类型 `pppoe.session.edit`，载荷仅四个字段：

```json
{
  "type": "pppoe.session.edit",
  "payload": {"name": "pppoe0", "description": "办公主出口", "enabled": false, "mtu": 1400}
}
```

- 后端 `decodeStrict`/必需字段校验拒绝 `password`、`username`、`authentication`、`sourceInterface`、`defaultRoute`、`ipv6Enabled` 等任何额外字段，错误不回显伪造值。
- `name` 必须是已有会话；未知会话返回 404 `NOT_FOUND`；不存在 add/delete 动作，伪造 `pppoe.session.add/delete` 返回 400 `UNSUPPORTED_CHANGE`。
- 无改动返回 409 `NO_CHANGE`；`MTU 575/9001`、非法描述、非法名称返回 400 `VALIDATION_ERROR`。
- 暂存 action 只包含 `Session`/`Previous` 的 `name/description/enabled/mtu`。`Previous` 来自只读运行配置解析，认证自始至终不进入载荷、差异或审计文本。命令与 diff 只针对实际变化的叶子生成，不会删除重建整条会话。
- 复用既有通用流程：`POST /api/changes` 暂存 → 查看差异 → `apply` → guardd 原生快照/`commit-confirm`/确认或超时回滚。没有旁路写入端点；RBAC/MFA/审计沿用现有变更中心。UI 仅对 admin/operator（`canWrite`）且 `sessionSettings=true` 的实时后端显示编辑入口，viewer 无按钮。
- `GET /api/wan` 能力拆分：实时返回 `write=true, sessionSettings=true, sessionCreate=false, sessionDelete=false, credentials=false, loadBalancing=false`，`reason` 明确有限范围；demo 全部 false 且继续不模拟会话/写入。旧后端缺 `sessionSettings` 时前端自动隐藏编辑，兼容读取旧响应。
- `write=true` 在本版本仅表示至少存在一个受控写入切片，具体边界以分项布尔和 `reason` 为准。

## 3. guardd 纵深层防御

`go/internal/vyos/validate.go` 为 `interfaces pppoe` 独立白名单，不落入通用接口说明规则：

- 只允许路径长度 4、接口名 `pppoe` + 1–4 位数字、叶子 `description|mtu|disable`。
- `disable` 的 set 必须是无值 flag；带值拒绝。delete 仅允许用于启用或清除其他标量。
- `description` 的 set 必须非空、≤60 Unicode 字符且无控制字符；delete 可用。
- `mtu` 的 set 必须为规范十进制数字（拒绝 `+1492`、尾随文本、负数），解析为 576–9000；delete 可用。
- `authentication`/`password`/`username`/`source-interface`/`default-route-*`/`address`/`ipv6` 等全部不在白名单；整条 `pppoe` 子树、非法接口名、额外路径 token 均拒绝。
- 原有 ethernet/wireguard/static route 等允许面保持可用；生成的三个操作（说明、MTU、启用）通过 guard 校验器。命令生成端同样再次校验名称/一致性/非空操作，拒绝伪造的跨接口、改名或空动作。

## 4. 前端编辑体验

WAN 页现有会话卡片新增“编辑”（仅实时 + `sessionSettings` + 可写角色）。弹窗只包含：

- 只读会话接口名；
- 可选说明（60 字符）；
- 可选 MTU（576–9000，留空恢复默认）；
- 启用开关；
- 写入影响警告：启停/MTU 可能重建接口并影响默认出口，暂存不等于生效，必须应用并由 guardd 确认，超时回滚；
- 明确提示认证、源接口、默认路由、拨号模式、IPv6、地址和负载均衡原样保留；
- 无用户名/密码输入框，前端载荷精确四个字段；客户端先阻止超范围 MTU 与无改动提交，服务端错误在弹窗内清晰显示。

WAN 页页头与路线说明同步改为“态势只读 · 变更受控”：已支持列明确只列窄写入，完整多拨编排/Vault 凭据/负载均衡写入仍标未开放。长页头说明在移动端允许换行，修复浏览器检查发现的 390px 页面横向溢出。

## 5. 验证

- Go 单测覆盖：完整三字段编辑的精确操作/diff/风险等级；仅说明、清空说明/MTU、启用备用、禁用主用；400/404/409、边界值 576/9000、伪造凭据/未知字段不泄漏；原始 action 伪造；Live `PrepareChange` 从含秘密的生产形态配置映射但不泄漏凭据，生成操作通过真实 guard 校验；guard 白名单正反例及相邻 ethernet 写入不回归。
- 全量 Go 测试、`go vet`、`gofmt` 通过；`npm run typecheck`、`npm run build` 与静态 Go 二进制构建通过。
- 临时浏览器契约检查通过：管理员可见编辑、客户端范围/无改动拦截、精确脱敏暂存 payload、服务端拒绝显示、viewer 隐藏、旧后端隐藏、桌面与 390px 移动端无横向溢出；桌面/移动截图复核。该检查模拟 `/api/changes` 响应，未提交临时脚本或截图。
- 原生 Go Playwright E2E **18/18、0 错误**。
- **真实隔离 lab 已做受控应用/确认/自动回滚及启用→禁用回原状态的验收**，见 5.1/5.2。测试会话没有可用 PPPoE 对端，未验证成功拨号、默认出口切换或在线业务流量影响；仍不应在未验证的 PPPoE 环境直接启用/禁用承载业务的线路。

## 5.1 隔离 lab 真实应用证据（2026-12-30）

对象仅为隔离 Hyper-V lab `vyos`，没有连接或修改生产。部署本次构建的静态 Linux API/guardd/ctl 并重启，二者 active；旧二进制只做临时回滚副本，验收后删除。

1. **一次性夹具**：lab 原先没有任何 `interfaces pppoe` 配置。通过 lab 本机 VyOS API 仅在 running config 创建默认带 `disable` 的 `pppoe9`，`source-interface=eth0`、`mtu=1492`、说明标识为 disposable，并带一次性随机测试认证值；该会话未启用、未拨号，未直接保存到启动配置。脚本仅输出脱敏字段/布尔值，不打印或记录认证值。
2. **真实 API 观测**：管理员登录成功；`GET /api/wan` 返回 `write=true, sessionSettings=true, sessionCreate/sessionDelete/credentials/loadBalancing=false`，观测到 `pppoe9` disabled、MTU1492、来源 eth0、有用户名/密码但 `authRedacted=true`，响应对配置凭据扫描无泄漏。
3. **真实暂存/应用/确认**：通过 `POST /api/changes` 提交 `pppoe.session.edit`，只改说明为受控验收标识、MTU `1492→1450`，保持 `enabled=false`。暂存返回 HTTP201、risk=`medium`、operationsCount=2，diff 仅两条 `set ... description` 与 `set ... mtu 1450`，并标明认证不变。`apply` 返回 `pending_confirm`；在时限内 `confirm` 返回 HTTP200，记录转为 `applied`、`confirmedAt` 非空、warnings=[]。
4. **真实配置核对**：lab running config 的实际 `pppoe9` 说明和 MTU1450 已更新；`disable`、`authentication` 两节点、`source-interface eth0` 均仍在。再次请求 `/api/wan` 观测到新说明、MTU1450、`enabled=false`、`health=disabled`、来源 eth0、用户名/密码仍为已配置布尔且 `authRedacted=true`；再次扫描响应未出现凭据。
5. **真实自动回滚**：随后暂存并应用第二个低风险探针（仅把说明改为 “rollback probe must disappear”，保持禁用、MTU1450），故意不调用 confirm。API 变更历史最终显示该记录 `status=reverted`、`confirmedAt=null`、`resolvedAt` 比 confirm deadline 晚约64ms，`note="超过确认时限，已自动回滚到应用前配置"`。运行配置说明回到已确认的受控验收标识、MTU1450，`disable`、认证存在布尔与源接口保持正常；首次已确认记录保持 `applied`。
6. **清理**：通过 lab 本机 API 删除可丢弃的 `pppoe9` 整段并保存配置；核对 running config 中 `set interfaces pppoe` 行数为0、启动配置中 `pppoe9` 行数为0，guardd/API 仍 active。远端临时脚本、旧二进制回滚目录和本地临时脚本/日志均已删除。lab 的变更历史保留两条验收记录（仅元数据、无凭据），用于审计。

该真实验收覆盖说明/MTU 变更的生成、guardd 新白名单、真实 VyOS 2026.11 命令接受、确认持久化和超时回滚；这一阶段的测试会话保持禁用。随后另做了受控启用→禁用回原状态的真实验收，见 5.2；仍未验证成功拨号、默认出口切换或在线业务流量影响。下一阶段开放完整拨号参数前仍需专属维护窗口与线路回退预案。

## 5.2 隔离 lab 受控启用与禁用回滚状态验收（2026-12-30）

目的：验证 `enabled` 的高风险操作真正只切换 `disable` 标记，认证与其它字段不变，并且能够通过同一受控 API 恢复禁用；不是拨号或线路切换测试。

1. 在 5.1 清理后的空 PPPoE 状态重新创建同一一次性禁用 `pppoe9`（running config only，未保存），确认 `/api/wan` 为 `enabled=false, health=disabled, mtu=1492, defaultEgress=false, authRedacted=true`，guardd/API active。
2. 通过 `pppoe.session.edit` 提交保持说明/MTU、仅 `enabled=false→true` 的载荷。暂存 risk=`high`、operationsCount=1，diff 仅 `- delete interfaces pppoe pppoe9 disable`；真实 `apply` 进入 `pending_confirm`，`confirm` 返回 warnings=[]、终态 `applied`。
3. 真实 running config 中 `disable` 已移除，说明/MTU1492/source eth0/认证两个节点存在布尔值均保持；再次请求 `/api/wan` 得 `enabled=true`、`defaultEgress=false`，`hasUsername/hasPasswordConfigured=true`、`authRedacted=true`、来源 eth0。此时 `health=unknown`（无可用 PPPoE 对端/新接口运行态尚未完成采集，不声称已连接或拨号成功）。未观察到测试会话成为默认出口。
4. 随即通过同一 API 提交仅 `enabled=true→false` 的载荷：risk=`high`、operationsCount=1，diff 仅 `+ set interfaces pppoe pppoe9 disable`；`apply`→`confirm` 成功、终态 `applied`、warnings=[]。真实配置重新带 `disable`，API `/api/wan` 回到 `enabled=false, health=disabled, defaultEgress=false`，认证布尔与源接口/MTU/说明仍保持。
5. 再次通过 lab 本机 API 删除整段 `pppoe9` 并保存配置。核对 running config 中 `set interfaces pppoe` 行数为0、启动配置 `pppoe9` 行数为0，API/guardd 仍 active；临时脚本和回滚副本已清除。

结论：在无 PPPoE 服务端的隔离 VM 上，真实 guardd 白名单接受 `delete/set ... disable`，API/guardd 完成高风险 lifecycle 的暂存、确认、反向恢复与清理，认证节点未被改写。**没有验证成功完成 PPPoE 拨号、获取地址、默认出口切换、主备回切、在线流量中断或高可用恢复**；这些是后续多拨策略与专属维护窗口测试的范围。

## 6. 剩余范围

Vault 引用凭据的新建/安全替换/删除、源接口与路由参数、按需拨号/自动重拨、多线权重/主备/分流、IPv6 防火墙写入、Web 备份自动调度与恢复演练、rootless Podman 生产适配仍未实现。下一步应先为可丢弃的隔离 PPPoE 会话做真实暂存/回滚演练，再设计凭据只在 apply 时解析且不进入变更库/日志的 Vault 链路。
