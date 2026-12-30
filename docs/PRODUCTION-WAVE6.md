# 第六波：现有 PPPoE 会话的受控窄写入

日期：2026-12-30。范围：这是多拨写入的第一个安全切片，不是完整多拨编排；没有部署或写入生产，也没有在真实 lab 执行 PPPoE 配置变更。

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
- **未做真实设备应用验收**：隔离 lab 当前没有已配置的 PPPoE 会话；为了不通过旁路制造业务配置或触发拨号，本次没有在 lab 执行 `pppoe.session.edit` 的 apply/confirm。新 API/guardd 二进制已构建但未为此切片重新部署 lab。真实会话的启用/禁用、MTU 生效及 guard 自动回滚仍需在受控维护窗口验证后再扩大写入范围。

## 6. 剩余范围

Vault 引用凭据的新建/安全替换/删除、源接口与路由参数、按需拨号/自动重拨、多线权重/主备/分流、IPv6 防火墙写入、Web 备份自动调度与恢复演练、rootless Podman 生产适配仍未实现。下一步应先为可丢弃的隔离 PPPoE 会话做真实暂存/回滚演练，再设计凭据只在 apply 时解析且不进入变更库/日志的 Vault 链路。
