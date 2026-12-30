# Vault 凭据引用的 PPPoE 新建后端（进行中）

日期：2026-12-30。范围：F1 的第一阶段后端，仅新增已禁用 PPPoE 会话；不包含 UI、删除、凭据替换或完整分流参数。**未部署生产**，也未执行真实 VyOS apply；当前生产仍运行已验证的窄写入版本。

## API 动作

`POST /api/changes` 支持：

```json
{
  "type": "pppoe.session.create",
  "payload": {
    "name": "pppoe2",
    "description": "备用移动线",
    "sourceInterface": "eth0",
    "usernameSecret": "mobile_username",
    "passwordSecret": "mobile_password",
    "mtu": 1492,
    "mru": 1492
  }
}
```

- 需要管理员/操作员权限、变更中心及现有 MFA/审计；`usernameSecret`/`passwordSecret` 是 Vault 密钥名称，不是凭据值。
- 新会话必须不存在；仅允许 `pppoe<1-4位数字>`，源接口必须是运行配置中已有非 PPPoE 接口，说明≤60字符；MTU/MRU 可选、576–9000 且 MRU≤MTU。
- 新会话始终生成 `disable`，不会因创建动作拨号或中断现网；之后启用必须另走高风险 `pppoe.session.edit` 并经过 guardd 确认/回滚。
- 预检要求 Vault 可用且两个不同名称存在；缺失返回 400，Vault 异常返回 503 `VAULT_UNAVAILABLE`，不消耗/解析密钥。
- 当前未增加 UI 表单；具备 Vault 权限的管理员可先通过现有 Secrets 页面创建两项密钥，再通过变更 API 暂存。UI 与删除/替换留待后续。

## 凭据不落库边界

- `Prepared.Action` / `pppoe.session.create` payload 只含 `usernameSecret/passwordSecret` 名称；不包含用户名或密码字段值。
- `Prepared.Operations` 持久化到 changes.operations_json 的只是带 `${SECRET:name}` 占位的脱敏计划，永不可执行。
- `DiffForAction` 只显示 `${SECRET:name}` 占位；错误信息不回显解析器错误或密钥值。
- 纯 `OperationsForAction` 对 create 动作直接报错，避免任何调用者误执行占位值。
- 仅 `OperationsForActionWithSecrets` 在 `GuardBackend`/`DirectBackend` 提交前于内存解析两项值；解析失败返回 409 `SECRET_UNAVAILABLE`，不提交配置。生成操作含明文仅存在进程内存/受限 IPC 调用参数中，guardd journal 只记录摘要/变更数，不写入 API DB；Go 代码解析后立即清空局部变量。
- `router.LiveOptions.Secrets` 接受只读 `Has/ResolveReferences` 接口，生产 `NewModule` 仅在 `srv.Vault.Available()` 时接入现有加密 Vault；测试/无密钥环境保持 nil，create 被 503 拒绝。

## guardd 白名单

为支持 apply 时解析的创建操作，`interfaces pppoe` 允许面扩展为：

- `source-interface`（set，合法接口 token）、`authentication username|password`（set、非空≤256 字符）、`mru`（set 576–9000）、原有 `description/mtu/disable`。
- 仍拒绝删除 authentication/整段 pppoe、未建模叶子、非法接口名/值；编辑动作的 API draft 仍严格拒绝凭据/未知字段。凭据仅可作为创建会话的已解析 set 操作到达 guardd。
- 这是新二进制的行为；未部署到生产 guardd，待完整 lab 回滚演练/UI后再上线。

## 验证状态

- 新增 changes 测试：暂存 action/计划操作/差异不含明文；纯 `OperationsForAction` 拒绝；带 resolver 精确生成 7 个创建操作（source/auth username/password/disable/description/mtu/mru）；缺密钥/Vault异常/同名密钥/缺源接口/PPPoe作源/重复接口/MRU>MTU/非法范围/额外 password/username/enabled/ipv6 草稿全部拒绝且不回显值；resolver 失败返回 SECRET_UNAVAILABLE。
- guard 校验测试正反例更新，允许已解析的 auth/source/mru 与拒绝空/超长/删除认证/非法值；原有 guard/变更/路由测试全部通过。
- 全量 Go 测试、`go vet`、`gofmt`、静态二进制构建通过。

## 真实隔离 lab 验收（2026-12-30，更新后）

部署 `9846bf6` 后端构建到隔离 lab API/guardd（旧二进制仅临时备份，验收后删除）。通过管理员 API 在 lab Vault 创建两个真实密钥，用户名/密码值仅存在脚本内存与加密 Vault；未输出。

1. 暂存 `pppoe.session.create` 返回 `chg-96da1334-522f-4290-b116-0bbf8f452b52`：kind/risk=medium、summary“禁用状态 · Vault 凭据引用 · eth0”、operationsCount=7；diff 仅显示 `${SECRET:f1_mobile_user}`/`${SECRET:f1_mobile_pass}` 占位，不含凭据值。
2. 在 apply 前扫描 `/config/vantage/data` 与 guardd 状态目录：除先前测试遗留快照的旧占位值外无新增明文。apply 返回 pending_confirm。
3. 通过真实 Vault resolver 生成操作并经 guardd/VyOS 应用，confirm 成功。实际 running config 中 `pppoe9`：说明正确、MTU/MRU=1492、source=eth0、存在 `disable`、认证 username/password 两值均与 Vault 解析值逐字匹配（仅比较布尔，不输出）。
4. 管理员 `/api/wan` 读取 `pppoe9`：enabled=false、health=disabled、mtu/mru=1492、source=eth0、hasUsername/hasPasswordConfigured=true、authRedacted=true；响应不含凭据值。
5. **存储边界**：确认后扫描 API data（SQLite/WAL）、guardd journal 等非快照文件，新增明文命中为 0；但 guardd 的原生 LKG 快照 `lkg-...boot`、`.boot.commands`、`lkg.boot` 包含整份运行配置，因此必然包含会话凭据。这些文件为 root:root、目录0700、文件0600，属于既有完整配置备份信任边界，并非变更库/日志泄漏。operator/admin 无法通过 API 读取快照；但若 root 文件系统或 root 进程失陷，已有 PPPoE 凭据本来也可从 VyOS 配置读取，风险等级不高于现有配置保护。**若要求 guardd 快照也静态加密，应作为独立安全增强；在此之前不得宣称明文完全不存在于磁盘。**
6. 清理：删除 lab `pppoe9` 配方并保存，核对 running `set interfaces pppoe` 行数为0；通过 API 删除两项测试 Vault 密钥；临时脚本和回滚二进制目录删除。guardd 历史 LKG 快照仍在隔离 lab root-only 目录中（仅测试值），未用于生产。

## 前端与生产部署更新

- WAN 页新增管理员专用“新建会话”按钮：仅当实时后端 `capabilities.sessionCreate=true` 且当前用户为 admin 显示。普通用户/无 Vault 环境保持隐藏。
- 弹窗从 `/api/interfaces` 排除 PPPoE 源接口、从 `/api/admin/secrets` 读取 Vault 名称；只提交引用名称，无用户名/密码输入框。校验 pppoe+1–4位数字、两个不同引用、可选 MTU/MRU 576–9000 且 MRU≤MTU。明确提示禁用创建不拨号、Vault 引用解析边界与 root-only 快照含完整配置。
- 后端能力：Vault 可用时实时 API 返回 `sessionCreate=true`、`credentials=false`；Vault 不可用时保持 false。页面浏览器契约检查通过：管理员按钮、只选引用、非法 MRU 拦截、精确脱敏暂存 payload、零页面错误。
- 全量 Go 测试/vet/gofmt/构建与前端 typecheck/build 通过。新 API/guardd/前端已部署生产（guardd/API active，UI200）；真实生产管理员 `/api/wan` 返回 `sessionCreate=true`、两线 connected。**未在生产创建任何 Vault 测试密钥或 PPPoE 会话**；实际创建仅在隔离 lab 验收。

该验收证明后端创建/加密引用/解析/guardd 白名单/VyOS 实际落盘闭环及前端提交契约。

## 删除已禁用会话（新增，待真机验收后上线）

- 新动作 `pppoe.session.delete`，载荷严格只有 `{name}`。仅当会话存在且当前 `enabled=false` 时允许暂存；启用中返回 409 `SESSION_ENABLED`，必须先单独受控禁用并确认，防止误删在线线路；不存在 404，额外字段 400。
- 生成唯一操作 `delete interfaces pppoe <name>`，risk=medium，标题“删除 PPPoE 会话”，摘要“仅允许已禁用会话”；需变更中心应用与 guardd 确认/回滚。guardd 允许整段 `interfaces pppoe <合法名>` 的无值 delete，非法名称/set/带值仍拒绝。
- `/api/wan` 实时 `sessionDelete=true`；启用中会话不显示删除按钮，仅已禁用会话对 admin/operator 显示。前端删除确认弹窗说明整段认证/MTU/MRU/IPv6 将删除、不会动源物理口/其它会话/防火墙、guardd root-only 快照可能历史保留，要求再次暂存和应用确认。
- Go 测试覆盖启用中拒绝、禁用待删操作精确、缺失/多余字段、guard 合法/非法整段删除；全量 Go/vet/gofmt、前端 typecheck/build 与二进制构建通过。
- **真实隔离 lab 闭环通过**：创建 Vault 引用 `pppoe9`（禁用）并确认后，暂存 `pppoe.session.delete` 得 `chg-7264d14c-5d91-4890-a36d-1e03cb0d3986`，title“删除 PPPoE 会话 pppoe9”、summary“仅允许已禁用会话”、risk=medium、operationsCount=1、diff `- delete interfaces pppoe pppoe9`；apply 后配置已不存在，confirm 成功 warnings=[]，WAN sessions=[]，历史两记录 applied；测试 Vault 密钥删除、旧二进制/脚本清理，lab API/guardd active。
- 新版 API/guardd/前端已部署生产，四个服务 active，UI200/health live ok；生产未实际创建或删除任何会话。启用中删除的拒绝由 Go 回归覆盖，未在真实线路制造启用后删除。

## Vault 引用认证替换（后端、管理员 UI、lab 验收、已部署）

- 新动作 `pppoe.authentication.set`，载荷严格仅 `{name, usernameSecret, passwordSecret}`，两项必须为不同合法 Vault 名称且存在；额外 `password/username/plaintext` 字段 400。
- 仅允许当前 `enabled=false` 的已有会话；启用中返回 409 `SESSION_ENABLED`，因为替换认证会触发 PPPoE 重协商/断线，必须先受控禁用并确认。缺失会话 404，Vault 不可用 503。
- 暂存动作/脱敏计划/差异只含 `${SECRET:name}`，旧凭据不读取/不显示；纯 `OperationsForAction` 拒绝未解析动作。只有 `OperationsForActionWithSecrets` 在 apply 前解析两项并生成 `set ... authentication username/password` 两个操作，不删除重建整段，不返回/记录值；guardd 已有认证 set 白名单。
- 回归测试覆盖禁用会话成功脱敏替换、启用拒绝、缺失/同名/缺失引用/额外字段拒绝、resolver 明文只在内存操作、diff 仅引用。changes/vyos/router 定向测试与 vet 通过。
- **管理员/已禁用会话前端入口已新增**：已禁用卡片显示“更换凭据”，弹窗只列出 Vault 密钥名称并选择两个不同引用，不读取/显示旧凭据、不接收明文；启用中不显示按钮并明确提示先独立禁用。提交动作仅 `name/usernameSecret/passwordSecret`。前端 typecheck/build 通过。
- **真实隔离 lab 闭环通过**：用两组测试 Vault 引用创建禁用 `pppoe9` 并确认；暂存认证替换 `chg-7d17589b-70d8-4ffc-bdf6-94133e5f6fc4`（kind=pppoe.authentication.set、risk=medium、operationsCount=2、summary“仅已禁用会话 · Vault 引用轮换 · 应用时解析”，diff只含新 `${SECRET:...}` 引用），API changes状态无任何旧/新测试凭据明文。apply→confirm成功无警告；真实 VyOS authentication.username/password 精确变为第二组新值、旧值已移除，disable/说明/源接口等未变；`/api/wan`仍enabled=false、disabled、authRedacted=true且不泄值。清理测试配置与四项Vault密钥、临时脚本已删除。浏览器契约检查通过：已禁用卡片显示“更换凭据”，提示明确不读取旧值且无密码输入框；选择两个 Vault 引用后精确暂存 `{name:"pppoe2",usernameSecret:"new_user_ref",passwordSecret:"new_pass_ref"}`，弹窗关闭、无页面错误。
- 新 API/guardd/ctl/前端已部署生产，四服务active、UI200/health live ok；生产未创建测试密钥或替换任何真实线路凭据。

## MTU/MRU 成对安全维护（后端、UI、lab 验收、已部署）

- 新动作 `pppoe.mtu.set`，载荷严格 `{name, mtu, mru}`，两项必须同时提供；范围 576–9000、MRU≤MTU，>=一项与当前相同/不同也无变化返回 409 NO_CHANGE。
- **仅已禁用会话允许**；启用中返回 409 SESSION_ENABLED，必须先受控禁用并确认，使 pppd 停止，下次启用/重拨时从新 peer 配置成对协商，避免生产之前在线只改 MTU 导致的 mru>mtu ERROR_COMMIT 或 MTU/MRU 不一致断流。
- 生成且仅生成两条操作 `set interfaces pppoe <name> mtu` 与 `mru`，risk=medium，仍需变更中心应用与 guardd 确认/回滚；不改认证/路由/其它字段。guardd 已允许 mtu/mru 范围值。
- 定向 Go 测试覆盖启用拒绝、禁用成对精确操作/diff、MRU>MTU、无变化、多余字段拒绝；changes/vyos/router 测试与 vet 通过。
- **真实隔离 lab 真机验收通过**：用本机 VyOS API 创建一次性禁用 `pppoe9`（1492/1492、说明 paired mtu lab、eth0、临时认证）；暂存 `pppoe.mtu.set` 得 `chg-ca9b8684-cdbc-48dd-8d54-4b1fd83d5681`，title“成对设置 PPPoE MTU/MRU pppoe9”、summary“仅已禁用会话 · MTU 1480 · MRU 1480”、risk=medium、operationsCount=2、diff仅 mtu1480/mru1480。apply→confirm成功无警告；实际配置 MTU=1480、MRU=1480、disable保持、说明/源接口/认证保持，`/api/wan` enabled=false、health=disabled、mtu/mru=1480。测试配置已删除，lab API/guardd active。
- **前端入口已补齐并部署生产**：已禁用会话卡片显示“MTU/MRU”专用按钮，弹窗两项必填、整数576–9000、MRU≤MTU、无变化拦截，提交仅 `pppoe.mtu.set`；普通编辑弹窗 MTU 改为只读并引导先禁用再用专用入口，防止在线/单独改动。管理员或操作员可用，启用中按钮不显示/后端仍拒绝。
- 新前端 typecheck/build 通过；成对后端与前端已部署生产，API/guardd/nginx/vyos-client active、UI200/live ok。该弹窗浏览器契约已通过（先修正测试中的非法组合，再以合法 `MTU=1500/MRU=1480` 提交）：非法 `1400/1492` 被拦截并提示 MRU不得大于MTU；合法组合精确暂存 `{name:"pppoe2",mtu:1500,mru:1480}` 后弹窗关闭、无页面错误。生产两线均启用，因此没有实际点击成对修改、未验证启用后的真实重新协商或吞吐。
- 真机验证只证明禁用会话成对写入真实 VyOS 接受且不触发拨号；生产两线未改动。

仍不含凭据替换 UI/真机验收、真实线路启用、生产 Vault 密钥创建或自动运维。
