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
- 全量 Go 测试、`go vet`、`gofmt`、静态二进制构建通过。**尚未做真实 Vault+guardd+lab apply/rollback 或前端提交，不得当作已上线功能。**
