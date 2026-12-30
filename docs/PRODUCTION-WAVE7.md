# 第七波：IPv6 ICMPv6 只读语法兼容修复

日期：2026-12-30。范围：仅修正 IPv6 防火墙只读模型对新版语法的识别，不开放 IPv6 写入，未触碰生产。

## 问题

对照 VyOS rolling 官方 IPv6 firewall 文档，当前 ICMPv6 条件使用：

- `protocol ipv6-icmp`
- `icmpv6 type|code|type-name ...`

旧解析器只识别 IPv4 风格的 `icmp` 节点，并把 `ipv6-icmp` 标为 unsupported。真实 IPv6 规则会显示 `leaf:icmpv6`、`protocol:ipv6-icmp` 等锁定代码，虽然仍只读可见，但不能准确呈现 ICMPv6 类型/名称等条件。

## 修复

`go/internal/router/live_parse.go`：

- IPv6 规则优先识别 `icmpv6` 节点并映射到现有只读 `icmpType/icmpCode/icmpTypeName` DTO；保留旧 `icmp` 节点兼容展示。
- `ipv6-icmp` 在 IPv6 上下文中是合法已知协议，不再标记 unsupported；其他未知协议仍记录诊断。
- 同时出现 `icmp` 与 `icmpv6` 时标记 `icmp:ambiguous`，保留已解析值并保持只读，不猜测或写入。
- IPv4 规则中的 `icmpv6` 节点显式标记 `leaf:icmpv6`，不会被静默吸收为 IPv4 ICMP。
- 错误诊断使用实际节点名 `icmpv6.type` 等；旧 IPv4 `icmp.*` 诊断保持不变。
- 地址族写保护不变：所有 IPv6 规则仍带 `IPv6ReadOnlyReason`，`OperationsForAction` 对 IPv6 add 仍拒绝；guardd 白名单仍不含 `firewall ipv6`。模型修复不产生任何新写入路径。

## 验证

新增/更新测试：

- 官方现代形态 `protocol ipv6-icmp` + `icmpv6 type-name echo-request` 正确映射，`Unsupported=[]`，仍只读，伪造操作生成被拒绝。
- 数字 `icmpv6 type/code` 与限速条件正确映射。
- 旧 `icmp` 节点继续兼容。
- 双节点歧义被标记且只读；非法现代值诊断正确。
- IPv4 上下文中的 `icmpv6` 保持锁定并显式 unsupported。
- 完整 IPv6 forward filter 链解析后仅进入 `.ipv6` 只读镜像，不进入 IPv4 可写规则；原 IPv6 notice 保留。
- 全量 Go 测试、`go vet`、`gofmt` 通过。`live_firewall_parse_test.go` 中旧断言 `protocol:ipv6-icmp` 为 unsupported 的预期已按新语法修正为无 unsupported。

## 阶段完成与未完成清单

已完成并有代码/测试或真实隔离 lab 证据：

- iKuai V4 黑盒多拨/分流基准（严格区分只读确认与未验证行为）。
- 通用 WAN/PPPoE 只读态势、新旧语法公告、版本/方言证据（真实 lab 纠正裸 `2026.11` 分类）。
- 负载均衡配置只读投影，脚本/未知值不回显。
- Web 加密备份管理：真实 lab 管理员状态、立即备份、保留3轮转、校验、密文下载 SHA 一致；恢复仍 CLI。
- 现有 PPPoE 会话说明/MTU/启停的受控窄写入，变更中心+guardd 白名单+确认/自动回滚；真实 lab 已完成说明/MTU、自动回滚、启用→禁用回原状态的验收，认证保留且未验证成功拨号/流量切换。
- IPv6 ICMPv6 新语法只读兼容修复（本文）。

仍未完成，不能宣称目标已全部实现：

- 通过 Vault 引用安全新增/删除 PPPoE 会话、替换/清除认证、源接口/默认路由/on-demand/holdoff 等拨号参数写入。
- 多线负载、权重/主备/分流策略写入及真实线路切换演练。
- IPv6 防火墙实际写入（目前仅只读解析）。
- Web 备份定时/自动调度、真实恢复演练；rootless Podman 生产适配与真实拉取验收。
- 生产部署与生产故障注入；整个阶段始终未修改生产。
