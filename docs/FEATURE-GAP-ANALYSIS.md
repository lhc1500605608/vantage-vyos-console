# OpenWrt / 防火墙系统功能差距与实现路线

本文件记录 Vantage 对照 OpenWrt LuCI（路由/防火墙/诊断）与 OPNsense（防火墙/别名/规则/NAT/流量整形）的能力盘点，以及本轮实际落地的功能和没有伪造的后续项。

## 1. 参考系统的核心能力

### OpenWrt LuCI

- **状态与系统**：系统信息、实时流量图、路由/ARP/DHCP 租约、进程、日志、备份/刷写固件、软件包。
- **网络**：接口与协议配置、交换/VLAN、静态路由、策略路由、DHCP/DNS、主机名、DDNS、网络诊断（Ping、Traceroute、Nslookup）。
- **防火墙**：区域（zones）、转发（forwarding）、流量规则、端口转发（DNAT）、出站 NAT、自定义规则、IP 集合、规则顺序/命中计数/日志。
- **服务**：DHCP、DNS、NTP、SSH、UPnP、SQM/QoS、Wake-on-LAN、WireGuard/OpenVPN 等。

### OPNsense（pfSense 同类）

- **Aliases 对象**：Hosts、Networks、Ports、MAC、URL Table/GeoIP/Network Group 等命名集合；在规则/NAT 中按名称引用，支持排除、嵌套、导入导出和 API。修改对象会集中影响所有引用规则。
- **状态化过滤规则**：按接口/方向/来源/目的/服务匹配，动作 Pass/Block/Reject，顺序明确，可记录日志、按接口与分类筛选、查看规则实际生效状态；支持 schedules、状态跟踪与策略路由。
- **NAT**：端口转发、反射/回环（hairpin）、出站 NAT、1:1 NAT、NPTv6 等。
- **流量整形**：管道、队列、优先级、规则匹配与 limiter。
- **诊断**：防火墙状态/日志、数据包抓取、Ping/Traceroute/DNS 查询、实时接口流量。
- **高可用与 VPN**：CARP、多 WAN、IPsec/OpenVPN/WireGuard 等。

## 2. 本轮实际补齐

| 能力 | Vantage 实现 | API / 存储 | 验证 |
| --- | --- | --- | --- |
| 可复用地址/网段/端口/MAC 对象 | 新页面「防火墙对象库」：搜索、类型筛选、引用计数、新建/编辑/删除 | `GET /api/firewall` 的 `aliases`；`firewall.alias.add/update/delete`；映射 VyOS `firewall group …` | 31 项后端测试；E2E 新建端口对象并引用；**真实 VyOS 2026.11 读取/新增/更新/引用保护/删除** |
| 规则引用对象 | 规则表单可按名称选择来源/目的主机对象与源/目的端口对象；规则表显示 `@对象名` | `FirewallRule.sourceGroup/destinationGroup/sourcePortGroup/destinationPortGroup`；生成 `source|destination group <type> <name>` | 单元 ops、模拟闭环与真实规则编辑均通过 |
| 防火墙规则编辑/复制 | 编辑保留规则编号，原地替换匹配条件；复制预填新规则；托管规则禁止编辑；复制只需前端预填，新增仍走原受控接口 | `firewall.rule.edit`：同批 `delete`+完整 `set`；`409 MANAGED_RULE` | 后端 CRUD、E2E 按钮/权限；真实测试机规则10 从源端口对象迁移到目的端口对象并启用 `tcp_udp` |
| 端口范围/列表、TCP+UDP | 端口字段接受单端口/`start-end`/逗号列表最多16项；协议增加 `tcp_udp` | `destinationPort/sourcePort` 规范化为 VyOS `port-multi` 形式 | 模拟与真实 VyOS 接受 `tcp_udp`、组引用及清除旧端口组 |
| 链默认动作受控修改 | 防火墙链工具栏增加默认动作选择；作为高影响变更预览/应用/确认 | `firewall.chain.default.set` → `filter default-action` | 后端 staged/diff/apply/confirm 与无变化拒绝测试；未在真实测试机切换默认动作以避免实验机自锁 |
| 网络诊断中心 | 新页面：Ping / Traceroute / DNS / TCP；最近结果、关键指标、原始输出与数据源标记 | `POST /api/diagnostics/ping|traceroute|dns|tcp`；仅 admin/operator；限速+审计 | 后端 RBAC/注入拒绝/模拟；**真实主机 Ping、Tracert、DNS、TCP 实测**；E2E Ping/DNS/TCP |

所有配置类功能仍然走 **暂存 → 管理员应用 → 限时确认**，没有新增绕过受控变更直接写路由器的接口。实时模式只展示真实解析或明确空态，不把模拟对象/诊断结果混入真实设备。

## 3. 尚未实现 / 不应伪装的能力

| 方向 | 当前状态 | 若继续实现需要的工程 |
| --- | --- | --- |
| 防火墙区域/接口组/策略路由 | 未做 | 需要把 VyOS `firewall zone`/interface group 与现有链模型统一，处理后向引用、默认策略与 UI 可视化 |
| 规则拖拽排序 | 未做；编号顺序仍决定匹配先后 | 需多规则原子重编号/冲突预检；比单条编辑风险高，适合单独版本 |
| 时间计划、分类、GeoIP、URL/威胁情报表、IPS/IDS | 未做 | schedule/category 可映射配置；GeoIP/情报/IPS 需要外部规则源、更新器、内存预算和检测引擎，不能用静态假数据冒充 |
| QoS / SQM / 流量整形 | 未做 | 需 VyOS traffic-policy 或 CAKE/SQM 适配、接口能力探测、带宽/队列配置和真实压测 |
| WireGuard/OpenVPN/IPsec 管理 | 只读接口已有基础；未提供 VPN 配置页 | 需密钥生命周期、peer 编辑、实时握手/流量采集；创建接口前要做依赖和防失联校验 |
| DHCP 地址池编辑、DNS 转发与本地记录 | 目前租约/地址池/静态保留读写，池仅可读 | 需处理 Kea/VyOS 2026 语法差异、重叠网段、网关/DNS/范围与 `listen-interface` 约束 |
| 多 WAN、策略路由、HA/CARP | 未做 | 依赖多接口拓扑、健康探测、路由标记与双机状态，必须真实多机/多网段实验 |
| 实时 CPU/内存/温度/服务/连接跟踪/防火墙命中日志 | demo 有模拟展示；live 明确未采集 | 需要 VyOS 遥测接口或代理（SNMP/gNMI/日志流），并区分路由器本机与宿主视角 |
| 固件升级、软件包、配置恢复 | 未做；只提供运行配置**脱敏只读快照** | 固件/包管理写入面大且易变砖，应独立设计签名校验、双分区、回滚与维护窗口 |
| DDNS、UPnP、WOL、NTP 配置 | 未做 | 各自独立服务模块，可复用当前 change/diff/confirm 框架逐步增加 |

## 4. 建议后续优先级

1. **防火墙二期**：接口组/区域只读拓扑 + 规则顺序显式调整 + 时间计划/日志视图。
2. **服务管理**：DHCP 地址池与 DNS 本地记录编辑、服务状态采集。
3. **VPN**：WireGuard peer 管理（先生成/导入密钥、预检连接影响，再开放 live 写入）。
4. **性能与高可用**：真实遥测、QoS/SQM、多 WAN/策略路由、HA。
5. **威胁检测**：外部情报/GeoIP 更新器、Suricata/IPS 事件接入；在此之前保持“流量审计/行为策略”定位，不标注为全流量 IDS。

## 5. 参考资料

- [OpenWrt Docs — Firewall configuration](https://openwrt.org/docs/guide-user/firewall/firewall_configuration)
- [OpenWrt Docs — Traffic rules](https://openwrt.org/docs/guide-user/network/traffic-rules)
- [OpenWrt Docs — Network configuration](https://openwrt.org/docs/guide-user/network/network_configuration)
- [OPNsense Docs — Aliases](https://docs.opnsense.org/manual/aliases.html)
- [OPNsense Docs — Rules](https://docs.opnsense.org/manual/firewall.html)
- [OPNsense Docs — NAT](https://docs.opnsense.org/manual/nat.html)
- [OPNsense Docs — Traffic Shaping](https://docs.opnsense.org/manual/shaping.html)
