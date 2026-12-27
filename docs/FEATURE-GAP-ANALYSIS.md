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

### 2.1 第二轮扩展（Podman、声明式插件、远程接入与 WoL）

| 能力 | Vantage 实现 | 验证与边界 |
| --- | --- | --- |
| Podman 容器引擎 | 新「容器引擎」页：容器日志/启停/重启/删除，镜像/悬空清理、自定义网络、命名卷；API `/api/containers` `/images` `/networks` `/volumes` | Podman-first/Docker-compatible 适配器 30 项 mock HTTP 测试；**真实 Podman daemon 未在开发机验证**，live 验证缺失时明确不可用；demo 为标注模拟引擎 |
| 路由应用中心 | 新「应用中心」：搜索/分类/模板卡片、安装向导（端口/环境变量/密码）、实例状态/打开界面/启停/卸载、插件错误、重扫 | 7 个 `.vapp.json` 声明式模板；5 项容器/应用集成测试 + E2E 安装 File Browser→停止/启动→卸载→日志→资源；真实镜像拉取待 Podman 主机验收 |
| iStoreOS 风格兼容 | 不执行 ipk/apk/LuCI/.run；人工转写简单 Docker 应用为声明式模板。详见 [ISTORE-COMPATIBILITY.md](ISTORE-COMPATIBILITY.md) | 官方源码调研确认无独立 Compose 商店；Uptime Kuma 等参数可提炼，Jellyfin/HA 的特权设备/exec 脚本不照搬；Home Assistant 内置为非特权安全版本 |
| WireGuard Peer 管理 | 新「远程接入」WireGuard 页：接口状态/公钥复制、Peer 列表/握手流量、增改删走变更中心；`GET /api/vpn/wireguard` + `wireguard.peer.add/edit/delete` | **真实 VyOS 2026.11 `wg88` 实测全生命周期**；发现并适配新拆分端点 `address|host-name`+`port`；X25519 密钥派生、PSK 保留、私钥永不返回；仅管理已有接口，遥测未采集为 null |
| Tailscale 兼容 | 新「远程接入」Tailscale 只读页 + userspace 容器模板；`GET /api/tailscale` | live 固定 `tailscale status --json` 无 shell、仅白名单字段；缺失 CLI 明确降级；真实 tailnet 待安装主机验收；刻意不支持危险远程断连/改路由 |
| Wake-on-LAN | 网络诊断页新增魔术包面板；`POST /api/tools/wol` | 标准 102 字节包单元测试、demo/RBAC/限速/审计/E2E；真实局域网广播未发送验收，UI 明示同二层与无回执限制 |

### 2.2 Docker 商店与 Podman 服务台深化

- 商店品牌升级为 **Docker 商店**，仍运行在 Podman-first 适配器；模板增加镜像本地就绪/体积、应用健康/离线状态。
- Podman 管理页新增已知存储占用（镜像/可写层/卷）、可回收估算、引擎未报告标记、容器 health/writableBytes，以及管理员手动拉取公开镜像的异步进度弹窗。
- 新增原生 **Compose 栈**：安全 YAML 子集、3 个示例、校验、依赖顺序部署、失败回滚、服务健康在线、启停/重启、重新部署保留卷、下线保留/删除卷、栈级审计。详见 [DOCKER-STORE-COMPOSE.md](DOCKER-STORE-COMPOSE.md)。
- 仍未做：私有 registry 凭据、远端签名仓库、Compose build/configs 与宿主 bind 的可选授权、真实 Podman 环境验收。

### 2.4 第二阶段：Secrets Vault、TOTP MFA 与部署模板（2026-12-27）

- 落地独立 AES-256-GCM Secrets Vault、只写 UI/API、`${SECRET:name}` 部署/重部署内存注入、轮换与防误删；Compose YAML 保持引用。
- 落地 RFC 6238 TOTP：加密密钥、单次防重放挑战登录、高风险 Apply 再验证、管理员重置/引导密码轮换恢复；E2E 已实际启用、退出、挑战登录并应用真实配置变更。
- 新增 rootless Podman、Caddy/Nginx 独立域名 HTTPS 与 systemd 最小权限模板（静态运维起点，未在真实生产代理加载）。
- 后续第三阶段已补齐其中身份/密钥项，详见 [PHASE3-SECURITY.md](PHASE3-SECURITY.md)。

### 2.5 第三阶段：恢复码、Passkeys、强制 MFA、OIDC、外部密钥与严格 UI（2026-12-27）

- 一次性高熵恢复码（仅哈希、密码挑战单次消费、不依赖主密钥用于灾难恢复）；WebAuthn Passkeys 支持无密码 discoverable 登录、密码后第二因素、注册/重命名/移除，以及高风险 Apply 的 TOTP 或 Passkey step-up 令牌。
- `MFA_ENFORCEMENT=optional|admins|privileged|all` 强制绑定（TOTP/Passkey，不含恢复码），受限会话仅可访问自助绑定；未强制用户的逐用户保护继续兼容。
- 通用 OIDC 授权码+PKCE S256，验签 RS/ES/EdDSA、state Cookie+nonce、可选供应和初始管理员映射；启动密钥支持 env/file/Vault KV v2；离线事务式 `rotate-data-key` 自动重加密与回滚。
- 全站严格中性色 UI：CSS/SVG 零渐变、零毛玻璃/外发光/投影，Lucide only，5px 控件/8px 卡片/4px 徽标，左对齐信息层级。
- Vault 页已升级为只写多行 `textarea`，支持直接粘贴 PEM 并保留换行/首尾空白，保存后立即清空且永不回显。
- 仍属边界：无恢复码直接Apply step-up、无LDAP/RADIUS/SCIM/IdP单点登出、无零停机定时轮换、不信任IdP amr自动满足本地MFA。

## 3. 尚未实现 / 不应伪装的能力

| 方向 | 当前状态 | 若继续实现需要的工程 |
| --- | --- | --- |
| 防火墙区域/接口组/策略路由 | 未做 | 需要把 VyOS `firewall zone`/interface group 与现有链模型统一，处理后向引用、默认策略与 UI 可视化 |
| 规则拖拽排序 | 未做；编号顺序仍决定匹配先后 | 需多规则原子重编号/冲突预检；比单条编辑风险高，适合单独版本 |
| 时间计划、分类、GeoIP、URL/威胁情报表、IPS/IDS | 未做 | schedule/category 可映射配置；GeoIP/情报/IPS 需要外部规则源、更新器、内存预算和检测引擎，不能用静态假数据冒充 |
| QoS / SQM / 流量整形 | 未做 | 需 VyOS traffic-policy 或 CAKE/SQM 适配、接口能力探测、带宽/队列配置和真实压测 |
| OpenVPN/IPsec、WireGuard 接口创建/客户端配置 | WireGuard 已有接口的 peer CRUD 本轮已实现；不创建接口、不生成客户端配置/二维码、不管理 PSK | 需服务端生成并安全托管接口私钥、客户端配置导出、实时握手/流量采集和防失联预检 |
| DHCP 地址池编辑、DNS 转发与本地记录 | 目前租约/地址池/静态保留读写，池仅可读 | 需处理 Kea/VyOS 2026 语法差异、重叠网段、网关/DNS/范围与 `listen-interface` 约束 |
| 多 WAN、策略路由、HA/CARP | 未做 | 依赖多接口拓扑、健康探测、路由标记与双机状态，必须真实多机/多网段实验 |
| 实时 CPU/内存/温度/服务/连接跟踪/防火墙命中日志 | demo 有模拟展示；live 明确未采集 | 需要 VyOS 遥测接口或代理（SNMP/gNMI/日志流），并区分路由器本机与宿主视角 |
| 固件升级、软件包、配置恢复 | 未做；只提供运行配置**脱敏只读快照** | 固件/包管理写入面大且易变砖，应独立设计签名校验、双分区、回滚与维护窗口 |
| DDNS、UPnP、NTP 配置 | 未做；WoL 本轮已作为主机工具完成 | DDNS/NTP 需核对 VyOS 版本语法与凭据保管，UPnP 默认高风险需显式隔离 |

## 4. 建议后续优先级

1. **真实 Podman 主机验收与 Compose**：在 rootless/rootful Podman 上验收拉镜像/端口/卷/日志；后续模板可从单容器扩展到受限多服务 Compose、签名远程仓库、镜像 digest 更新提示。iStore `.ipk/.apk` 仍不应直接执行。
2. **服务管理**：DHCP 地址池与 DNS 本地记录编辑、服务状态采集、DDNS/NTP 配置。
3. **VPN 深化**：WireGuard 客户端配置/二维码、实时握手与流量遥测、接口生命周期；OpenVPN/IPsec；Tailscale 主机服务状态但不提供会切断管理的危险操作。
4. **性能与高可用**：真实遥测、QoS/SQM、多 WAN/策略路由、HA。
5. **防火墙与服务二期**：接口组/区域只读拓扑、规则排序、时间计划、日志视图。
6. **威胁检测**：外部情报/GeoIP 更新器、Suricata/IPS 事件接入；在此之前保持“流量审计/行为策略”定位，不标注为全流量 IDS。

## 5. 参考资料

- [OpenWrt Docs — Firewall configuration](https://openwrt.org/docs/guide-user/firewall/firewall_configuration)
- [OpenWrt Docs — Traffic rules](https://openwrt.org/docs/guide-user/network/traffic-rules)
- [OpenWrt Docs — Network configuration](https://openwrt.org/docs/guide-user/network/network_configuration)
- [OPNsense Docs — Aliases](https://docs.opnsense.org/manual/aliases.html)
- [OPNsense Docs — Rules](https://docs.opnsense.org/manual/firewall.html)
- [OPNsense Docs — NAT](https://docs.opnsense.org/manual/nat.html)
- [OPNsense Docs — Traffic Shaping](https://docs.opnsense.org/manual/shaping.html)
