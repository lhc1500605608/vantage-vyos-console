# 生产缺口修复 · 第一波验收记录

日期：2026-12-29。依据《Vantage 生产功能落差评审》，针对真实物理生产机的形态先修正确性与可观测性。**本轮只修改项目源码并在本机测试，没有部署到生产或修改真实路由器。**

## 1. 本轮任务表与结果

| 任务 | 负责 | 结果 |
| --- | --- | --- |
| F1 防火墙无损安全模型、IPv6只读可见性 | firewall-dev | 已完成，changes/router/guard 回归通过 |
| F2 只读 hostfacts：接口/路由/主机健康/租约/邻居 | runtime-dev | 已完成，65项测试、覆盖率91.8%，Linux交叉编译+WSL真实内核跑通 |
| F3 Go live API 接入 | router-dev | 已完成，接口、内核路由、健康、Kea租约、ARP/邻居、DNS实测、真实systemd状态 |
| F4 前端生产可视化与保护 | ui-dev | 已完成，类型检查、构建、旧Node E2E 18步与契约mock视觉验证通过 |
| F5 Captain 总集成验收 | lead | 全量 Go 测试/vet/gofmt、原生 Go E2E 18/18通过，构建Linux/Windows产物 |

## 2. 防火墙：先解决会破坏生产规则的问题

`go/internal/changes/domain.go` 的防火墙规则新增：

`family`、`inboundInterface`、`inboundInterfaceGroup`、`connectionState[]`、`limitRate`、`limitBurst`、`icmpType`、`icmpCode`、`icmpTypeName`、`readOnly`、`readOnlyReason`、`unsupported[]`。旧字段完全保留，旧规则缺少新字段时按原行为处理。

- **IPv4 可写范围扩大**：新建/编辑可表达入站接口或接口组、连接状态、限速/突发、ICMP类型/名称/代码；diff和生成的 VyOS 操作同步包含这些条件，并经过 guard 的 VyOS 白名单校验。
- **IPv6 只读镜像**：live 解析 input/forward/output 的 IPv6 filter，规则带 `family=ipv6`、`readOnly=true` 与说明；IPv6 不出现在可写草案中，伪造请求也会被拒。IPv6-only 的规则ID不会误当成 IPv4；对象引用计数包含 IPv6 使用，避免误删仍被引用的对象。
- **不能无损重建的规则锁定**：时间条件、hop-limit、多地址字段、额外group、数值协议、未支持action、日志选项等目前不能完整往返的属性不再静默丢弃。规则仍可见（方便诊断），但 `readOnly=true`、列出 `unsupported` 代码/原因，并附解析通知。
- **全链路防御**：不仅 UI 禁用，`PrepareChange` 对只读/IPv6/含未知属性/本身不自洽规则返回 `409 READ_ONLY_RULE`（编辑、启停、删除），直接调用 `OperationsForAction`/`DiffForAction` 伪造请求也会失败。managed规则仍优先按既有 `MANAGED_RULE` 保护。
- 生产形态测试含：loopback accept、`eth3` DHCPv4/68、`br0` LAN管理、来源组+地址、ICMP限速、`pppoe1` TCP80/443、多地址与数值协议锁定、IPv6 input/forward、别名被IPv6引用不可删等。验证保留 inbound-interface、state、limit、ICMP，不再以简化模型覆盖生产规则。

## 3. 只读运行态 hostfacts

新增独立包 `go/internal/hostfacts/**`，不依赖 VyOS HTTP API 或第三方库；所有采集有界、只读、固定绝对候选可执行路径+固定 argv，不经过shell，不接收用户主机/命令输入。`Options` 可注入 Runner、FS、StatFS、时钟、路径/租约文件/白名单 unit，便于跨平台fixtures测试。

| 域 | 来源与行为 |
| --- | --- |
| 接口 | 固定 `ip -d -s -j addr show`；兼容 iproute2 新旧统计键；包含mac/master/kind/mtu/状态/动态和临时IPv4/IPv6地址/生命周期/累计收发字节/包/错误/丢弃；`ComputeInterfaceRates` 两次采样并处理回绕。carrier可用时读sysfs。 |
| 路由 | `ip -4/-6 -j route show table all`，区分 connected/static/dynamic/kernel/other、默认、table、dev、via、metric、expires、flags、multipath nexthops；一族失败另一族仍可返回并报告错误。上限1024。 |
| 主机健康 | `/proc/loadavg`、`meminfo`、`uptime`、`statfs`（`/`与`/config`）、thermal/hwmon、EDAC控制器ce/ue计数；systemd unit状态用固定白名单 `systemctl show`。缺失返回 nil/unknown，不估算或伪造0。 |
| Kea租约 | 只读CSV表头映射，默认候选 `/run/kea/kea-leases4.csv`、`kea-leases6.csv`；支持引号/CRLF/BOM/重排列/MAC多格式、active/declined/expired、CLTT/expire/remaining；缺失/畸形/超限有明确状态和行数上限。 |
| ARP/邻居 | `ip -j neigh show`，失败可回退 `/proc/net/arp`（标明来源质量）；规范化IPv4/IPv6、MAC、dev、NUD状态、router/proxy，去重上限2048。 |

## 4. Go live API 集成

- **缓存/超时**：LiveService 对 facts 做2秒快照缓存，采集硬超时4秒；DNS探测独立有界，不会因一次页面请求无限阻塞。
- **接口**：合并VyOS配置与真实运行态。旧字段保留；新增 `configured/runtimePresent/runtimeAvailable/origin/addressesSource/configuredAddresses/runtimeAddresses[...]/operState/carrier/lowerUp/runtimeMTU/master/kind/rxPackets/txPackets/rxDrops/txDrops/rxOverrun/txOverrun`。实际地址包含动态PPPoE和IPv6，运行态独有的 `tailscale0/pod-hpnet/veth` 也会出现；配置存在但内核未观测（例如wg未建立）明确标识。缺失facts退回配置视图并标unknown，不伪造在线。
- **路由**：旧 `routes[]` 保持配置静态路由可写模型；新增 `kernelRoutes[]`、`routeTableAvailable`、`kernelRouteErrors` 展示实际IPv4/IPv6内核路由（含默认、动态、RA、直连、多路径、辅助表项），不再把“没有静态配置”误显示成“没有路由”。
- **主机健康**：旧字段保留；新增 cores、内存总量/已用/可用、swap、分区明细、温度传感器、EDAC、采集时间/错误。CPU利用率未做两次累计采样时明确未采集，只展示负载与内存/磁盘/温度等事实。服务状态来自真实systemd或DNS探测：SSH不再凭空声称运行；DHCP看Kea服务状态；DNS按实测汇总running/degraded/unknown。
- **DHCP/DNS**：活动租约来自Kea；`leaseSummary`带 source/available/active/expired/declined/capacity/utilizationPercent/collectedAt。无数据时利用率为 null 而非0。DNS上游纯IPv4/IPv6地址用1.2秒超时、最多4并发、整轮≤5秒真实查询 `example.com`，有60秒缓存；失败标down与detail，DoH/DoT/非IP形式标unknown且不伪装健康探测。
- **终端发现**：合并活动Kea租约与ARP/邻居，按MAC（无MAC按IP）聚合双栈地址，带 `ips[]`、`sources[]`、interface、lastSeen及外层leaseDataAvailable/neighborDataAvailable/collectedAt。只有Vantage标记且启用的封禁规则才计入隔离；现有生产任意防火墙规则不会被误标为受管客户端。主机名/vendor未知保持null，不伪造离线历史、流量或设备类型。
- **安全边界**：所有新增运行态是只读观测；live写路径仍仅经过F1白名单与guardd。DNS探测只是受控只读UDP查询，目标来自本机VyOS配置，不接受页面传入探测目标。

## 5. 前端直观性

- **防火墙**：IPv4/IPv6切换；规则条件chips展示入站接口/组、连接状态、限速、ICMP；锁定规则有锁标识和完整原因，编辑/复制/开关/删除全部禁用；删除确认展示真实条件。新规则入站接口用 `input+datalist`（实际接口建议+可输入），不改变原E2E所依赖的旧select索引。
- **接口**：在线/离线/未知、配置+运行态/仅配置/仅运行态徽标，动态地址与配置地址分开展示，RX/TX速率、累计量、错误、丢弃；抽屉说明内核事实与来源。
- **路由**：内核实际路由表可切IPv4/IPv6、来源、默认仅单播/主表并可显式展开辅助表项，计数明确；原静态配置管理保留且文案不再声称是全部路由。
- **概览/系统**：真实CPU核数/负载、内存/swap、根与`/config`磁盘、温度、EDAC、采集时间；CPU利用率等未采项明确显示“未采集/—”，swap为0显示未启用；服务状态区分运行中/停止/降级/未观测未知。
- **DHCP/终端**：真实活动租约、来源、过期；无租约时利用率“未采集”，不再显示0/0.0%或假健康；真实DNS状态/延迟/上次探测时间，未探测协议明确说明；租约+邻居终端带来源、接口、全部IP，无数据空态直接提示需要Kea/邻居数据。未知主机名/vendor可空，不冒充设备画像。
- **兼容**：演示模式与旧Node后端缺新字段时回退旧渲染/旧行为；新字段为空不主动发送给旧Node，以免其严格校验拒绝。真实live写入新防火墙字段由Go后端处理。

## 6. 验收

- `go test -count=1 ./internal/... ./cmd/...`：**全部通过**（包含新增 hostfacts、changes、router、httpapi及原有各包）；`go vet`通过；`gofmt -l cmd internal`为空。
- hostfacts独立验证：65项测试全过，覆盖率91.8%；linux/amd64交叉编译通过；在WSL Kali真实Linux内核执行测试二进制通过。
- `npm run typecheck`、`npm run build`通过；旧Node基线 `npm test` 215项/214通过/1平台跳过；Node demo浏览器E2E 18步全过。
- 最终二进制由 `go/build.ps1` 重建；**原生Windows Go API + 最终前端** 跑原有Playwright E2E：**18/18步，0 console/page/HTTP errors**。
- F4使用最终JSON契约模拟生产数据完成真实Chrome截图验收：IPv4/IPv6防火墙、锁定规则、编辑保留条件、删除确认、配置-only/运行态-only接口、双栈内核路由、真实健康/DHCP/终端及无数据降级；这些截图是**契约mock live数据**，不声称为真实生产采集结果。

## 7. 未在本轮完成 / 下一波

- 外发告警通道（Webhook/邮件等）及重试/抑制、guardd事件桥接。
- 异地加密备份、计划任务、保留/校验/恢复演练。
- source NAT完整可视化/编辑、双WAN/PPPoE拨号管理、IPv6防火墙写入（当前只读）。
- 生产rootless Podman接入、镜像仓库生产外网链路验收；现有rootful容器继续隔离不触碰。
- 本轮未连接真实生产运行新采集器；实际部署后仍需验证 `vantage-api` 服务账户对Kea租约文件、sysfs、systemd只读查询和DNS出站的权限/可达性。无权限时页面应显示未采集/错误而非崩服务。
- 物理硬件故障预测、SMART、ECC故障主动告警仍属后续；EDAC只显示硬件实际暴露的计数。
