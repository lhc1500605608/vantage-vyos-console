# 真实硬件 live 环境验收（10.233.0.190，2026-12-30）

用户专门提供独立真实硬件测试机，地址 `10.233.0.190`，默认测试密码，live 运行环境、配置不要求持久保存；与生产 `10.233.0.1` 隔离。本次只操作 `.190`，未改生产或联通线。

## 硬件与环境

- LENOVO 10TDCTO1WW，主板 312D，Intel Core i5-8600T 6 线程，DMI 序列仅内部标识不写入仓库。
- 总内存约 3.976GB；live overlay 约1.99GB、可用约1.87GB；NVMe INTEL SSDPEKKF360G7H 335GB、SATA F302 117GB 均为硬件可见。
- VyOS 2026.11 scutum，kernel6.18.65-1-vyos；仅 eth0 UP 1000Mb/s full，`10.233.0.190/16`，默认路由经10.233.0.1；无 IPv6 默认路由。
- 初始无 Vantage、HTTP API、容器或 PPPoE 配置；仅 SSH。测试使用用户提供的默认测试密码，未写入报告/仓库。
- `/dev/watchdog0` iTCO_wdt state=inactive timeout30 nowayout0；hwmon0-2与 thermal_zone 可用，EDAC不存在。ethmod sensors存在，ethtool/smartctl/vnstat/nft/tc缺失。

## Vantage live 部署

- 只在运行配置启用临时 HTTPS API key `vantage-api`（未执行 save）；Vantage、guardd 的静态二进制与前端部署 `/config/vantage`，独立 `vantage-api` 用户/组，API 仅监听 `10.233.0.190:80`，guardd 监管 eth0、管理IP10.233.0.190、端口22/80、confirm2分钟/probation40s。
- 未修改 live boot hook，未执行 save；重启后部署与临时 API key 不保证保留。临时 staging 与本地环境文件已删除，保留运行中的 live Vantage 供后续测试。管理员为随机密码，只存测试机 root:vantage-api `api.env`，可用 `sudo grep '^DASHBOARD_ADMIN_PASSWORD=' /config/vantage/env/api.env | cut -d= -f2-` 获取。
- API/guardd active，UI HTTP200，`/api/health` live/ok；API未知初始告警检查一次502，稍后重试正常 IDLE，未复现持续失败。

## 真实硬件只读观测

- `/api/wan`：mode live、runtimeAvailable=true、两版本 profile 观测 `2026.11`/calendar/rolling expected、config not_configured；无 PPPoE session，默认 IPv4 egress eth0；Vault可用所以 sessionCreate=true、sessionDelete=true。
- `/api/system/health`：memory 21.48%（总3976273920字节、可用约3.12GB、无swap）、根/config磁盘5.57%、load约0.02；CPU utilization首次返回null但CPU cores6与 load真实。
- 真实温度：NVMe Composite约17.85°C、acpitz约27.8°C、coretemp Package id0约33°C、6个核心30–32°C；EDAC null、errors=[]。证明 hostfacts hwmon/thermal 读取在真实笔记本硬件可用。
- eth0：UP/carrier1/speed sysfs1000Mbps/full，Vantage interface显示up、MTU1500、真实运行地址、rx/tx约数百至千bps、errors0；注意 API `speedMbps` 为null（sysfs有1000，界面速率映射仍可优化）。Storage reports audit logs etc real SQLite。

## 真实硬件受控写入与回滚

1. 通过 Vantage 暂存 `interface.description.set` 将 eth0 描述 `WAN → WAN [Vantage hardware live test]`：risk low、1操作。
2. apply 返回 pending_confirm，confirm 成功 applied/warnings=[]；真实 API展示新描述，eth0仍UP、地址不变；guardd真实完成 commit-confirm/save/LKG。
3. 发起恢复描述 `WAN`：客户端经WSL到HTTP API收到空响应502，未发送confirm；guardd日志显示实际已成功应用并进入 PROBATION。因未确认，guardd在40秒probation到期时真实自动回滚（native commit-confirm canceled, attempts=1）到修改前测试描述。这验证了真实硬件的自动回滚路径，同时说明客户端传输错误不能当作“未应用”；生产异网/代理环境必须依赖幂等状态核对。
4. API数据库在该传输失败后仍短暂保留 pending_confirm，尽管 guardd已回滚；再次 confirm 返回409 CONFIRM_EXPIRED并触发本地状态核对，随后重新暂存恢复 `WAN`、apply pending_confirm、confirm applied/warnings=[]。最终 eth0描述为原始WAN、UP、地址10.233.0.190/16，API/guardd active。
5. 观察：guardd probation40s早于API confirmSeconds120；传输失败时会出现guard已回滚而API仍显示pending的窗口，直到过期或手动核对。后续可优化成API自动采样/缩短UI等待冲突并让客户端按变更ID核对；本次未改生产代码。

该真实硬件验收证明Vantage live部署、真实传感器/接口观测、受控写入、guardd确认与自动回滚可工作，也暴露了错误响应下客户端/API状态核对的重要性。未测试真实PPPoE上游、容器rootless、恢复或重启持久化。

## 后续真机深测与失联根因（同日）

- 在测试机将 `CONFIRM_SECONDS=40` 与 guardd probation40s 对齐。真实硬件完成完整 Vault 生命周期：创建禁用 `pppoe9`→认证引用替换→成对 MTU/MRU1480→删除，四步真实 apply/confirm applied，WAN观测脱敏，Vault密钥清理；真实硬件加密备份 READY、创建2918字节、verify1/1、下载与磁盘一致。
- 自动回滚测试期间测试机22/80短暂全部filtered，恢复后经 API/journal核实：测试应用的 `chg-98eea647-…` 最终 `reverted`、pending=None，guard状态ROLLED_BACK，eth0最终WAN/up。
- **根因**：真实硬件管理口eth0使用DHCP。VyOS日志显示回滚/描述提交触发 `interfaces_ethernet_eth0`，10:46:34 `DHCPRELEASE 10.233.0.190`，停止/重启eth0 DHCP client，DISCOVER/REQUEST后10:46:39续租/恢复DNS。修改接口描述并非纯元数据，VyOS会重新应用接口脚本，导致管理LAN短暂中断。之前把 description change 作为 low risk 不准确。
- **代码修正**：`interface.description.set` 对 ethernet/bridge/bonding 风险提升为 `high`，Summary明确“重新应用接口脚本…若为DHCP/管理口会释放并续租地址，SSH/HTTP可能短暂中断”；其它接口至少medium。Interfaces页描述编辑区增加显著警告：描述不是纯展示字段、DHCP/管理口可能断网、回滚也会重新应用接口。Go测试断言eth1 ethernet描述变更risk=high并含中断提示，前端typecheck/build通过。
- 测试结论：实机失联是管理接口重配置的预期副作用，不是用户更改或简单UI无API；guardd回滚和API历史40秒窗口在恢复后核对一致。生产操作应避免从同一管理连接无备用通道修改管理eth0描述。

## 真实硬件加密备份恢复演练（同日）

- 先确认 guardd 已回滚终态且停止 guardd，API仍active；以 root 分离 systemd unit `hw-vantage-restore.service` 运行：
  `vantage-ctl backup restore /config/vantage/backups/vantage-backup-20261230T104527Z-1f5bf32aadad.vngbak --yes --passphrase-file /config/vantage/env/vantage-backup.pass --state-dir /config/vantage/guardd`。
- 输出：snapshot `lkg-20261230T104503.768957347Z-88eef097.boot`、fingerprint `f31c6fa4…`、host created 10:45:27；`loaded and verified: yes (live capture matched the backup fingerprint)`、`confirmed: true`、`saved: true`、outcome `RESTORED`、service ExecMainStatus=0/Result=success。恢复生成了 old-config emergency snapshot；未修改 guardd LKG store/WAL。
- 期间真实硬件管理 SSH/API 保持可达；恢复完成后重新启动 guardd，Vantage API/guardd active、health live/ok、eth0描述WAN/UP、地址10.233.0.190/16。此次未写入NVMe原始设备，仅使用live overlay/运行配置；重启后live变更仍易失。
- Rootless Podman复检：真实硬件Podman5.8.8、newuidmap/newgidmap、fuse-overlayfs、runc存在，但pasta/slirp4netns/crun缺失；仅vyos有subuid/subgid，vantage-api无映射。因此保持容器管理禁用，不用host网络降级，rootless仍未完成。

## 重启验证与恢复后安全预演（同日更新）

- 此前按用户授权验证过 live 重启：确认重启后 `/config/vantage` 不存在、vantage-api/guardd inactive，live 临时部署、API key、备份口令与测试记录易失。用户强调 live 镜像本应易失，后续不再重复重启验证或以此打断测试。
- 重新部署最新静态 Vantage/guardd/ctl/前端（含 CONFIRM_SECONDS=40、接口描述 high 风险提示），通过运行配置临时 API key、无 save；恢复 root-only 备份口令，API/guardd active，UI200/live ok，备份 READY/retention5，WAN runtimeAvailable=true、sessionCreate/sessionDelete=true，eth0 WAN/up/MTU1500。
- 对 eth0 描述仅做 API 风险预演：暂存 `chg-14ad645b-c0db-4f11-b1f2-80e0ad5f4aaa`，返回 risk=high、summary 明示重新应用接口脚本/DHCP管理口释放续租/SSH-HTTP可能短暂中断；**未 apply，立即 discard**，状态 discarded，重新读取 eth0 仍 WAN/up，未触发接口重配。证明修复在真实硬件生效且安全预演不会中断管理。

## IPv6 防火墙写入与真实 LAN 流量验收（2026-12-30 晚，仅 190）

- **范围**：仅部署到测试机 `10.233.0.190` 的 live Vantage/guardd，生产 `10.233.0.1` 未部署、未重启、未修改。未写 NVMe。Vantage 生产前端另由用户反馈的纯文案清理部署过；本节 IPv6/watchdog 均不涉及生产。
- **LAN IPv6**：硬件管理口原仅 link-local。`rdisc6 eth0` 读到 RA 前缀 `fd2d:b:25b1::/64`、DNS `fd2d:b:25b1::1`；临时内核设置 `accept_ra=2/autoconf=1` 后系统又获得 RA/SLAAC 地址及默认路由。另以 `ip -6 addr add fd2d:b:25b1::190/64 dev eth0` 添加明确测试地址。以上均为内核临时状态，未写入 VyOS 接口配置。硬件地址 `fd2d:b:25b1::190` 与网关 `fd2d:b:25b1::1` 真实互 ping 通，Windows 宿主也可经 LAN IPv6 ping 通硬件。
- **写入能力**：IPv4/IPv6 共用无损规则模型；前端 IPv6 可选 `any/tcp/udp/tcp_udp/ipv6-icmp`，直接地址/CIDR、入站接口名、端口、连接状态、限速、ICMPv6 条件、日志、启停、编辑、删除、默认动作可写。对象组/接口组和未知叶子条件仍逐个只读。VyOS 路径白名单新增窄的 `firewall ipv6 <forward|input|output> filter default-action|rule <正整数>...`，同时收紧 IPv4/IPv6 校验；guardd 仍用原生回滚，rescue 规则保持 IPv4 管理面。
- **真实新增 ICMPv6 入站**：Vantage 暂存/应用/确认 `chg-30ad005b-…`（新增 IPv6 input #10，drop，协议 ipv6-icmp/icmpv6 type-name echo-request，TCP/IPv4 管理不受影响），API显示 applied。内核 nft `VYOS_IPV6_INPUT_filter` 出现对应 `icmpv6 type echo-request ... drop`，命中 counter packets4；Windows 与 WSL 到 `fd2d:b:25b1::190` 的 ping 从0%丢包变为100%丢包，IPv4 `10.233.0.190` ping仍通，硬件到网关 IPv6 ping仍通。
- **真实启停/编辑**：`chg-f7dc078d-…` 禁用后 ping恢复；`chg-3fb8b853-…` 重新启用后再次丢包；`chg-ffa5ab2c-…` 原地编辑为 accept 后 ping恢复，API显示 accept/enabled。均可独立核验的 applied 记录，无 pending。
- **真实 TCP 端口过滤**：硬件临时 IPv6 HTTP 监听 `:18081`，WSL `curl -6 http://[fd2d:b:25b1::190]:18081/` 原为 HTTP200。`chg-09929d64-…` 新增 IPv6 input #20 drop tcp destination port18081，应用确认后连接超时；`chg-8355da81-…` 删除该规则后 HTTP200 恢复。监听进程和日志已清理，端口无监听。
- **真实出站过滤**：`chg-4b6e35d1-…` 新增 IPv6 output #10 丢弃发往 `fd2d:b:25b1::1` 的 ICMPv6 echo-request，应用确认后硬件 ping 网关100%丢包；删除 `chg-553ce098-…` 后恢复。
- **默认动作**：`chg-89f5f01f-…` 将 IPv6 forward 默认动作 accept→drop，API确认 drop、nft 出现 `FWD-filter default-action drop`，`chg-a554606b-…` 恢复 accept。仅测试硬件，未做真实转发故障注入。
- **清理/恢复**：删除剩余 input/output 测试规则（`chg-e7567555-…`、`chg-553ce098-…`）；最终 API 显示 IPv4规则0、IPv6三条链规则0、默认均accept；Windows→硬件 ICMPv6、硬件→网关 ICMPv6 与 IPv6 TCP18081 均恢复。VyOS配置仅余空的 `firewall ipv6` filter 节点（forward 默认accept），无测试规则/描述；`pendingConfirm=None`、`staged=0`、服务 active。
- **真实浏览器**：headless Chrome 登录硬件 WebUI，防火墙 input 切到 IPv6，新建按钮可用，协议选项确为 any/tcp/udp/tcp_udp/ipv6-icmp（显示 ICMPv6），地址占位为IPv6示例。填写 tcp、eth0、`fd2d:b:25b1::190/128`、目的端口18082并提交，UI实际暂存 `chg-54a4f374-…`，标题“新增 IPv6 防火墙规则 #10”、risk=low、6条IPv6 ops，无页面/控制台错误；立即 discard 为 discarded，未应用路由器，最终 staged=0。截图 `e2e/artifacts/hardware-ipv6-rule-form.png`（构建产物，不提交）。
- **测试**：`go test ./internal/... ./cmd/...` 全通过；`npm test` 214通过/1跳过；`npm run typecheck`、`npm run build` 通过。

## 硬件 watchdog 启用与喂狗验收（同上，仅 190）

- 只读前置：`/dev/watchdog0` iTCO_wdt、`state=inactive timeout=30 nowayout=0`，systemd `RuntimeWatchdogUSec=0`、`RebootWatchdogUSec=10min`。
- 在 live `/run/systemd/system.conf.d/90-watchdog-test.conf` 写入 `[Manager] RuntimeWatchdogSec=30s`，`systemctl daemon-reexec` 返回0；没有重启/关机/内核挂起/故障注入，没有改 VyOS 配置或 NVMe。
- `watchdog0 state=active timeout=30 nowayout=0 identity=iTCO_wdt`；PID1 持有 `/dev/watchdog0`；systemd日志确认 `Watchdog running with a hardware timeout of 30s`。`WatchdogLastPingTimestampMonotonic` 在36秒连续采样内每约7.5–8.1秒推进，启用后观察约242秒（约8个周期）机器未复位；`boot_id`、PID1、uptime连续，SSH/frr/nginx/Vantage API/guardd/podman/vyos-configd均正常。IPv6测试全部完成并清理后再次核对仍为 active/30s。
- 选择30s：与驱动实际硬件 timeout30 一致，systemd按至少每半个周期喂狗，实测约7.5–8.1s；不改写硬件超时、不设nowayout。没有做真实卡死复位注入或重启后验证，因此仅证明“开启且PID1持续喂狗不误复位”，不证明故障复位/持久化。
- 持久化资产示例：[90-vyos-runtime-watchdog.conf.example](../deploy/go/90-vyos-runtime-watchdog.conf.example)。只作为维护窗口 opt-in 模板，**未自动安装生产**；`daemon-reload`不足以应用manager配置，需`daemon-reexec`或计划内重启；需确保镜像升级/启动钩子保留drop-in。190 live测试机重启后该运行时配置会消失，不会残留半配置。
