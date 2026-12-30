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
