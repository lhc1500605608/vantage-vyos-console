# 生产缺口修复 · 第四波隔离 lab 实测

日期：2026-12-29。仅在隔离 Hyper-V VyOS lab 更新并验收；生产未触碰。Webhook 是唯一外发通道，没有新增邮件/聊天适配器。

## 1. 部署

- Hyper-V VM `vyos` 已由用户重启并切到内部 `VantageLab` 交换机。因原静态地址 `172.27.47.200/20` 与新交换机 `172.31.250.0/24` 不匹配，临时通过控制台给 guest `eth0` 加运行时地址 `172.31.250.200/24` 后恢复 SSH；该地址未写入持久配置。
- 通过主机→lab SCP 更新 Linux 静态二进制 `vantage-api`、`vantage-guardd`、`vantage-ctl`；旧三件套仅暂存于 lab `/tmp/vantage-old-wave3`，验收后清理。API 仍按既有 lab env 绑定 `172.27.47.200:8787`，在 guest 内本地验收。
- guardd/API 重启 active，guardd版本1.0.0-phase1、pid2868，state IDLE、LKG `lkg-20261228T083228...baseline.boot`、probe failures0/5，socket权限/历史数据保持；API health live ok。

## 2. 真实采集结果与修复

认证后实际调用 API（Windows Go API 不参与，均为 lab Linux 新二进制）：

- **guardd 直连状态**：`POST /api/alerts/check` → `guarddStatusReadable=true, guarddSupported=true, guarddLastError=null, guarddSource=guardd_direct, observedState.state=IDLE, active=false, origin="", txId="", observedAt` 为真实 epoch ms。证明 API peer只读status可用；Webhook未配置时enabled/worker=false符合默认关闭。
- **接口**：`eth0 origin=config+runtime, operStatus/up, operState=up, carrier=true, addresses=[172.27.47.200/20,172.31.250.200/24,fe80...] rxBytes=27642257,txBytes=211018`；运行态自动发现 runtime-only `lo`、`pim6reg`，真实累计计数/地址来自内核，而不是配置猜想。
- **内核路由**：`routeTableAvailable=true`，实际返回 connected `172.27.32.0/20`、`172.31.250.0/24`，kernel/local/broadcast项、IPv6 link route等。
- **主机健康**：真实 memory 60.45%、root/config分区5.48%、load [0.08,0.03,0.01]、CPU cores8、内存总量/已用/swap、采集时间；无温度传感器/EDAC时保持 null/[]并报明未采集，不造值。
- **服务状态实测 bug 并修复**：首次 lab `/api/system` 报 `ssh=stopped, systemd: ssh.service inactive`，但SSH实际正常；原因是VyOS使用模板实例 `ssh@default.service`，旧采集只看 `ssh.service`。修复：live API collector显式追加 `ssh@default.service`，状态汇总优先已观测active/degraded实例，保留模板only兼容。重新构建并更新 lab API后实际返回 `ssh=running, systemd: ssh@default.service active=active/running`。新增 `go/internal/router/ssh_service_test.go` 回归。
- **DHCP/DNS**：lab无DHCP池/租约，`leaseSummary.available=false`且所有计数/utilization为null；无DNS上游空列表，不再显示假0或健康。
- **终端**：leaseAvail=false, neighborAvail=true；从真实邻居表发现主机 `172.31.250.1`，来源neighbor，不虚构其他设备。
- **Source NAT/防火墙**：当前lab配置无源NAT/过滤规则，分别返回空规则+sourceReadOnly=true+notice、IPv4/IPv6各链0；没有伪造规则。

## 3. 真实 LKG 加密备份与离机校验

全部在 lab 原有 guardd LKG 上执行，未做恢复/配置变更：

- 生成 root-only随机临时口令文件（lab `/tmp`，验收删除），执行 `vantage-ctl backup run --output-dir /tmp/vantage-backups-lab --keep 2 --prune` 三次。
- 每次生成 `.vngbak`（3244字节），保留后仅2份、manifest0600 809字节、密文文件0600，均root:root；每次源快照为 `lkg-20261228T083228...baseline.boot`，嵌入真实fingerprint。
- `backup list` 无需口令显示2份有效、0无效、0跳过；`backup verify-all`认证解密2份：`ok=2 failed=0 skipped=0`。
- 通过SCP把密文复制到Windows主机，SHA-256与lab一致（`30d6d738...db4efda`）；再在 WSL Kali Linux 用最终静态 `vantage-ctl backup verify`（口令经stdin传入，不写Windows临时口令）验证通过：snapshot/fingerprint/hostname/created、原生config字节2523、密文3244、AES-256-GCM/scrypt N32768 r8 p1；输出nothing written/changed。主机临时密文已删除。
- 临时 backups、manifest、passphrase及旧二进制备份均从lab `/tmp`删除。**未执行 restore**，因为这会真实重载实验机配置；完整恢复演练仍保留为独立维护窗口事项。

## 4. 代码提交

本轮实测产生一个修复提交：VyOS模板SSH实例检测。此前1dab19f已包含三波实现。未部署生产。
