# 生产加固记录（2026-12-30，目标续期第六阶段）

范围：在用户“更新目标，继续执行”授权下，对已部署的生产 Vantage 做 P0 加固。未主动断开/重拨 pppoe0 或 pppoe1，联通线未修改；未执行生产配置恢复。

## 1. 暴露的 VyOS API key 轮换

风险来源：前次只读审计命令意外回显旧 VyOS HTTPS API key；Vantage 初始部署复用了该 key。本次用双 key 过渡，全过程不回显任何 key 值。

1. 只读核对 `vyos-client`：VyOS 原生容器（host network，监听 `10.233.0.1:8443`），环境 `VYOS_API_KEY` 与 `service https api keys id vyos-client` 使用同一旧 key。配置源在 VyOS container 配置树，boot 时生成 unit。
2. 生成新的 256-bit 随机专用 key，新增 `service https api keys id vantage-api`，保存配置；等待 VyOS HTTP API 完成后验证新 key 可读取配置。
3. 原子更新 `/config/vantage/env/api.env` 的 `VYOS_API_KEY`（保持 root:vantage-api 0640），重启 Vantage。验证 API/guardd 正常，管理员登录 `/api/wan` 实时读取两条会话且 connected。
4. 为容器生成第二把新随机 key：`vyos-client-v2`，并将容器环境 `VYOS_API_KEY.value` 更新为新 key；configd 重建/重启 `vyos-client`。容器实际 env 已含新 key、不含旧 key，服务 active，8443 有响应。
5. 从 VyOS 配置删除旧 `service https api keys id vyos-client` 并保存。等待 VyOS API reload 后验证：
   - 旧 key 读取配置返回 401，确认已撤销；
   - `vantage-api` 与 `vyos-client-v2` 两把新 key 均可认证；
   - API、guardd、nginx、vyos-client 全部 active；
   - Vantage `/api/wan` 实时会话 pppoe0/pppoe1 均 connected。
6. 最终仅保留新标识 `vantage-api`、`vyos-client-v2`；临时轮换状态/旧配置备份/脚本已删除，未写入仓库或报告。

## 2. 管理员凭据与 MFA

- 管理员初始密码仍为部署时生成的随机强密码，只在生产 `api.env`，从未在报告/聊天中回显。
- 真实登录后检查：`role=admin`，`mfaEnabled=false`，`/api/auth/mfa` 返回 `available=true, enabled=false`。
- MFA/TOTP 绑定必须由用户自己的认证器扫码并提交动态码，不能由管理员/脚本代替。请在 `http://10.233.0.1/` 登录，进入“账户安全”，修改初始密码并启用 TOTP，离线保存恢复码。
- 在 MFA 启用前，不应把该管理端口暴露到不可信网络；当前只绑定管理 LAN `10.233.0.1:80`。

## 3. 生产加密备份

配置（仅 root 可读）：

- `/config/vantage/env/guardd.env` 增加：`VANTAGE_BACKUP_DIR=/config/vantage/backups`、`VANTAGE_BACKUP_KEEP=14`、`VANTAGE_BACKUP_PASSPHRASE_FILE=/config/vantage/env/vantage-backup.pass`。
- 口令文件为随机 32 字节（64 hex）内容，root:root 0600。guardd unit `ProtectHome=true`，故不放 `/root`，也不把口令写入 API env/仓库/报告/聊天。
- 重启 guardd 后 `/api/backups/status` 由 `DISABLED_NOT_CONFIGURED` 变为 `READY`、retention14、restorePolicy=cli-only。

真实管理员 API 验证：

1. `POST /api/backups/run`：创建 `vantage-backup-20261230T065143Z-ff02e9d948e2.vngbak`，12759 字节，kept1/pruned0。
2. `POST /api/backups/verify`：`ok=true,total=1,passed=1,failed=0`。
3. `GET /api/backups/download/<name>`：HTTP200、application/octet-stream、12759 字节、magic `VNGBKUP1`，下载副本与 guardd 原密文逐字节一致，SHA-256=`74f6f95f40678052d759090973e4187f10c68e419c10f2ad3a6a6377e84047c8`；响应未匹配任何 API/管理员/数据 key。
4. 权限：备份目录0700 root:root；密文、manifest、口令文件均0600 root:root。
5. 生产备份已保留为真实加密备份；**恢复会重载生产配置，本次没有执行生产 restore**。恢复仍仅 CLI 并需维护窗口。请管理员将口令文件离线安全备份到 root-only 介质；丢失口令将无法解密备份。
6. **生产定时加密备份已启用**：安装 root-only `vantage-backup-schedule.service`（oneshot、UMask0077、`NoNewPrivileges`、`ProtectSystem=strict`、只读 guardd/env、仅备份目录可写、300s超时）调用 `vantage-ctl backup run --output-dir /config/vantage/backups --keep 14 --prune --passphrase-file /config/vantage/env/vantage-backup.pass`；口令仅以 root-only 文件路径传参，不出现在命令行值。`vantage-backup-schedule.timer` 每日03:30 UTC +最多10分钟随机延迟、Persistent=true、Accuracy1min。已手工触发 service 成功（Result=success，退出inactive oneshot为正常），生成第二份12759字节 `.vngbak`，manifest tracked=2/pruned0；timer active，下次2026-12-31 03:37:26 UTC。两unit已复制到 `/config/vantage/systemd` 并追加到 boot hook managed block（仅一次），`sh -n`通过；timer/guardd/API active。此为 root systemd 定时任务，不是可编辑的 Web 调度策略页面；自动运行待下一个计划点观察。

## 4. 持久化、watchdog 与审计

- 持久化：保留原 VyOS `/config/scripts/vyos-postconfig-bootup.script` 全部现有内容与 RustDesk 自定义规则；仅在末尾追加唯一的 `# BEGIN VANTAGE GO SERVICES ... # END` 幂等段，boot 后恢复 unit、enable --now guardd/api。`sh -n` 语法通过，原脚本备份在 `/config/vantage/systemd/vyos-postconfig-bootup.script.orig` 与 root-only `/root/vantage-postconfig-bootup.before-vantage`。没有实际重启验证；升级/重启持久性代码路径已安装，仍需未来维护窗口重启确认。
- 硬件 watchdog 只读评估：`/dev/watchdog0` 为 `iTCO_wdt`，sysfs state=inactive、timeout=30、nowayout=0；systemd `RuntimeWatchdogUSec=0`，`RebootWatchdogUSec=10min`。当前 guardd 依赖自身 systemd notify 软件 watchdog，不会在整机内核挂死时自动由硬件复位。**未在本次在线启用硬件 watchdog**；建议维护窗口设置 `RuntimeWatchdogSec`（例如60s）并验证驱动/硬件支持、正常启动和人为卡死后的复位、guardd rescue 可达后再固化。不要在生产高峰直接启用。
- 审计澄清：历史误报 MTU 记录 `chg-8786c8f8-93cf-48d7-80bd-2954aa21a410` 的原始 status 仍为 applied，未篡改；通过 SQLite `changes.note` 追加“生产核实标注，非原始执行结果：VyOS 返回 ERROR_COMMIT，配置实际未变，旧 guardd 误报 applied，不得作为成功依据”。API 历史已包含该说明。新 guardd/API 已修复为 APPLY_FAILED/ROLLED_BACK，后续不会再如此误报。

## 5. 当前仍待用户/后续处理

- 用户首次登录改随机密码、绑定 TOTP 并保存恢复码。
- 可选：配置 HTTPS webhook 及 HMAC secret；目前告警未启用。
- 维护窗口验证重启持久化与硬件 watchdog；真实生产 restore 演练。
- 功能缺口：多线负载/分流写入、IPv6 防火墙实际写入、Web 可编辑备份调度；Vault PPPoE 生命周期与成对 MTU/MRU、rootless Podman 已落地（见 [Rootless 落地结果](ROOTLESS-PODMAN-ASSESSMENT.md#落地结果真实硬件-102330190)）。
- 真实硬件后续发现并同步生产：API `CONFIRM_SECONDS=40` 与 guardd probation40s 对齐，避免历史/UI显示120s过期pending；接口描述写风险提升（ethernet/bridge/bonding high）并增加DHCP管理口断线警告；生产已部署最新 API/guardd/ctl/前端并重启两服务，API/guardd/nginx active、UI200/live ok，两线未触碰。
