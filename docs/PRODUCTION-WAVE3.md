# 生产缺口修复 · 第三波验收记录（告警直连 / 备份保留 / Source NAT）

日期：2026-12-29。基线第二波 `3edbe21`。仍只改源码、构建产物和文档，**未部署或修改生产/隔离实验机**。

## 1. 任务表

| 任务 | 负责 | 结果 |
| --- | --- | --- |
| E1 guardd 直接事务状态告警桥接 | firewall-dev | 完成。API socket新增严格只读 status，alerts直接观测回滚/RESCUE_HOLD/COMMITTED并去重/降级 |
| B2 加密备份批处理与保留 | runtime-dev | 完成。backup run/list/verify-all/prune、原子manifest、锁、失败不清旧、只删自有受管文件 |
| N2 Source NAT完整只读模型 | router-dev | 完成。全部源NAT规则与多WAN摘要只读输出，不新增任何source写入 |
| U3 第三波前端 | ui-dev | 完成。告警直连状态/降级、Source NAT只读表与准确文案、备份CLI只读说明 |
| V3 Captain总验收 | lead | 全量Go/vet/gofmt、类型检查/build、原生E2E18/18、Linux CLI帮助与提交 |

## 2. 告警直接读取 guardd

第二波限制是API进程只能通过DB审计间接推断回滚。本轮已补齐：

- guardd **API peer socket** 新增严格只读 `status`；仅返回白名单字段：state、txId、origin、active、operationSummary、error/reason、retries、deadline/createdAt/appliedAt、remainingSeconds、confirmMinutes。路径经脱敏、控制字符清理、长度有界。不返回fingerprint、snapshot路径、baseline、bootId、配置内容。
- 写入面保持原样：API socket仍只允许 apply/confirm/rollback（origin=api）；`status`携带任何写字段会被拒绝；未授权peer在IPC层被拒；admin socket的rescue/adopt/restore/restart等不会开放给API。
- alerts worker每轮读取只读状态（短超时1.5秒、64KiB上限、dial可注入）；优先 `ALERT_GUARD_SOCKET`，其次已有 `VANTAGE_GUARD_SOCKET`，默认`/run/vantage/guardd-api.sock`；`off/disabled/none`或direct模式会明确标未启用。
- 事件映射：`RESCUE_HOLD → guard.rescue_hold (critical)`，`ROLLED_BACK → guard.rolled_back (warning)`，`COMMITTED → guard.committed (info，默认最低warning不发送，调低可接收)`。事件键 `guard:<txId>:<state>`，持久去重，重启/重复轮询不重发。
- 与数据库信号去重：直接回滚告警后冷却窗内抑制同一audit/change重复回滚；DB先告警则抑制近窗重复ROLLED_BACK，但RESCUE_HOLD仍升级critical；`change.apply_failed`不被抑制。
- 读取失败不崩溃也不伪造：旧guardd返回FORBIDDEN→unsupported_status，超时/不可达/超长/畸形等记录分类lastError并回退DB信号；保留上次成功观测值，但界面标“最近一次观测（非实时），不代表当前状态或已恢复”。状态回到IDLE只更新observedState，**不会伪造恢复告警**。
- `GET /api/alerts/status`与`POST /api/alerts/check`现返回 `signals.guarddStatusReadable/guarddSupported/guarddLastError/guarddSource/lastGuardCheckAt/lastGuardSuccessAt/observedState/sources/note`。界面显示直连徽标、当前/最近状态、事务ID、origin、retries、摘要/错误原因、截止与剩余确认时间；降级时明确显示回退来源与旧值非实时。
- 测试：guardd真实IPC授权/拒绝/只读不泄字段/参数化status拒绝；状态序列去重与重启；COMMITTED最低级别；超时/超长/畸形/旧版/不可达降级；直接与DB双向去重但apply_failed保留；alerts 22项及guardd/ipc/config全通过。

**仍未做**：邮件/Telegram等原生适配器；当前是HTTPS通用Webhook+HMAC，可由接收端转接。状态回到IDLE不发送恢复通知是刻意设计。

## 3. 加密备份批量执行与保留（B2）

保留既有 `create/verify/restore`，新增：

```text
vantage-ctl backup run --output-dir DIR --keep N [--prune] [--prefix NAME] [--snapshot NAME] [--passphrase-file PATH] [--state-dir DIR]
vantage-ctl backup list --output-dir DIR
vantage-ctl backup verify-all --output-dir DIR [--passphrase-file PATH]
vantage-ctl backup prune --output-dir DIR --keep N
```

- `run`：复用同一AES-256-GCM/scrypt `Create`，生成 `<prefix>-UTC时间-随机12hex.vngbak`，0600原子写入；`--keep 1..1000` 必填；只有显式 `--prune` 才在新备份成功且manifest落盘后清理超出最新N的旧备份。不带prune绝不删除。失败绝不清理旧备份。
- manifest：目录 `.vantage-backup-manifest.json` 0600，仅记录名称/大小/创建/源快照/fingerprint/hostname/格式版本，临时文件+fsync+rename原子更新；无口令、密钥、明文或密文。读取严格限制类型/权限、大小、版本、命名、条目上限；损坏时run/prune拒绝，不降级为扫描删除。
- 保留安全：只删**manifest记录 + 严格自有命名 + Lstat普通文件非symlink + VNGBKUP1 magic** 三项均满足的旧备份；外来文件、未入manifest的.vngbak、坏magic、symlink/目录/设备绝不删除。输出列明kept/pruned/skipped。
- 锁：`.vantage-backup.lock` O_EXCL 0600防并发run/prune；Unix仅清理PID已不存在的陈旧锁，活PID或可疑锁fail closed；Windows不自动清陈旧锁并在文档说明。
- `list`无需口令不写文件，只展示已认证前可公开的格式头元数据并标出INVALID；外来文件忽略，symlink只计skipped不跟随。
- `verify-all`纯内存逐文件认证解密，退出码0仅当至少一个有效且无失败；失败/无备份/错误为1，用法或缺口令2；错误统一泛化不泄口令。
- 测试：42个backup顶层测试，覆盖率80.1%；新增轮转/失败不清理/无prune不删除/外来与symlink/缺损坏manifest拒绝/并发锁/list与verify-all/CLI端到端；Linux交叉编译并在WSL真实内核实测Unix锁/符号链接用例。
- 文档 [ENCRYPTED-BACKUP.md](ENCRYPTED-BACKUP.md) 第7节给出systemd service+timer与cron/rclone/rsync示例，**仅文档示例，未安装任何timer/cron，未做真实离机链路或真实VyOS恢复演练**。备份状态目前是CLI/manifest，不是Web API，前端只提供管理员只读命令说明卡，不执行命令、不存口令。

## 4. Source NAT与多WAN只读观测（N2/U3）

真实生产只有source NAT masquerade，第二波前页面只能看到第一条。本轮新增独立只读模型，不改变原DNAT可写模型：

- `NatData`保留旧 `rules[]`（目的NAT）、`masquerade`；新增 `sourceRules[]`、`sourceReadOnly`、`sourceSummary`、`sourceNotice`。
- 每条Source NAT含：id、description、enabled（禁用仍列出）、log、outboundInterface/kind(name|group)、inboundInterface/kind、source/destination addresses/ports/groups、protocol、translationAddress（如masquerade/固定地址）、translationPort、readOnly/readOnlyReason、unsupported字段/结构代码。复杂地址池、端口转换、接口组、hairpin、destination.exclude、load-balance等不能结构化的项保留规则并标unsupported，不丢规则、不打印值到unsupported代码。
- `sourceSummary`统计total/enabled/disabled/masquerade/withUnsupported，以及启用规则的出站接口/组用于多WAN概要。多WAN摘要是配置来源摘要，不替代内核路由可达性/拨号健康判断。
- 全链路拒绝source NAT写入：Operations/Diff/Prepare仍仅destination NAT；guard白名单也只允许destination。
- 前端NAT页文案改为“管理端口转发，只读查看源 NAT 与多 WAN 摘要”；旧“出站SNAT”只读tile改为准确MASQUERADE摘要。有live数据时新增Source NAT只读卡：完整字段chips、禁用/日志/MASQUERADE/锁/未知属性原因，**卡内0按钮0开关**，不提供启停/删除/新增。多WAN摘要仅当启用的出站接口/组非空才显示；空源规则显示“未发现”。演示/旧后端缺字段则隐藏区块，不伪造。
- 测试：生产形态7条源NAT fixture（禁用/启用、pppoe0/1、source group、固定地址+端口范围、地址池不支持、hairpin、未知出站写法），确认全列、unsupported枚举、summary，及JSON/cross-role；UI契约mock截图校验直连/降级/旧后端、NAT只读卡与备份说明。

## 5. 验证与边界

- `go test -count=1 ./internal/... ./cmd/...`：全部通过；`go vet`、`gofmt`干净。
- `npm run typecheck`、`npm run build`通过；Node旧demo E2E18步通过；最终原生Go二进制+最终前端 **E2E 18/18，0 console/page/HTTP错误**。
- Linux `vantage-ctl backup help`实测输出新命令；Go build生成Linux静态三件套和Windows API测试二进制。
- 真实生产/lab未部署；真实guardd直连状态在Linux生产/隔离环境才产生，本轮Windows界面用最终signals契约mock覆盖直连、降级、旧后端；N2真实live数据也未连接，使用最终契约mock验证。
- 后续可选：原生邮件/聊天平台适配、Web备份状态仪表盘、Source NAT/多WAN写入仍不做（只读有意；真实Source NAT策略变更风险较高）、PPPoE拨号管理、IPv6防火墙写入。
