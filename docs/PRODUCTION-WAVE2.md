# 生产缺口修复 · 第二波验收记录（告警与加密备份）

日期：2026-12-29。基线第一波 `c9f3206`。本轮仍只修改项目源码/文档并在本机测试，**不部署生产、不连接或修改真实路由器**。目标是补齐第一波遗留的运维闭环：异常主动通知、可验证加密备份与离线恢复工具。

## 1. 任务表

| 任务 | 负责 | 结果 |
| --- | --- | --- |
| A1 外发告警后端 | firewall-dev | 完成。新 `internal/alerts`、环境配置、SQLite持久队列、主机阈值与变更失败信号、Webhook签名/重试/冷却、admin API |
| B1 可验证加密备份 | runtime-dev | 完成。新 `internal/backup`、`vantage-ctl backup create/verify/restore`、原生LKG只读选择、加密/完整性/恢复安全测试 |
| A2 告警运维界面 | ui-dev | 完成。系统页仅管理员独立卡片，状态/通道/阈值/队列/历史/测试/立即采样，旧后端优雅降级 |
| V2 Captain集成验收 | lead | 全量 Go 测试/vet/gofmt、类型检查/build、原生Go E2E、Linux CLI帮助与备份测试复核，提交推送 |

## 2. 外发告警（A1/A2）

### 配置：只来自 root 可读 API env，不从浏览器接受任意 URL

`deploy/go/api.env.example` 已补充注释。默认全部关闭：

- `ALERT_WEBHOOK_URL`：空=禁用；必须 HTTPS，仅回环允许 HTTP 供本地测试；不允许 URL 内嵌用户名/密码。
- `ALERT_WEBHOOK_SECRET`：可选HMAC密钥，接口/日志不回显。
- `ALERT_MIN_SEVERITY`：`info|warning|critical`，默认warning。
- `ALERT_MEMORY_PERCENT=90`、`ALERT_DISK_PERCENT=90`、`ALERT_TEMP_C=80`：主机阈值。
- `ALERT_COOLDOWN_SECONDS=900`、`ALERT_INTERVAL_SECONDS=60`、`ALERT_TIMEOUT_MS=5000`。
- `ALERT_RETRY_BASE_SECONDS=5`、`ALERT_RETRY_MAX_SECONDS=300`、`ALERT_MAX_ATTEMPTS=8`。
- `ALERT_INSTANCE` 默认 `ROUTER_SITE`。

配置校验拒绝非法阈值/区间/URL scheme/凭据URL；alert worker 默认关闭时不访问网络、不空转。

### 投递格式与可靠性

- JSON payload：`id,event,severity,title,message,instance,hostname,timestamp,metadata`。
- 可选签名头：`X-Vantage-Event`、`X-Vantage-Timestamp`（Unix秒）、`X-Vantage-Signature: sha256=<hex(HMAC-SHA256(secret, timestamp+"."+rawBody))>`。接收端应校验常数时间比较、时间窗重放限制并按事件ID幂等去重。
- 标准库HTTP客户端；总超时、响应最多读取8KiB后丢弃；重定向仅允许同源同scheme且最多2次；跨源/降级/循环直接永久失败不访问目标。
- 429/408/5xx/网络/超时进入重试，指数退避有上限并尊重有限 Retry-After；2xx送达；其他4xx/3xx永久失败；最大次数后失败。
- `last_error`只保留安全摘要，不含URL query、secret或上游响应体；管理API返回的URL也脱敏到 scheme://host/… 并标注是否隐藏query、是否签名。

### 持久队列与告警源

新增的SQLite表仅 `alerts_deliveries`、`alerts_conditions`、`alerts_state`，不改其他模块schema。pending投递重启后继续；`event_id`主键防重复入队。

- **主机阈值**：worker 用已交付的只读 hostfacts 采样；内存使用率、根与 `/config` 磁盘使用率、最高温度、EDAC不可纠正错误（>0为critical）。只在跨越阈值后通知，持续期间按冷却/提醒策略避免风暴；恢复正常发recovery（仅当之前实际通知过，且满足最低等级）。读取失败/unknown既不伪造正常也不伪造恢复。
- **变更/回滚信号**：从现有只读SQLite `audit_log` 中 `change.apply_failed`、`change.reverted(result=failure)` 及 `changes.status=reverted` 推导。`rolled_back` warning，应用失败/回滚失败 critical；首次运行以历史水位为基线，避免旧记录重放。
- **已知边界（已由第三波补齐）**：第二波交付时 guardd 的 API socket 只接受 apply/confirm/rollback，status仅管理员socket可见，因此当时 API 只能间接从DB信号推断。第三波已在API socket加入严格只读status并让告警直接观测RESCUE_HOLD/ROLLED_BACK/COMMITTED及去重，详见 [PRODUCTION-WAVE3.md](PRODUCTION-WAVE3.md)。

### 管理API与界面

均挂载在现有认证/CSRF/RBAC 中间件下且要求管理员：

- `GET /api/alerts/status`：enabled/configured、脱敏channel、签名是否启用、阈值、冷却/超时/采样间隔、重试策略、instance/hostname、workerRunning、lastCheckAt、activeConditions、最近投递≤50、queue pending/failed、signals来源及guardd边界说明。无secret/query。
- `POST /api/alerts/test`：同步发送测试告警并返回实际投递结果（eventId/status/attempts/httpStatus/lastError等）。未配置返回 `503 ALERTS_NOT_CONFIGURED`；投递失败仍是200的 TestResult，使界面能区分已尝试但通道失败。
- `POST /api/alerts/check`：立即进行一轮只读采样/信号检查并返回StatusView，供“立即采样”按钮/测试使用。
- 写测试/采样动作进入审计（`alerts.test`/`alerts.check`），不写secret。
- **界面**：侧栏不变（原E2E管理员19个侧栏链接）；`SystemPage` 仅管理员挂载新版Go存在 `meta.features` 时的独立“生产运维告警”卡片。展示通道摘要、阈值/策略、后台运行状态、队列、活动条件、最近10条投递（API最多50）；“发送测试告警”“立即采样”有loading、禁用、成功/失败/待重试内联结果与toast。配置只读展示并要求管理员修改root env；不提供浏览器任意URL输入。旧Node无 `meta.features` 时不自动请求，空态解释；非管理员不挂载也不请求admin端点。

## 3. 可验证加密备份（B1）

完整手册见 [ENCRYPTED-BACKUP.md](ENCRYPTED-BACKUP.md)，本轮实现摘要：

```text
vantage-ctl backup create --output FILE [--snapshot NAME] [--passphrase-file PATH] [--state-dir DIR] [--force]
vantage-ctl backup verify FILE [--passphrase-file PATH]
vantage-ctl backup restore FILE --yes [--passphrase-file PATH] [--state-dir DIR] [--socket PATH]
vantage-ctl backup help
```

- 备份对象是 guardd 持久LKG的**原生 `.boot`配置**或指定保留LKG快照，不是脱敏文本；内嵌manifest记录源fingerprint和原生配置SHA-256。
- v1格式 `VNGBKUP1` + headerLen + header JSON + AES-256-GCM密文/tag。scrypt默认N=32768,r=8,p=1，每文件随机salt/nonce；算法/版本/KDF参数/源指纹/时间等header全部作为AAD，篡改head、密文、追加、截断、错口令均被拒。读取KDF参数有上下界/内存上限防解封DoS。
- `--passphrase-file` 优先（普通文件、调用者拥有、Unix组/其他无权、不跟随symlink）；`-`从stdin；其次环境变量；TTY无回显；命令行明文口令flags明确拒绝。口令12–1024字符。输出/错误不打印口令、明文或密文。
- `create` 仅内存处理明文，原子写目标0600，默认不覆盖已有目标（需`--force`）；不生成未加密临时文件。
- `verify` 纯内存校验，不需要root，不写文件，只输出安全元数据。
- `restore` 必须Linux root、`--yes`；WAL不能有活跃事务，guardd admin socket若应答则拒绝，socket存在但无响应/权限不明也fail-closed。恢复前先保存当前原生配置紧急快照（优先Store的`tx-pre-restore-*.boot`0600，不改LKG manifest；Store不可用则root-only `backup-emergency/`原子文件）。解密目标仅root0700目录内0600暂存，`vyos.Backend.LoadCommit → 实时Capture指纹比对 → 匹配后才Confirm → Save`，用后即删。指纹不符绝不确认目标备份并尝试恢复紧急快照；若紧急恢复也无法验证，明确报告路径并需人工处理。成功后不修改guardd LKG/WAL。
- 离机：密文自包含，管理员可用现有scp/rsync/rclone/对象存储工具复制到NAS/远端；不集成云SDK，不包含Vantage SQLite/Vault密钥/租约等。文档给出周期留存、口令分离、定期verify、恢复演练建议。
- **明确未真机验证**：真实VyOS上的`backup restore`未执行，仅通过可注入fake backend测试调用顺序/失败安全、Linux交叉编译与WSL真实内核单元测试；创建源真实依赖隔离VM此前已有的原生LKG，仍需在实验VM做完整“创建→离机复制→校验→停止guardd→恢复→重启”演练后才能作为生产恢复放行依据。

## 4. 验收结果

- `go test -count=1 ./internal/... ./cmd/...`：**全部通过**，含新增 alerts 17项、backup 32个顶层测试+CLI测试+guard ReadSnapshot，覆盖率backup 83.3%；全量 `go vet`、`gofmt`干净。
- alerts：HMAC/payload/脱敏、同源重定向、跨源拒绝、429/5xx退避/上限、4xx永久失败、超时、重启pending继续、disabled、冷却/恢复、unknown不假恢复、审计/变更水位去重均有测试；HTTP测试覆盖管理员权限/CSRF/503/状态/test/check与模块关闭无goroutine泄漏。
- backup：AES-GCM/scrypt轮转随机性、错误口令、header/密文/salt/nonce/tag篡改、追加/截断/畸形/超限、KDF DoS上界、0600原子写/force/拒绝明文口令flag、restore成功事件顺序及每一步失败不误confirm、活跃WAL/ guardd运行/非root拒绝等均通过；Linux amd64三包测试在WSL内核执行通过。
- UI：`npm run typecheck`、`npm run build`通过；旧Node E2E18步通过；原生Go最终bin E2E **18/18，0错误**。A2自建浏览器场景覆盖真实Go API+本地webhook测试告警 delivered/failed/pending、未配置503、立即采样、旧Node零自动探测、viewer零admin请求，侧栏19项与系统日志tabs保持；截图见 `e2e/artifacts/a2-alerts-*.png`（mock富状态仅用于界面验证）。
- 生产仍未部署新版本；要启用告警需在root API env配置HTTPS Webhook并重启，真实出站网络/接收端签名验证需部署后验收；要创建离机备份需实际运行guardd LKG的隔离/生产机。

## 5. 仍待后续（不冒称完成）

- guardd `ROLLED_BACK/RESCUE_HOLD` 直接事件桥接原为第二波遗留；第三波已实现，见 [PRODUCTION-WAVE3.md](PRODUCTION-WAVE3.md)。
- 内置邮件/聊天平台适配器与告警静默/维护窗口；目前通用HTTPS Webhook+HMAC，可由接收端转接。
- 自动定时备份调度/目标上传/保留清理、备份管理界面；当前是安全CLI+管理员外部复制方案。
- source NAT/双WAN/PPPoE完整管理与IPv6防火墙写入仍为后续产品功能。
