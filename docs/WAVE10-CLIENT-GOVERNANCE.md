# 第十阶段：终端治理与在线历史报表（2026-12-31）

范围仅测试机 `10.233.0.190`。生产 `10.233.0.1` 未访问、未修改；未重启测试机、未写 NVMe 裸盘；保留用户主题、头像、PushPlus、WebDAV 与 DNS 运行配置。本轮测试结束后所有测试策略、元数据、临时命名空间、地址别名和运行时 NAT 均已清理。

## 1. 终端限速与分时段断网

### 能力与接口

- `GET /api/clients/policies`：已登录读取策略及运行状态（`synced`/`pending`/`waiting`/`error`）、是否正在限速、是否处于时段断网、下次时段边界。
- `PUT /api/clients/policies/{clientId}`（admin/operator）：`{uploadKbps,downloadKbps,scheduleEnabled,windows,timezone}`。速率单位 kbps，`0` 不限，其他为 `64–1000000`；最多 24 条策略。`clientId` 支持 `mac:<mac>`、`ip:<ip>` 及现有 demo 标识。
- 时段 `windows:[{days:[1..7],start:"HH:MM",end:"HH:MM"}]`，ISO 星期（周一=1），最多 8 组；`end <= start` 表示到次日结束；按策略选择的 IANA 时区计算；最多 24 条。`scheduleEnabled` 是断网开关，命中窗口才阻断转发；其余时间放行。
- `DELETE /api/clients/policies/{clientId}`：保留清理墓碑，策略引擎回收 Vantage 创建的 QoS/规则后才删除记录。写操作沿用同源 + `X-Vantage-Client: web`，并写审计 `client.policy.update/delete`，自动提交写 `client.policy.apply`。
- UI：终端抽屉“限速与时段”打开配置，上传/下载 kbps、断网开关、多时段星期与跨日、时区、运行时徽标；终端卡片显示限速/时段状态。仅在保存或状态变化时显示必要提示/错误。

### 自动执行与安全边界

- API 进程内策略引擎启动立即及约每 10 秒对账；保存/删除会立即唤醒。变更仍通过 `guardd` 的受限 API socket 提交 commit-confirm 并确认保存。发现已有其他待确认事务时等待，避免与用户变更交叉。
- 限速使用 VyOS QoS `policy shaper`（HTB + fq_codel、精确 class ceiling），不使用丢包式 `limit` 冒充限速：
  - 下载：在终端的观测接入接口（如 LAN/bridge）egress，按目的 IPv4 匹配；
  - 上传：在默认 WAN 出口（`/api/wan` 的 `defaultEgressInterfaces`）egress，按来源 IPv4 匹配；多出口时各自限速；
  - 同接口（硬件 190 单口路由）合并为一个策略，两个方向分成独立 class。根 HTB 速率下限 10 Gbps，仅作为软件总容量，避免限制其他未分类终端；每客户端 class `rate/ceiling` 均为所选上限。
  - 仅支持 IPv4 限速；IPv6-only 终端保持 `waiting` 并返回“需要终端的 IPv4 地址才能限速”。下载依赖终端观测接入接口，上传依赖默认 WAN 出口。
  - 仅管理名称符合 `vantage-client-<10hex>` 的策略。目标接口若已有管理员其他 egress QoS，不覆盖并显示错误。`go/internal/vyos/validate.go` 的 guard 白名单只允许这些托管策略的固定结构、速率格式和单播 IPv4 地址；不能写任意 QoS。
  - 删除时清理由 Vantage 创建的绑定/策略，恢复接口默认 qdisc。VyOS 可能在配置里留下空的 `qos {}` 容器节点，但不含实际策略或接口绑定。
- 分时段断网使用 Vantage 自己的 `[VP:schedule:<clientId>]` 规则，`ManagedBy=schedule`，只丢弃 forward 链中该终端的来源流量；不影响路由器本地管理/SSH/Web、DHCP 续租或同网段二层流量，也不与手动拉黑 `managedBy=client` 混用。IPv4 及可路由 IPv6 地址均纳入（排除链路本地/回环/组播）；显式 `ip:` 策略在邻居缓存暂时缺失时仍可按该 IP 执行。
- 时段开始时若终端离线/无可路由地址，状态为 `waiting`，不把旧 IP 规则留在错误设备上；终端重新上线后的下一轮对账生效。路由器/guardd 不可达时不会假装成功：错误写入运行状态并持续重试；API 或 guardd 不可用期间无法安装新阻断，恢复后对账补偿。边界时点存在最多约一个 10 秒对账周期的延迟。
- 操作数受 guardd 单事务 512 项约束，因此策略上限 24 条；未做跨事务分片，避免半套策略生效。

### 190 真实硬件验证

- 工作站终端 `mac:00:1b:21:7e:41:10`（10.233.0.153）设置上传 1024 kbps、下载 2048 kbps；真实 guardd 提交后 API `synced/rateApplied=true`。`tc` 显示根 HTB + 独立 class，VyOS 实际配置出现托管 shaper。最终根速率版本重新验收：根 `10Gbit`，下载 class `rate 2048Kbit ceil 2048Kbit`。
- 实测下载当前前端包：`1,084,367` 字节 / `4.387833` 秒 = `247,130` B/s（约 `1.98 Mbit/s`，HTTP 200），与 2048 kbps 上限一致；此前 2048 kbps 版本同样约 `249 KB/s`。
- 上传使用仅测试期间存在的源地址别名 `10.233.233.250/32`，从测试机向公网 HTTPS 上传端点发 1 MiB 真实字节，未在仓库或文档写入凭据：
  - 未限速基线：`1.827903` 秒总耗时（含握手），`573,649` B/s；
  - `ip:10.233.233.250` 上传上限 512 kbps：`17.981901` 秒（含握手），`58,312` B/s（约 `466.5 kbit/s`，约名义速率 91%，差值来自握手/TCP 开销与突发额度）；对应 tc class `rate/ceiling 512Kbit`、overlimits 计数增长且 HTTP 200。
- 时段阻断在隔离的临时 netns 客户端 `10.250.250.2` 上验证。应用窗口后 nft 转发链出现 `ip saddr 10.250.250.2 ... drop`；发送 ICMP/TCP 探测后 drop 计数从 0 增至 `5 packets / 372 bytes`，默认 accept 计数保持 0；到直连网关的本地探测仍成功，证明只断转发而非破坏链路。
- 自动边界实测：UTC 05:43:11 保存到 05:45 结束的窗口，`05:43:13` 状态 `blockedNow=true` 且规则已安装；到点后 `05:45:11`（边界后约 11 秒）状态回到 `blockedNow=false`，防火墙配置规则已自动移除。
- 测试后 API 策略为空、DB 策略行 0、`tc qdisc` 回到默认 `fq_codel`，forward 链不再含托管规则；临时别名、netns、veth、NAT lab table 和上传测试文件均删除。

## 2. DHCP 静态分配批量导入

- 新变更动作 `dhcp.reservation.import`，载荷 `{networkName,subnet,csv}`，作为单个低风险变更加入既有队列，应用仍需 guardd 事务确认。预检接口 `POST /api/dhcp/reservations/import/validate` 返回逐行 `{rows:[{row,hostname,ip,mac,ok,error?}],validCount,errorCount}`，只读不落库。
- 接受 UTF-8 BOM、CRLF/LF、逗号/制表符、可选表头（`hostname/name/主机名`、`ip/ip-address/address/ip地址`、`mac/mac-address/mac地址`，任意顺序）或无表头 `hostname,ip,mac`、引号字段、`#` 注释、空行。最多 500 数据行、256 KiB，多余非空列拒绝；整批在内存校验，任一错误整批 422，不部分写入。
- 逐行复用单条静态分配规则：合法主机名/IP/MAC、地址池存在、主机地址非网关/网络/广播、现有 IP/MAC/主机名冲突、批次内部重复、活动租约冲突。仅返回规范化后的 reservations 给已暂存操作，原始 CSV 不入库；操作等价于逐条 `static-mapping` 的 `ip-address` 与版本匹配 MAC 叶子。审计/变更日志不包含凭据或原始文件。
- UI：DHCP 页“批量导入”打开对话框，选择地址池、粘贴或读取本地 CSV/TXT、校验预览/错误行、确认加入变更队列；只在全行有效时允许加入。`DhcpPage` 在无地址池时保留按钮但禁用。
- 验证边界：该硬件机没有配置任何 DHCP 地址池。为避免在共享测试 LAN 启动临时 Kea 而影响其他设备，**没有在 190 提交有效 DHCP 池或真实批量映射**；实际 API 验证了预检对不存在地址池的 400，完整有效导入、冲突/原子性、操作生成、demo 应用由 `go test ./internal/changes` 与 `./internal/router` 覆盖。生产已有 Kea 池时可正常使用。

## 3. 设备分组批量管理

- 保留已有单终端分组/备注编辑与持久化，新增 `POST /api/clients/metadata/bulk` `{clientIds:[...],group}`：
  - admin/operator，1–500 个唯一规范化终端 ID；group 沿用 32 字符/无控制字符校验；
  - 单 SQLite 事务；非空设置分组并保留原备注；空分组仅清 group 并保留备注，无备注的空行删除；未发现的 ID 不会被清空时创建；
  - 返回 `{ok:true,updated:n,items:[...]}` 统一时间戳，审计仅记数量 `client.metadata.update`，不记录备注。
- UI：终端页“批量分组”进入选择模式，卡片可多选，当前筛选结果可全选/取消全选，输入已有或新分组；“留空清除”清掉所选分组。单终端抽屉继续支持改分组/备注。190 浏览器实际选一台保存“界面验收组”，返回 updated=1 且卡片徽标出现；测试后已清理，最终 `client_metadata` 0 行。

## 4. 终端在线历史报表

- 新包 `go/internal/clienthistory`，API 启动后立即采样，此后默认每 30 秒读取已观测终端（ARP/NDP 邻居 + Kea 租约）。仅成功的可用样本更新存在区间/关闭离线区间；邻居与租约都不可用的样本不把任何终端判离线。开放区间每次采样推进 `last_seen_at`，缺失时以下一次可用采样结束，结束点取最后实际观测时间而非检测时刻，不膨胀在线时长。
- SQLite 表 `client_history_intervals`（唯一开放区间索引）与 `client_history_samples`；默认保留 90 天，启动清理过期已关闭区间/样本。API 重启保留历史，开放区间继续。
- `GET /api/clients/history?range=24h|7d|30d`：`summary` 当前/追踪终端数、`buckets` 在线数时间线、`clients` 中每台在线秒数、观测秒数、在线率（分母为该终端在窗口内实际可观测时段，无数据为 `null`）、会话数、首末次观测。`GET /api/clients/history/{clientId}?range=` 返回区间和单终端时间桶。两个 GET 需登录，viewer 只读，无写入接口。
- 桶通常取中点样本；对仍在持续的最新桶，如果中点早于首次采样或晚于最近成功采样，则用最近真实采样，避免新部署当前桶全为 0；完全未观测的旧桶保留 0 而不伪造。详情同样处理。
- UI：终端页切到“在线报表”，24 小时/7 天/30 天，概览、在线数量柱状图、终端明细表、分组、展开单终端区间时间线并可跳回终端。文案简洁，无数据仅显示“尚无采样记录”；未采样值显示未知/空。
- 190 真实硬件验证：API 连续成功采样，24h 报表 14 个实际观测端点、全部在线，约 8 分钟区间持续增长，当前桶显示 14 而不再是 0；浏览器成功渲染柱图、明细并展开区间，0 页面错误。隔离 netns 的合成客户端历史已从 DB 清除；正式历史数据保留在测试机并继续由后台采样。
- 边界：在线含义仍是测试机邻居/租约证据，不是主动 ICMP 可达；页面按 30 秒粒度，短于采样间隔的上线/离线抖动可能漏记；只有在邻居记录确实消失且样本可用时才关闭区间。

## 5. 验证与发布

- Go：`go test -count=1 ./...` 全包通过（含新策略计划/时区跨日/冲突/清理、guard QoS 白名单、clienthistory 采样与报表/当前桶、DHCP CSV 全路径、批量分组原子/RBAC/CSRF/审计）。
- 前端：`npm run typecheck`、`npm run build`、`npm test`（215 项：214 通过、1 跳过、0 失败）。
- 浏览器（Chrome，190）：终端页、历史报表、限速时段对话框、批量分组实际保存/徽标、DHCP 批量导入按钮与无池禁用状态均验证，0 page error。截图保存在本地 `e2e/artifacts/hardware-wave10-*.png`。
- 测试环境注意：Windows 上 `TestAPISocketPeerAuthorizationAndWriteRejection` 在整套高并发运行时偶发本机 WSAECONNRESET；单独重复运行和完整套件重跑均通过，属已知测试环境 flaky，不涉及产品逻辑；硬件实际 guardd 提交本轮多次成功。
