# 第五阶段第一波：iKuai 基准、WAN 态势与 Web 备份管理

日期：2026-12-30。范围：只读 iKuai 参考机与代码/本机测试，不部署生产。

## 1. iKuai 黑盒基准

完整证据与能力矩阵见 [IKUAI-BENCHMARK.md](IKUAI-BENCHMARK.md)。参考机为隔离 Hyper-V VM `ikuai`，iKuai OS V4.0.318 免费版，管理地址 `https://192.168.9.1`。首次默认凭据登录后按首次使用流程设置测试专用管理员密码，存 gitignored `.lab-vyos/ikuai-password.txt`；未修改网络/策略/密码以外配置。测试期间保持 WAN 已启用0、LAN1、`wan1` 未绑定物理网卡、五个分流策略空表。

只读确认：内外网设置的多线路模型、VLAN/链路聚合字段；策略中心有 ACL/NAT/智能流控/终端限速/分流策略/连接数限制/网址应用控制等；分流策略含多线负载、协议分流、端口分流、域名分流、上下行分离。多线负载可见按源IP/源端口/目的IP/目的端口/新建连接数/实时流量/实时连接数等模式；端口分流可见主备模式与线路绑定/断线禁止切换选项；监控中心线路状态检测展示线路/IP/网关/接入模式/连接时间/掉线切换/检测状态。因参考机只有一个物理口且新增配置按钮禁用，**未验证真实多拨拨号、并发/重拨、主备切换、线路检测参数、DPI流控效果**，文档明确区分已确认与未验证，不把界面字段当成实测行为。

## 2. 只读 PPPoE / 多 WAN 态势 API

新增 `GET /api/wan`（登录后可用，viewer只读），实现于 `go/internal/router/wan.go`。绝不提供写操作，返回 `capabilities.write=false, loadBalancing=false` 与原因。

- `sessions[]` 来自 `interfaces pppoe` 配置：名称/描述/启用/来源物理口/MTU/默认路由策略/dial-on-demand/IPv6启用/配置地址，以及实时运行态（复用宿主facts和速率，不另起exec）：up/operState/carrier/lowerUp、动态IPv4/IPv6、RX/TX字节/包/错误/丢包与速率。
- 凭据只输出布尔 `hasUsername/hasPasswordConfigured/authRedacted=true`，永不读取到响应用户名/密码/私钥或未知字段值。
- `health` 分层：已连接要求UP且至少一个非链路本地全局地址（IPv6 link-local不计）；UP但无全局地址/无法确认→拨号中或未连通；明确DOWN→未连接；禁用→disabled；facts不可用→unknown；reasons说明。
- `summary` 汇总总数/启用/已连接/未连接/多WAN；默认出口IPv4/IPv6由真实内核默认路由dev推导，多WAN为启用PPPoE≥2或内核默认多出口。
- Demo返回空会话/未建模说明，不伪造多拨；旧Node无此API。
- 8项新测试覆盖生产形态双PPPoE（动态IPv4+IPv6、脱敏密码、禁用、多默认出口、无facts）等；router与全量Go测试通过。
- **新旧 VyOS PPPoE 语法兼容修正**：对照 VyOS rolling 官方文档后补齐当前语法 `authentication username/password`、`no-default-route`（默认自动安装）、`default-route-distance`、`connect-on-demand`+`idle-timeout`、`holdoff`、`ipv6 address autoconf`；同时保留早期 `default-route auto|force|none`、`dial-on-demand <seconds>`、旧 `authentication user/password` fixture兼容。新增 rolling+legacy双语法测试并验证无凭据泄漏；WAN页展示续拨等待/路由distance与更准确的默认/按需拨号说明。该解析适配不执行任何拨号或配置写入。

- **负载均衡只读投影**：`GET /api/wan` 增加 `loadBalancing`，解析官方 rolling 文档定义的 `load-balancing wan`：`interface-health`（nexthop、failure-count、success-count、ping/TTL/custom-script 探测类型与目标/阈值）、数字规则（描述、入接口、各出口权重、协议、主备 failover、排除 exclude、逐包 per-packet、来源/目的地址/端口/对象组、limit），以及 disable-source-nat、sticky-connections inbound、flush-connections 标记。自定义 hook/探测脚本仅返回“已配置”布尔/标记，**不回显脚本路径或内容**；未建模字段仅返回字段代码，不返回原值。页面自动将配置展示为只读，不产生写操作，也不推断 VyOS 运行中实际选路或线路健康；这些仍以会话运行态和内核默认出口为准。解析器测试覆盖官方形状、权重/主备/排除/来源目的与限速、脚本与未知值不泄漏、空配置。**当前仅在单元测试/fixtures 中验证解析；未在真实 VyOS 上确认 `load-balancing wan` 可配置或运行，也没有执行任何写入/切换。** `capabilities.loadBalancing=false` 仍表示不开放写入。

**尚未实现写入**：多拨会话新建/编辑/启停、自动重拨配置、策略路由/多线负载写入、线路健康测试目标/阈值、主备切换、按域名/应用分流。本轮是安全观测底座，不把规划能力说成已经可用。

## 3. Web 加密备份管理后端

在既有 CLI与AES-GCM/scrypt基础上新增完整管理员Web流程；**restore仍仅CLI**：

- guardd root-only环境配置：`VANTAGE_BACKUP_DIR`默认`/config/vantage/backups`、`VANTAGE_BACKUP_KEEP`默认14、`VANTAGE_BACKUP_PASSPHRASE_FILE`或`VANTAGE_BACKUP_PASSPHRASE`二选一。口令不自动生成、不返回、不写盘/日志/审计；缺口令或配置非法只禁用Web备份，不影响guardd守护。Unix备份目录必须0700仅属主。
- guardd API peer socket仅开放受限备份op：状态、run、verify、分块读取自身受管密文。拒绝任意路径/命令/restore/delete/prune；仍不允许非备份op携带备份字段。任务互斥，不阻塞心跳探针；退出等待在途任务并清零口令。
- API管理员端点（RequireRole admin、POST走CSRF）：
  - `GET /api/backups/status`：reachable/supported/available/configured/code/notice、retention、最近20条manifest元数据、totalEntries、lastOperation安全摘要、busy、restorePolicy=`cli-only`、limits。disabled/旧guardd也返回结构化200，不泄路径/口令/指纹。
  - `POST /api/backups/run`：真实Create+保留轮转，返回新备份名称/大小/时间/快照/kept/pruned；无参数。
  - `POST /api/backups/verify`：纯内存认证解密所有受管备份，返回ok/passed/failed/results安全原因；单次最多1000。
  - `GET /api/backups/download/{name}`：严格manifest受管命名，仅受权普通文件；密文经guardd每块256KiB IPC（低于行上限）取回，API校验总大小/块/SHA-256/magic后整包返回 `application/octet-stream`附件；不落明文或密文临时文件，完整性失败不返回部分数据。
  - 错误：`BACKUP_BUSY 409`, `BACKUP_DISABLED/UNAVAILABLE 503`, `BACKUP_TIMEOUT 504`, `BACKUP_FILE_UNSAFE/INVALID_NAME`, `BACKUP_NOT_FOUND 404`, `BACKUP_TOO_MANY 422`, `BACKUP_DOWNLOAD_INTEGRITY 502`等；审计不记录secret。
- 测试真实guardd受限IPC+真实API会话：status/run/verify/download完整字节一致（小块多次IPC与默认块）、未授权peer拒绝、无口令disabled不建目录、路径穿越/未跟踪文件/symlink/大小不符/坏magic/越界拒绝、并发busy、错误/审计无口令/明文/路径/指纹，restore等不存在。全量Go测试与vet通过。
- 配置模板：[guardd.env.example](../deploy/go/guardd.env.example)、[api.env.example](../deploy/go/api.env.example)；详细契约 [ENCRYPTED-BACKUP.md](ENCRYPTED-BACKUP.md) 第8节。
- **未在真实lab部署Web备份**：需要在lab root-only guardd.env提供真实随机口令文件并设置目录权限后，才能实际通过Web触发/下载；当前真实lab只验证了CLI对真实LKG的创建/校验/离机验证。没有Web restore、删除、单独prune或定时策略编辑。

## 4. 前端

- 新 `/wan` “WAN / 多拨”只读态势页面：紧凑KPI、IPv4/IPv6默认出口、每PPPoe会话健康/默认出口/来源口/MTU/默认路由distance与断线重拨holdoff/拨号模式/IPv6/认证布尔/动态地址/实时流量/错误丢包/reasons；新增“WAN 负载均衡与健康策略”只读面板展示已配置的线路探测、规则权重/主备/排除/匹配/限速及未建模字段提示；无facts显示未采集，空会话区分live与demo；只读锁说明与“多拨聚合路线”明确规划中能力未开放。无输入/拨号/切换控件，只手动刷新。
- 新增侧栏入口后从19变20，1440×900侧栏无内部滚动；旧Node缺`meta.features`不自动请求/api/wan。
- 管理员系统页新增“加密备份管理”面板，保留精简CLI说明：状态/禁用原因、保留数、条目表、最近run/verify结果、立即备份/校验全部/逐行下载密文；busy禁用与轮询；下载前校验同源credentials/headers/content-type/附件名/长度/magic，不把密文送第三方；无口令输入框、无Web恢复/删除。旧Node保留原CLI说明卡不探测管理员端点，非管理员不挂载/不请求。
- 契约mock实测10项：WAN四状态/空/未采集/移动端只读；备份启用/禁用/旧后端、run/verify失败/busy/下载篡改拒绝/非管理员零请求。既有Node E2E与最终原生Go E2E均18/18、0 console/page/HTTP errors；typecheck/build通过。

## 5. 下一波（未完成）

P0多拨写入前置：先用隔离lab/参考iKuai完成线路配置无损模型、能力/版本语法验证、健康策略/主备状态机与回退演练，再开放新建/编辑/启停。后续IPv6防火墙写入、Web定时策略与恢复演练、rootless Podman生产适配仍未实施。
