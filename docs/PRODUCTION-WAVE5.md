# 第五阶段第一波：iKuai 基准、WAN 态势与 Web 备份管理

日期：2026-12-30。范围：只读 iKuai 参考机与代码/本机测试，不部署生产。**后续说明**：本文记录当时的只读基线；随后 [第六波](PRODUCTION-WAVE6.md) 已开放现有 PPPoE 会话说明、MTU、启停的窄写入，其余仍按本文边界保持未开放。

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

- **通用版本与拨号语法证据**：`GET /api/wan` 增加 `versionProfile`，基于 VyOS API 版本文本与运行配置中已知字段（不读取字段值）输出：观测版本、证据来源（`vyos_info/config_only/unavailable`）、版本代际（2026.11+ 日历版本 / 1.4+ rolling / 1.3及更早 / 未知）、版本预期方言、实际配置方言（rolling/legacy/mixed/not_configured/unknown）、是否冲突、是否观测到负载均衡配置、警告与说明。无法识别版本或字段不足时明确为 unknown，不猜测可写能力；新旧字段混用或版本预期与配置方言不一致时仅在 WAN 页提示，不迁移、不修改配置。版本文本限长并清除控制字符，警告/证据永不包含凭据或未知字段值。单测覆盖日历/rolling/legacy/无版本/混合/冲突/非法版本文本，以及 Live WAN 完整响应无凭据泄漏与 `capabilities.write=false`。**这是只读兼容性证据，不是运行时命令探测，也不是写入验收。**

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
- **真实隔离 lab 已验证管理员 Web 备份链路**（详见第5节）：临时口令仅在 root-only 0600 文件与 root guardd drop-in 环境，验收后全部清除并恢复禁用。没有Web restore、删除、单独prune或定时策略编辑。

## 4. 前端

- 新 `/wan` “WAN / 多拨”只读态势页面：紧凑KPI、IPv4/IPv6默认出口、每PPPoe会话健康/默认出口/来源口/MTU/默认路由distance与断线重拨holdoff/拨号模式/IPv6/认证布尔/动态地址/实时流量/错误丢包/reasons；新增“VyOS 版本与拨号语法证据”只读卡（版本/代际/预期方言/配置方言/冲突提示/警告，旧后端无该字段时隐藏）与“WAN 负载均衡与健康策略”只读面板展示已配置的线路探测、规则权重/主备/排除/匹配/限速及未建模字段提示；无facts显示未采集，空会话区分live与demo；只读锁说明与“多拨聚合路线”明确规划中能力未开放。无输入/拨号/切换控件，只手动刷新。
- 新增侧栏入口后从19变20，1440×900侧栏无内部滚动；旧Node缺`meta.features`不自动请求/api/wan。
- 管理员系统页新增“加密备份管理”面板，保留精简CLI说明：状态/禁用原因、保留数、条目表、最近run/verify结果、立即备份/校验全部/逐行下载密文；busy禁用与轮询；下载前校验同源credentials/headers/content-type/附件名/长度/magic，不把密文送第三方；无口令输入框、无Web恢复/删除。旧Node保留原CLI说明卡不探测管理员端点，非管理员不挂载/不请求。
- 契约mock实测10项：WAN四状态/空/未采集/移动端只读；备份启用/禁用/旧后端、run/verify失败/busy/下载篡改拒绝/非管理员零请求。既有Node E2E与最终原生Go E2E均18/18、0 console/page/HTTP errors；typecheck/build通过。

## 5. 真实隔离 lab 验收（2026-12-30）

对象仅为隔离 Hyper-V lab `vyos`（通过临时运行时地址 SSH），既不是生产机也没有部署到生产。部署本次构建的静态 Linux `vantage-api / vantage-guardd / vantage-ctl`，重启后两者 active；旧二进制仅保留为本次验收内的临时回滚副本，验收后删除。未执行生产或 lab 的任何 VyOS 配置提交、拨号、恢复或路由/防火墙写入。

### 5.1 `/api/wan` 真实版本与只读能力

- lab API 实际登录后请求 `/api/wan`：`mode=live`、`capabilities.write=false`、`loadBalancing=false`、只读原因清晰；`runtimeAvailable=true`，当前 lab 无 PPPoE 会话故 sessions=[]、total=0、loadBalancing.configured=false 且只读标记为 true。
- **真实兼容性修正**：lab `VyOS API` 的版本字段实际是裸 `2026.11`，不带 `VyOS` 前缀；初版分类器把它误判为 unknown。已改为同时识别 `2026.11`、`2026.11-scutum`、`VyOS 2026.11`、裸/前缀 `1.4-rolling-*` 以及 legacy 文本，并新增裸版本回归测试。重新部署后真实响应为 `observedVersion=2026.11`、`versionSource=vyos_info`、`era=calendar_2026_11_plus`、`expectedDialect=rolling`、`configDialect=not_configured`、无冲突；并未推导负载均衡或写入能力。真实响应与配置中设置的管理/API凭据已核对未出现在响应。
- 这只证明版本/语法证据适配与只读 API 在 lab 上可运行；没有真实 PPPoE 配置，所以未验证真实新/旧字段对话或负载均衡运行行为。

### 5.2 Web 加密备份真实管理员链路

1. 新 guardd/API 部署后先验证默认状态：管理员登录成功；`GET /api/backups/status` 返回 HTTP 200、reachable/supported=true、available/configured=false、code=`DISABLED_NOT_CONFIGURED`、restorePolicy=`cli-only`，未建备份目录。
2. 仅在 lab 创建随机32字节(hex64)口令的 root-only 0600 文件，并通过 root guardd 的临时 systemd drop-in 指向同目录 root-only 0600 env（`VANTAGE_BACKUP_DIR=/config/vantage/backups-wave5-lab-20261230`、`KEEP=3`、`PASSPHRASE_FILE`），重启 guardd 后 API/guardd 仍 active。状态变为 available/configured=true、`READY`、retention=3；接口不返回口令/文件内容。
3. 管理员真实 `POST /api/backups/run` 返回 HTTP 200：从真实原生 LKG快照生成3244字节密文 `.vngbak`，保留1/淘汰0；目录0700 root:root、密文0600 root:root。随后真实继续触发3次：依次 kept 2/pruned0、kept3/pruned0、kept3/pruned1；最终受管快照/密文恰为3份，manifest 0600 root:root，没有非受管文件被删除。
4. 真实 `POST /api/backups/verify` 对最终三份密文认证解密：`ok=true,total=3,passed=3,failed=0`；各份3244字节。
5. 真实 `GET /api/backups/download/<managed-name>` 经 guardd 分块IPC与API完整性校验返回 HTTP 200、`application/octet-stream`、安全 attachment 文件名、3244字节、magic=`VNGBKUP1`；下载副本 SHA-256 `b4e80b2e…548afc94` 与 guardd 目录内原密文完全一致。下载内容没有匹配配置中的管理/API凭据。
6. 验收后删除临时下载副本、临时客户端脚本、drop-in、env、口令文件、实验备份目录及旧二进制回滚副本，执行 daemon-reload 并重启 guardd；确认 guardd/API active、临时文件均 removed、guardd EnvironmentFiles 为空；再次真实查询 `/api/backups/status` 已回到 `DISABLED_NOT_CONFIGURED`、available=false、configured=false、totalEntries=0。
7. 此验收未执行 restore（恢复会重载真实配置）、未提供 Web 恢复/删除/定时能力；恢复演练、自动调度与多拨/IPv6/rootless 仍待后续。

## 6. 下一波（未完成）

P0多拨写入前置：先用隔离lab/参考iKuai完成线路配置无损模型、能力/版本语法验证、健康策略/主备状态机与回退演练，再开放新建/编辑/启停。后续IPv6防火墙写入、Web定时策略与恢复演练、rootless Podman生产适配仍未实施。
