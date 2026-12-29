# 可验证加密备份（vantage-ctl backup）

日期：2026-12-29。第二轮运维闭环 B1。备份对象是 guardd 保存的**原生 VyOS 配置快照**（`lkg-*.boot`，即 `save /dev/stdout` 的原生 config.boot 语法），不是 `show configuration commands` 文本，也不包含 Vantage 的 SQLite 数据库、`VANTAGE_DATA_KEY`、租约或前端产物。备份文件是自包含密文，可用 `scp` / `rsync` / `rclone` / 对象存储客户端直接复制到 NAS 或异地；不集成任何云 SDK。

## 1. 命令语法

```text
vantage-ctl backup create  --output FILE [--snapshot NAME] [--passphrase-file PATH] [--state-dir DIR] [--force]
vantage-ctl backup verify  FILE [--passphrase-file PATH]
vantage-ctl backup restore FILE --yes [--passphrase-file PATH] [--state-dir DIR] [--socket PATH]
vantage-ctl backup help
```

- `create`：读取 guardd 状态目录（默认 `/config/vantage/guardd`）中最新的 LKG；`--snapshot NAME` 选择 `snapshots/manifest.json` 保留列表中的指定 `lkg-*.boot`。源快照必须带有合法 fingerprint；快照名、fingerprint、当前运行配置均只来自 guardd 清单，不读 VyOS 配置。输出文件以 `0600` 权限原子写入（临时文件 + fsync + rename + 目录 fsync），已存在时必须加 `--force` 才覆盖。**创建过程只把明文配置放在内存中，不产生任何明文临时文件。**
- `verify`：只在内存中读取密文并解密、校验 MAC、头部/载荷一致性、内嵌 fingerprint 与配置校验和；不需要 root，不写任何文件，不改变配置或 guardd 状态，不打印配置明文。
- `restore`：必须显式 `--yes`，必须在 Linux 以 root 运行，且必须确认 guardd 未运行（见第 4 节）。从目标快照的 guardd 状态目录查找当前配置紧急备份（优先写 Store），再加载备份、校验、确认、保存。
- `--state-dir DIR` 对所有 backup 子命令生效；`--socket PATH` 用于 `restore` 的 guardd 活跃探测（默认 `/run/vantage/guardd-admin.sock`）。
- 主帮助 `vantage-ctl --help` 列出以上语法；全部帮助与结果均为纯 ASCII 英文，适合串口与 80×24 终端。

### 口令来源与优先级

1. `--passphrase-file PATH`（推荐）：必须是调用者拥有的普通文件，不能是符号链接/目录/设备；Unix 上权限不得对组或其他用户开放（如 `root:root 0600`）。文件末尾的 CR/LF 会被去掉，其余字节（包括空格）都属于口令。`--passphrase-file -` 从标准输入读取一行（最多 4096 字节），用于管道/自动化。
2. 环境变量 `VANTAGE_BACKUP_PASSPHRASE`（未给出 `--passphrase-file` 时）。
3. 交互终端：不带以上两项且 stdin 是终端时，提示输入且**不回显**；`create` 询问两次，`verify`/`restore` 询问一次。错误/输出不包含口令。

**不提供也不接受任何命令行明文口令参数**（`--passphrase` / `--password` / `--pass` / `--backup-passphrase` 均被直接拒绝）。口令至少 12 个字符（按 Unicode 码点），最多 1024 字节，合法 UTF-8、单行且不能只有空白。口令与备份文件必须分开保存：备份文件里不含口令、密钥或可推导密钥的材料。

示例：

```sh
# 一次性生成口令文件（仅 root 可读）；口令另行离线保管
umask 077
openssl rand -base64 32 > /root/vantage-backup.pass
chmod 600 /root/vantage-backup.pass

# 创建（root CLI；状态目录默认 /config/vantage/guardd）
vantage-ctl backup create --output /root/vyos-20261229.vngbk --passphrase-file /root/vantage-backup.pass

# 指定保留快照
vantage-ctl backup create --output /root/vyos-older.vngbk --snapshot lkg-20261228T030000.000000000Z-abc12345.boot \
  --passphrase-file /root/vantage-backup.pass

# 普通用户也可校验自己的副本（只读、不写任何内容）
vantage-ctl backup verify /root/vyos-20261229.vngbk --passphrase-file /root/vantage-backup.pass
```

`create` 会把口令文件权限问题（如 `0644`）、符号链接、过短口令、源快照缺少 fingerprint 等作为错误拒绝，并且不会生成输出文件。

## 2. 文件格式（v1）

全部整数为大端。

| 区域 | 长度 | 说明 |
| --- | --- | --- |
| magic | 8 字节 | ASCII `VNGBKUP1` |
| headerLen | 4 字节 | 头部 JSON 字节数，范围 1..16384 |
| header | headerLen 字节 | 紧凑 JSON（见下），**不做加密但作为 AAD 认证** |
| ciphertext | 剩余全部字节 | AES-256-GCM 密文 + 16 字节 tag |

`header` 字段：

```json
{
  "version": 1,
  "cipher": "AES-256-GCM",
  "kdf": "scrypt",
  "kdfParams": {"n": 32768, "r": 8, "p": 1, "keyLen": 32},
  "salt": "<16 字节随机 salt 的 base64url(无填充)>",
  "nonce": "<12 字节随机 nonce 的 base64url(无填充)>",
  "createdAt": "RFC3339Nano UTC",
  "hostname": "vyos 主机名（≤255 字节，控制字符被替换）",
  "snapshot": "lkg-<时间戳>-<短事务>.boot",
  "sourceFingerprint": "<guardd 清单记录的 SHA-256 十六进制指纹>"
}
```

- **密钥**：`scrypt(passphrase, salt, N, r, p, 32)`；默认 `N=32768, r=8, p=1`（约 32 MiB 内存）。每次创建使用独立随机 salt 与 nonce，因此同一快照两次备份密文不同。
- **AAD**：`magic || headerLen || header 原始字节`。修改任何头部字段（版本、KDF 参数、salt、nonce、主机名、创建时间、快照名、fingerprint）都会导致 GCM 认证失败。
- **加密载荷**（GCM 明文，认证但不额外加密外层）：`"VNGBPAY1"` + 4 字节 `metaLen` + `metaLen` 字节 JSON 元数据 + 原生配置字节。元数据含 `version/createdAt/hostname/snapshot/fingerprint/configSize/configSha256`；恢复/校验时要求内嵌 `fingerprint`、`snapshot`、`hostname`、`createdAt` 与外层头部完全一致，并核对配置长度与 SHA-256 校验和。
- **边界与上限**：原生配置最大 32 MiB；头部最大 16 KiB；元数据最大 4 KiB；整个文件最大约 33.6 MiB。读取/校验 untrusted 文件前先检查大小并限制读取。读取头部 KDF 参数时只接受 `N` 为 16384..131072 的 2 的幂、`r` 为 8..16、`p` 为 1..4、`scrypt` 内存不超过 128 MiB，避免恶意文件诱导过量内存/CPU。
- **错误语义**：错误口令、密文/标签/AAD 篡改、截断、追加数据统一返回泛化的解密失败（不区分「口令错」与「被篡改」，不包含密钥材料）；坏 magic、不支持的版本/算法、非法头部/参数、文件缺失/非普通文件/超大等给出具体但无敏感信息的错误。恢复/校验都不会打印密文、明文配置或口令。

## 3. 恢复流程与失败语义

```sh
# 1. 先停止 guardd（避免并发写配置）
systemctl stop vantage-guardd

# 2. 恢复（root，必须 --yes）
vantage-ctl backup restore /root/vyos-20261229.vngbk --yes --passphrase-file /root/vantage-backup.pass

# 3. 需要时重新启动
systemctl start vantage-guardd
```

`restore` 严格按以下顺序执行：

1. 校验 root（Linux；非 root 拒绝，未做任何修改）与口令/备份文件格式、解密、MAC、内嵌 fingerprint。
2. **guardd 未活跃检查**：状态目录 WAL `journal.json` 若为 `PREPARED/APPLIED/PROBATION` 等活跃事务则拒绝；CLI 还探测 admin socket，guardd 应答即拒绝（"stop guardd"），socket 存在但无法确认（权限/无响应）也 fail-closed。非活跃的陈旧 socket 允许。若不使用状态目录（目录整体缺失），CLI 提示后将紧急快照写入 root-only 文件；若状态目录存在但有 journal 却无法安全打开，也会拒绝。
3. **恢复前紧急快照**：通过现有 `vyos.Backend.Capture` 捕获当前运行配置（原生格式 + 运行指纹）。优先写 guardd Store 的 `snapshots/tx-pre-restore-<随机>.boot`（`0600`，不进入保留清单、不修改 LKG）；Store 不可用或写入失败时写 `0600` 文件到 `<state-dir 父目录>/backup-emergency/pre-restore-<UTC>-<随机>.boot`（目录 `0700`）。两处都失败则**不加载备份**并返回错误。结果/错误均给出紧急快照路径与指纹。
4. 将解密后的目标原生配置写入暂存目录中一个 `0600` 临时文件（默认 `/run/vantage/backup-restore`，`0700`；不可用时回退到私有临时目录），该文件**仅用于现有 `vyos.Backend.LoadCommit` 的 vbash `load`**，无论成功失败都在返回前删除（成功路径由 defer 立即删除）。备份文件本身不变。
5. `LoadCommit(暂存路径)`，然后用 `Capture` 轮询比对运行指纹（默认最多 4 次、间隔 250ms）是否等于备份内嵌 fingerprint。
   - 匹配后才 `Confirm`，再 `Save`。顺序固定：`LoadCommit → 指纹核对 → Confirm → Save`。
   - **不匹配（或 LoadCommit 报错且指纹不匹配）时绝不调用 Confirm 确认备份**。先捕获当前运行配置：若仍等于恢复前指纹，直接报告「仍是原配置、nothing was changed、未发 confirm」；否则从紧急快照重新 `LoadCommit`，只有回读指纹等于恢复前指纹时才对其 `Confirm`/`Save`，成功则报告「备份未确认，原配置已自动恢复」。若连紧急快照也无法验证，报告需人工恢复并给出紧急快照路径。
   - 指纹匹配后 `Confirm` 失败：不 `Save`，报告「已加载并验证但 confirm 失败，启动配置未保存」，附紧急快照路径。`Save` 失败：报告「已加载、验证并确认，但保存启动配置失败」，附紧急快照路径。
6. 恢复成功输出 `outcome: RESTORED`、目标 fingerprint、`confirmed: true  saved: true`、恢复前紧急快照路径与指纹。**restore 不修改 guardd 的 LKG 快照/清单/WAL**；guardd 启动后可继续独立管理基线。

`backup verify` 在任何阶段都不写文件、不要求 root、不访问 guardd socket、不调用 vbash。

## 4. 安全边界与未覆盖项

- 保护对象：离线复制后的备份文件在 NAS/对象存储/传输介质上的**机密性**与**完整性**（AES-256-GCM + AAD）；错误口令或任何头部/密文/标签/截断/追加篡改都会被拒绝。不防备份所在主机同时被攻陷（root 可读内存/口令文件），也不替代备份介质访问控制。
- 口令强度由管理员负责（最少 12 字符，建议随机 ≥ 20 字节/高熵口令文件）；未做口令离线爆破速率限制，scrypt 仅提高猜测成本。忘记口令无法恢复（无后门/恢复密钥）。
- `create` 依赖 guardd 清单记录的 fingerprint 作为来源校验；它**不重新计算** VyOS JSON 指纹（那需要 `show configuration json`）。真正的「恢复后配置等于备份来源」由 restore 的实时捕获指纹比对保证。若 guardd 状态目录/manifest 被篡改，`create` 不能证明源快照可信（这是既有 guardd 信任边界）。
- `restore` 假设管理员已停 guardd 且本机 root 可信；活跃探测 + WAL 检查是防误操作/并发写的护栏，不是针对恶意 root 的安全边界。恢复本质上是 replace 运行配置，不保证解决导致原故障的根因。
- 备份不含 Vantage SQLite 数据、`VANTAGE_DATA_KEY`、Vault、租约、历史审计；数据库/主密钥的备份恢复使用既有运维流程。
- 未做单文件内口令轮换/重加密：更换口令请用新口令 `backup create` 生成新备份并重新分发，再安全删除旧文件与旧口令。未实现计划任务/自动留存/对象存储 SDK；由管理员通过 cron/systemd timer、`scp/rsync/rclone` 等自行编排。

## 5. 留存与异地建议

- **创建时机**：每次重要配置确认保存后、系统升级前、批量变更前，以及定期（例如每日）创建。
- **保留周期**：路由器上保留 7 份每日 + 4 份每周（或按业务 RPO/RTO 调整）；至少一份在另一台主机/NAS，另一份在异地或对象存储且开启版本化/不可变保留（防勒索删除）。不要只把备份和 guardd 放在同一块盘/同一台机器。
- **离机复制**：备份是单个二进制文件，直接 `scp`/`rsync -a`/`rclone copy` 或对象存储客户端上传即可；传输通道使用 SSH/HTTPS。无需也无法通过改文件名/后缀影响解码。
- **校验**：每次复制后在目标端运行 `vantage-ctl backup verify FILE --passphrase-file ...`（普通用户即可）；定期抽检多代副本。`verify` 只证明密文可认证解密与结构/指纹自洽，**不**替代真实恢复演练；升级/大改前在隔离实验环境做一次 `backup restore` 演练（真实 `vbash load/commit/confirm/save` 只在该演练环境执行）。
- **口令保管**：口令文件 `0600` 与备份文件分开位置保存（例如口令在密码管理器/离线介质，备份在 NAS）；不要把口令写进脚本参数、日志或同一个备份目录。丢失口令等价于丢失备份；口令泄露叠加备份泄露等价于配置明文泄露。
- **不要**把 `--passphrase-file` 指向组/其他用户可读的文件（会被拒绝）；临时解密后的配置只应在 root-only 目录短暂存在，restore 结束后已删除暂存文件；紧急快照 `tx-pre-restore-*.boot` 属于 guardd 既有的受保护快照目录（`0700/0600`），后续由 guardd 预快照保留策略/管理员维护。

## 6. 测试与验证边界

- `go/internal/backup`：AES-256-GCM/scrypt roundtrip、随机 salt/nonce 不复用、默认与自定义 KDF 参数、错误口令、AAD/头部/salt/nonce/密文/标签/追加/截断/版本/算法/KDF 越界/超大文件/缺失/目录/畸形载荷/校验和检测、口令文件权限/符号链接/尾随换行、`create` 源选择（最新 LKG、指定保留快照）与错误输入不落盘、输出 `0600` 原子写与 `--force`；`restore` 使用 fake `vyos.Backend` 覆盖：成功调用顺序、指纹不匹配绝不 confirm、自动恢复原配置、load 失败但原配置未变、confirm 失败不 save、save 失败、验证重试、guardd 活跃 WAL/运行/状态未知拒绝、非 root 拒绝、恢复前捕获失败、紧急快照 Store 与 root-only 文件两种路径、紧急快照无法保存时中止、临时明文暂存清理。
- `go/internal/guard`：`ReadSnapshot` 选择最新/指定快照、保留 fingerprint、拒绝非法名称、只读不修改 LKG。
- `go/cmd/vantage-ctl`：backup 帮助纯 ASCII、命令参数守卫、明文口令参数拒绝、经 `run()` 的 create/verify（口令文件、环境变量、stdin `-`、优先级、错误口令、无口令拒绝、`--force`）、fake 依赖下的 restore 成功/确认失败/未 `--yes`/非 root/guardd 运行/缺口令/环境口令守卫。
- Windows 单元测试不依赖真实 `vbash`、真实 root、真实 guardd socket、生产或实验机；Linux 交叉编译并在 WSL 执行同一测试二进制。**真实 VyOS 上的 `backup restore`（vbash load/commit/confirm/save）未在本轮真实路由器上执行**，属隔离实验环境恢复演练与生产前验证项；本次不访问生产/Lab。
