# 可验证加密备份（vantage-ctl backup）

日期：2026-12-29。第二轮运维闭环 B1（create/verify/restore），第三轮 B2 增加批量保留与定时执行（`backup run/list/verify-all/prune`，见第 7 节）。备份对象是 guardd 保存的**原生 VyOS 配置快照**（`lkg-*.boot`，即 `save /dev/stdout` 的原生 config.boot 语法），不是 `show configuration commands` 文本，也不包含 Vantage 的 SQLite 数据库、`VANTAGE_DATA_KEY`、租约或前端产物。备份文件是自包含密文，可用 `scp` / `rsync` / `rclone` / 对象存储客户端直接复制到 NAS 或异地；不集成任何云 SDK。

## 1. 命令语法

```text
vantage-ctl backup create  --output FILE [--snapshot NAME] [--passphrase-file PATH] [--state-dir DIR] [--force]
vantage-ctl backup verify  FILE [--passphrase-file PATH]
vantage-ctl backup restore FILE --yes [--passphrase-file PATH] [--state-dir DIR] [--socket PATH]
vantage-ctl backup run    --output-dir DIR --keep N [--prune] [--prefix NAME] [--snapshot NAME] [--passphrase-file PATH] [--state-dir DIR]
vantage-ctl backup list   --output-dir DIR
vantage-ctl backup verify-all --output-dir DIR [--passphrase-file PATH]
vantage-ctl backup prune  --output-dir DIR --keep N
vantage-ctl backup help
```

- `create`：读取 guardd 状态目录（默认 `/config/vantage/guardd`）中最新的 LKG；`--snapshot NAME` 选择 `snapshots/manifest.json` 保留列表中的指定 `lkg-*.boot`。源快照必须带有合法 fingerprint；快照名、fingerprint、当前运行配置均只来自 guardd 清单，不读 VyOS 配置。输出文件以 `0600` 权限原子写入（临时文件 + fsync + rename + 目录 fsync），已存在时必须加 `--force` 才覆盖。**创建过程只把明文配置放在内存中，不产生任何明文临时文件。**
- `verify`：只在内存中读取密文并解密、校验 MAC、头部/载荷一致性、内嵌 fingerprint 与配置校验和；不需要 root，不写任何文件，不改变配置或 guardd 状态，不打印配置明文。
- `restore`：必须显式 `--yes`，必须在 Linux 以 root 运行，且必须确认 guardd 未运行（见第 4 节）。从目标快照的 guardd 状态目录查找当前配置紧急备份（优先写 Store），再加载备份、校验、确认、保存。
- `run` / `list` / `verify-all` / `prune`：面向 cron/systemd timer 与离机校验的托管备份目录能力（命名、manifest、锁、保留规则、退出码见第 7 节）。`create --output FILE` 仍是**不受托管**的单文件导出，不被 `prune` 管理。
- `--state-dir DIR` 对所有 backup 子命令生效；`--socket PATH` 用于 `restore` 的 guardd 活跃探测（默认 `/run/vantage/guardd-admin.sock`）。
- 主帮助 `vantage-ctl --help` 列出以上语法；全部帮助与结果均为纯 ASCII 英文，适合串口与 80×24 终端。

### 口令来源与优先级

1. `--passphrase-file PATH`（推荐）：必须是调用者拥有的普通文件，不能是符号链接/目录/设备；Unix 上权限不得对组或其他用户开放（如 `root:root 0600`）。文件末尾的 CR/LF 会被去掉，其余字节（包括空格）都属于口令。`--passphrase-file -` 从标准输入读取一行（最多 4096 字节），用于管道/自动化。
2. 环境变量 `VANTAGE_BACKUP_PASSPHRASE`（未给出 `--passphrase-file` 时）。
3. 交互终端：不带以上两项且 stdin 是终端时，提示输入且**不回显**；`create`/`run` 询问两次，`verify`/`restore`/`verify-all` 询问一次。错误/输出不包含口令。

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

## 7. 批量保留与定时执行（B2：backup run / list / verify-all / prune）

### 7.1 命令与输出

```text
vantage-ctl backup run --output-dir DIR --keep N [--prune] [--prefix NAME] [--snapshot NAME] [--passphrase-file PATH] [--state-dir DIR]
vantage-ctl backup list --output-dir DIR
vantage-ctl backup verify-all --output-dir DIR [--passphrase-file PATH]
vantage-ctl backup prune --output-dir DIR --keep N
```

- **run**：在 `DIR` 中调用与 `create` 完全相同的加密创建路径（AES-256-GCM + scrypt、`0600` 临时文件+fsync+原子 rename，明文仅内存），生成 `<prefix>-<UTC YYYYMMDDTHHMMSSZ>-<12 hex>.vngbak`；默认 prefix 为 `vantage-backup`（1..48 位字母/数字/`.`/`_`/`-`，以字母或数字开头）。目录不存在时创建为 `0700`；目录本身若为符号链接/非目录或路径含 `..` 段则拒绝。成功创建后才把条目写入 manifest；`--prune` 只在本次创建成功之后删除 manifest 跟踪且满足安全条件的旧备份，保留最新 `--keep` 个；**未给 `--prune` 时即使超出 `--keep` 也不删除任何文件**。`--snapshot NAME` 透传给现有 create 选择保留快照；`--state-dir` 选择 guardd 状态目录；口令来源与 `create` 相同（file → env → TTY 两次无回显），仍拒绝明文口令参数。成功 stdout 示例：`Backup run complete: DIR/vantage-backup-....vngbak`、`snapshot:`、`fingerprint:`、`hostname:`、`created:`、`bytes:`、`manifest:`、`retention: keep=N tracked=M pruned=K skipped=S` 以及 `pruned:`/`skipped (not deleted):` 行；不打印明文/密文/口令。
- **list**：不需要口令、不写任何内容。只把 `DIR` 中直接子项、名称严格匹配 `<prefix>-YYYYMMDDTHHMMSSZ-<12 hex>.vngbak` 的普通文件作为候选；**文件名只用于候选筛选，元数据全部读取自每个文件自身的头部**（magic/version/header 校验），而不是从文件名推导或依赖 manifest。输出每项 `OK <name> size=<bytes> created=<RFC3339> fingerprint=<sha256> snapshot=<lkg> hostname=<...> format=1`（新→旧），损坏候选输出 `INVALID <name>: <原因>`；末尾 `backup list: valid=N invalid=M skipped=K dir=...` 提示头部元数据未经认证（需 `verify`/`verify-all` 认证）。外来文件（非托管命名）完全忽略；符号链接/非普通文件不跟随，只计入 skipped。空目录输出 `No managed backups found.` 成功退出；存在 INVALID 候选或目录不可用退出 1。
- **verify-all**：对每个托管命名候选（普通文件、非符号链接）调用现有 `VerifyFile`（完整 AES-GCM 认证/解密/头部与载荷一致性/内嵌 fingerprint/配置校验和）于内存中，不写文件、不改配置/guardd 状态、不需要 root。逐项输出 `OK <name>` 或 `FAILED <name>: <泛化原因>`，末行 `verify-all: ok=N failed=M skipped=K dir=...`。**退出码**：`0` = 至少一个备份且全部通过（`ok>=1 && failed==0`）；`1` = 任一失败（密文/头部篡改、截断、错误口令、托管命名但非备份内容）或目录中没有任何可验证备份（`ok==0 && failed==0`，同时 stderr 提示 no managed backups were found）或操作错误（目录缺失/不可读）；`2` = 用法错误/缺少或无效口令。错误口令与篡改在所有条目上均返回同一泛化 `decryption failed` 文本，不含口令/明文/密文。空目录本身不报错但退出 1，适合告警系统发现「备份消失/未生成」。
- **prune**：独立保留清理，要求 `DIR` 中存在合法 manifest；缺失/损坏 manifest 时拒绝并退出 1，不会退化为扫描删除。删除后剩余条目继续保留在 manifest；成功输出 `Prune complete: removed=N kept=M skipped=K`、`manifest:` 及 `removed:`/`skipped (not deleted):` 行。

### 7.2 命名、manifest 与锁

- 托管文件名：`<prefix>-YYYYMMDDTHHMMSSZ-<12 hex>.vngbak`；时间戳取 UTC，12 hex 来自 `crypto/rand`（6 字节），创建前以 `Lstat` 确认目标名不存在（最多重试 5 次）。文件名中的 prefix 可自定义；`list`/`verify-all`/`prune` 管理目录内所有符合严格命名规则的托管文件，而不区分 prefix。
- 目录 manifest：`DIR/.vantage-backup-manifest.json`，`0600`，通过临时文件+fsync+原子 rename+目录 fsync 更新（`writeFileAtomic`）。内容仅非敏感元数据：

```json
{
  "version": 1,
  "updatedAt": "2026-12-29T12:00:00Z",
  "entries": [
    {
      "name": "vantage-backup-20261229T120000Z-0123456789ab.vngbak",
      "size": 12345,
      "createdAt": "2026-12-29T12:00:00Z",
      "snapshot": "lkg-20261229T120000.000000000Z-abc12345.boot",
      "fingerprint": "<64 hex sha256>",
      "hostname": "vyos",
      "formatVersion": 1
    }
  ]
}
```

  manifest **不含**口令、密钥、明文配置、密文或恢复材料；只记录成功创建的备份（写 manifest 失败时 `run` 返回非零并给出已创建文件路径）。读取时严格校验：常规文件非符号链接、大小 ≤1 MiB、JSON 合法、version=1、entries ≤10000、名称必须严格匹配托管命名且无路径分隔符/`..`、无重复项、size 在 `0..MaxBackupBytes`、createdAt 非零、snapshot/fingerprint/hostname/format 合法、updatedAt 非零；任何一项失败视为 manifest 损坏并中止 `run`/`prune`（不会猜删）。`backup.ReadManifest(dir)` 作为只读纯函数导出，供未来上层只读展示托管备份元数据（本次未新增 API/前端）。
- 保留规则：以 manifest 的 `CreatedAt`（创建成功时的时钟，UTC）降序（同时间按名称降序）取最新 `--keep`（1..1000）项；超出的项只有同时满足 **manifest 已记录 + 名称严格匹配 + 磁盘上是普通文件非符号链接 + 文件内容以 `VNGBKUP1` magic 开头** 才删除。外来文件、未入 manifest 的文件（包括看起来像备份/复制改名但未被记录的 `.vngbak`）、命名匹配但 magic 不匹配的损坏文件、符号链接、目录/设备等一律不删除，符号链接/非普通文件或 magic 不匹配的已跟踪项计入 `skipped` 并保留 manifest 条目。已被手工删除的 manifest 条目在下一次成功 `run`/`prune` 时被对账移除。本次新建的备份即使在时钟回拨下也不会被同一轮 prune 删除。若删除某文件失败，其余项继续处理，manifest 反映实际保留项，命令返回非零提示保留不完整。
- 失败语义：`run` 在创建备份失败（源读取失败、无 fingerprint、口令无效、写盘失败等）时立即返回错误，**不 prune、不修改 manifest**，已存在的备份原样保留，锁文件释放；创建成功但 manifest 更新失败时返回非零并报告新备份路径（不会删除任何旧备份）。`prune` 缺失/损坏 manifest 时不做任何删除。所有删除都先校验再执行，绝不基于文件名模式直接 `ReadDir→Remove`。
- 并发锁：`run` 与 `prune` 在 `DIR/.vantage-backup.lock` 上用 `O_CREATE|O_EXCL`（`0600`）获取排他锁，写入 `pid=<pid>`；同一目录已有活跃操作时第二个命令失败并提示 `another backup operation is already running`。锁在命令成功/失败后由 defer 删除；Unix 上若锁记录的 PID 已不存在（`ESRCH`）视为陈旧锁并替换一次，无法解析的锁或 PID 仍存活的锁按活动锁处理（fail closed）；锁路径若为符号链接/非普通文件则拒绝且不删除它。Windows 上不自动判定陈旧锁，需管理员确认无并发进程后手工删除。`list`/`verify-all` 只读，不取锁。

### 7.3 自动化示例（仅文档示例，本次未安装任何 timer/cron）

以下示例假定 root 的 0600 口令文件位于 `/root/vantage-backup.pass`，托管目录为 `/config/vantage/backups`（与安装脚本的 `BASE=/config/vantage` 一致，持久化在 root 盘；`backup run` 会在缺失时以 `0700` 创建；guardd 状态目录为 `/config/vantage/guardd`）。`backup run` 不需要 root 特权本身，但读取 guardd 状态目录通常需要 root 或相应读权限，因此 timer 以 root 运行是常见做法。

systemd timer（示例文件路径：`/etc/systemd/system/vantage-backup.service` 与 `.timer`，**仅示例，未写入系统**）：

```ini
# /etc/systemd/system/vantage-backup.service
[Unit]
Description=Vantage encrypted native-config backup
After=network-online.target

[Service]
Type=oneshot
UMask=0077
ExecStart=/config/vantage/bin/vantage-ctl backup run \
  --output-dir /config/vantage/backups \
  --keep 14 --prune \
  --passphrase-file /root/vantage-backup.pass \
  --state-dir /config/vantage/guardd
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ReadWritePaths=/config/vantage/backups
ProtectHome=read-only
```

```ini
# /etc/systemd/system/vantage-backup.timer
[Unit]
Description=Run Vantage encrypted backup after boot and daily

[Timer]
OnBootSec=10min
OnCalendar=*-*-* 03:20:00 UTC
RandomizedDelaySec=5min
Persistent=true
Unit=vantage-backup.service

[Install]
WantedBy=timers.target
```

使用上面带 `ProtectSystem=strict`/`ReadWritePaths` 的 unit 前，先创建目录：`install -d -o root -g root -m 0700 /config/vantage/backups`（`ReadWritePaths` 指向不存在的路径会导致 unit 启动失败）；二进制路径与 `deploy/go/install-on-vyos.sh` 的 `BASE=/config/vantage`、`$BASE/bin/vantage-ctl` 一致。若口令文件位于 `/root` 且 unit 设置了 `ProtectHome=read-only`，请确认 root 服务仍可读取（read-only 通常可读）或在实验主机调整并验证该加固项。

启用示例（管理员自行审阅并执行，本次未执行）：`systemctl daemon-reload && systemctl enable --now vantage-backup.timer`；查看：`systemctl list-timers vantage-backup.timer`、`journalctl -u vantage-backup.service`。`ProtectHome=read-only` 与 `/root/vantage-backup.pass` 组合可能限制读取，应把口令文件放到服务可读且仍为 0600 的受保护路径，或按主机情况调整该加固项；先用 `systemd-analyze verify` 或在实验主机验证 unit。可另建 `vantage-backup-verify.service/.timer` 运行 `vantage-ctl backup verify-all --output-dir ... --passphrase-file ...` 并把非零退出码交给告警。

cron 示例（`/etc/cron.d/vantage-backup`，仅示例）：

```cron
# m h dom mon dow user command
20 3 * * * root /config/vantage/bin/vantage-ctl backup run --output-dir /config/vantage/backups --keep 14 --prune --passphrase-file /root/vantage-backup.pass --state-dir /config/vantage/guardd >>/var/log/vantage-backup.log 2>&1
50 4 * * * root /config/vantage/bin/vantage-ctl backup verify-all --output-dir /config/vantage/backups --passphrase-file /root/vantage-backup.pass >>/var/log/vantage-backup.log 2>&1
```

注意不要把口令写进 cron 行或命令行参数（仅使用 `--passphrase-file`）；日志仅含工具输出（不含口令/明文/密文），但请限制日志文件权限。cron 与 timer 二选一，避免两套调度同时运行；虽然目录锁可防并发破坏，第二个任务会失败并产生告警噪声。

### 7.4 离机复制与校验示例

```sh
# 复制到已挂载的 NAS 目录（保留模拟的时间戳/大小；目标端目录权限自行收紧）
rsync -a --delete-after --include='*.vngbak' --exclude='*' /config/vantage/backups/ nas:/volume1/vantage-backup/router-a/

# rclone 到对象存储/S3 兼容远端（只上传 .vngbak，拷完在目标端或通过临时挂载运行 verify-all）
rclone copy /config/vantage/backups/ remote:vantage-backup/router-a/ --include '*.vngbak' --checksum

# scp 到另一台主机（不需带 manifest；manifest 只是本地保留跟踪）
scp /config/vantage/backups/*.vngbak backup@offsite.example:/srv/backup/router-a/

# 在离机副本上验证：需要对应口令文件，逐文件解密认证，不写任何文件
vantage-ctl backup verify-all --output-dir /mnt/offsite/vantage-backup/router-a --passphrase-file /etc/vantage/offsite-backup.pass
echo "verify-all exit=$?"   # 0=全部通过；1=有失败/没有任何备份；2=用法或口令缺失/无效
```

- 建议目标端保留比路由器上更多代（例如路由器 keep=14，离机保留 30–90 天/版本化对象存储并开启 object lock/不可变保留以防勒索删除）。`--delete-after` 仅在确认远端目录专用于该备份且 rsync 过滤正确时使用；本次工具不负责跨主机复制。
- `backup list` 只要求本地 `.vngbak` 文件，不需 manifest；离机目录可只放密文文件；`verify-all` 同样只扫描托管命名的普通 `.vngbak` 文件，忽略 manifest 与其他文件。离机目录若混入其他文件不受影响。
- **告警集成建议**：`verify-all` 退出码 0/1/2 可直接作为 systemd unit 成功/失败或 cron 告警条件；`run` 非零退出码表示备份或保留失败。不要仅依赖文件名/修改时间或 `list` 的未认证头部元数据判断备份可用性。`run` 失败不会清理旧备份，因此告警同时建议检查目录剩余 `.vngbak` 数量与最老备份年龄（例如通过 `ls`/监控或未来上层 API）。
- 不在本工具中实现：systemd/cron 安装、rclone/S3 SDK、跨主机复制重试、远端 manifest 对账、计划任务自愈、口令轮换重加密；这些由管理员/现有监控与运维系统编排。

### 7.5 B2 测试与边界

- `go/internal/backup` 新增：`Run` 4 轮创建 N=3 轮转（第 4 次仅删最旧、manifest/文件 0600、无锁与临时残留、保留项可 verify、manifest 无口令/明文）、`--snapshot` 透传、无 `--prune` 不删除但 manifest 跟踪、独立 `Prune`（含缺失条目对账与幂等）、失败不 prune 不改 manifest（源错误/无效 fingerprint/取消/损坏 manifest、锁释放）、外来文件/未入 manifest 的合法命名文件/坏 magic 文件/符号链接不被删除、被跟踪文件变符号链接时跳过不跟随、manifest 严格校验（损坏 JSON、版本、重复、路径穿越、缺失 updatedAt、符号链接、超大、非法字段）、并发锁（文件锁、活 PID 锁、不可解析锁 fail closed、非 Windows 死 PID 陈旧锁清理、符号链接锁拒绝）、`ListBackups`/`VerifyAll`（正确计数、篡改/错口令/托管命名垃圾、外来文件忽略、符号链接 skipped、空/缺目录、只读不改 manifest 与文件）。
- `go/cmd/vantage-ctl` 新增：B2 帮助纯 ASCII、新参数解析与 `--keep` 边界、缺必需参数退出 2、缺口令不创建目录、经 `run()` 的 `backup run`（`--prune` 轮转、无 `--prune` 不删除、自定义 `--prefix`、无口令/明文泄漏）、`list`（无需口令、`INVALID` 计数与退出码 1）、`verify-all`（正确 0、篡改/错口令/垃圾候选 1 与计数）、`prune`（删除跟踪旧备份、保留外来文件、无 manifest 拒绝）、缺/空目录行为。
- 仍为 fake/注入时钟与临时目录单测，不执行真实 vbash、systemd、cron、rclone、生产或 Lab 操作。真实路由器上的定时任务与离机链路需管理员在实验环境演练后自行部署；本次未安装任何 timer/cron。
