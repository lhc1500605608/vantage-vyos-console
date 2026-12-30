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

## 8. Web 管理（仅管理员：状态 / 立即备份 / 校验 / 下载密文）

第五阶段（2026-12-29）。guardd 仍是唯一持有备份口令、读写备份目录的组件；`vantage-api` 以非 root 的 `vantage-api` 用户运行，只通过现有的、按 peer UID 授权的 guardd API socket（`VANTAGE_GUARD_SOCKET`，默认 `/run/vantage/guardd-api.sock`）调用严格受限的备份操作。**不提供 Web restore / prune / delete**：恢复仍仅限 CLI `vantage-ctl backup restore`。

### 8.1 guardd 配置（root-only `/config/vantage/env/guardd.env`，0600）

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `VANTAGE_BACKUP_DIR` | `/config/vantage/backups` | 唯一受管备份目录。必须为绝对路径、无 `..` 段、非符号链接的真实目录；Unix 上须为仅属主可访问（`0700`）。不存在时首次 `run` 以 `0700` 创建（不会在仅查看状态时创建）。 |
| `VANTAGE_BACKUP_KEEP` | `14` | 保留份数，整数 `1..1000`。`run` 成功后按既有 `Run` 逻辑清理超出保留的最新之外且已入 manifest 的旧备份。 |
| `VANTAGE_BACKUP_PASSPHRASE_FILE` | 未设置 | 口令文件：普通文件、非符号链接、Unix 上属主为 guardd 运行用户且权限 `0600`（root:root 0600），去除末尾 CR/LF 后须满足口令强度。 |
| `VANTAGE_BACKUP_PASSPHRASE` | 未设置 | 口令的环境变量替代来源（root-only env；不得提交到仓库）。与 `_FILE` 二者只能设置一个。 |

- 口令强度沿用现有规则：至少 12 个字符、至多 1024 字节、合法 UTF-8、单行、非纯空白。**未配置口令、口令过弱、两个来源同时设置、口令文件不可用、目录/保留配置非法时，Web 备份为 disabled**：guardd 仍正常启动并保护路由；`GET /api/backups/status` 返回 `configured:false`、稳定的 `code` 与静态 `notice`；`run`/`verify`/`download` 返回 `503 BACKUP_DISABLED`。不会自动生成弱密钥、不会回退到默认口令。
- 口令只存在于 guardd 进程内存（`backup.Service` 私有副本），不写入目录/manifest、不返回给 API、不记录到日志或审计；guardd 退出时 `Close()` 清零。guardd 日志只记录 `event=backup_service state=ready|disabled code=...`。
- 审计与错误不回显口令、明文配置、密文、绝对路径或原始文件错误文本；只暴露固定错误码、托管备份名、大小、计数与时间。

### 8.2 HTTP API 契约（全部 `RequireRole(admin)`；写请求受全局 CSRF 保护）

写请求（`POST /api/backups/run|verify`）必须带 `Content-Type: application/json` 与 `X-Vantage-Client: web`（与现有全局 CSRF 校验一致，可为空请求体）；非管理员返回 `403 FORBIDDEN`，未登录 `401 UNAUTHENTICATED`，缺 CSRF 头 `403 CSRF_FAILED`，非 JSON `415`。错误统一为 `{"error":{"code":"...","message":"..."}}`。

#### GET `/api/backups/status`

正常、disabled、guardd 不可达或版本过旧时均返回 `200`（便于前端展示不可用原因）；仅在 guardd 返回非预期错误时返回 `502/503`。响应：

```json
{
  "reachable": true,
  "supported": true,
  "available": true,
  "configured": true,
  "code": "READY",
  "notice": "Encrypted backups are enabled. ... restore is available only from the CLI ...",
  "retention": 14,
  "entries": [
    {"name": "vantage-backup-20261229T120000Z-0123456789ab.vngbak", "size": 1234,
     "createdAt": "2026-12-29T12:00:00Z", "snapshot": "lkg-....boot", "hostname": "vyos-lab", "formatVersion": 1}
  ],
  "totalEntries": 1,
  "updatedAt": "2026-12-29T12:00:00Z",
  "lastOperation": {"kind": "run", "startedAt": "...", "finishedAt": "...", "ok": true,
                    "code": "OK", "name": "vantage-backup-...vngbak", "size": 1234, "kept": 1, "pruned": 0},
  "busy": false,
  "restorePolicy": "cli-only",
  "limits": {"maxDownloadBytes": 33574952, "downloadChunkBytes": 262144, "jobTimeoutSeconds": 90}
}
```

- `entries` 仅来自严格校验的 manifest（最近 20 份，新→旧），不含路径、指纹、口令或密文；`totalEntries` 为 manifest 总数；`updatedAt` 为 manifest `updatedAt`；没有备份时 `entries: []`。
- `lastOperation` 是 guardd 进程内最近一次 `run`/`verify` 的安全汇总（`kind: "run"|"verify"`，计数、生成名、`ok`、`code`），进程重启后为空。`run` 的 `code` 可为 `OK`/`FAILED`/`BUSY`/`TIMEOUT`/`CANCELED`；`verify` 为 `OK`/`FAILED`/`TIMEOUT`。
- `code` 取值：`READY`；`DISABLED_NOT_CONFIGURED`、`DISABLED_WEAK_PASSPHRASE`、`DISABLED_PASSPHRASE_FILE`、`DISABLED_AMBIGUOUS_PASSPHRASE`、`DISABLED_INVALID_BACKUP_DIR`、`DISABLED_INVALID_RETENTION`、`DISABLED_NO_SNAPSHOT_SOURCE`；API 层补充 `GUARD_UNREACHABLE`（guardd 不可达或 `VANTAGE_GUARD_SOCKET` 为 off）与 `UNSUPPORTED`（旧 guardd 拒绝备份操作或 API socket 未授权该调用）。
- `reachable`：API 能与 guardd API socket 通信并得到可识别应答；`supported`：guardd 支持受限备份操作；`available = reachable && supported && configured`。`configured:false` 时仍会尽量返回 `retention` 与可读的 manifest `entries`（仅元数据）。

#### POST `/api/backups/run`

无参数、空 JSON 请求体。调用既有 `backup.Run` 创建一份新备份（最新 LKG；AES-256-GCM + scrypt；`0600` 原子写）并在成功后按 `VANTAGE_BACKUP_KEEP` 清理。`200` 响应：

```json
{"name":"vantage-backup-20261229T120000Z-0123456789aa.vngbak","size":1234,
 "createdAt":"2026-12-29T12:00:00Z","snapshot":"lkg-....boot","kept":14,"pruned":1,"skipped":0,"retention":14}
```

不含服务器路径（`file`/`manifestPath` 不返回）、明文、口令或密文。`pruned`/`skipped` 为计数。失败码：`409 BACKUP_BUSY`（guardd 内已有任务或 CLI 持有目录锁）、`503 BACKUP_DISABLED`、`503 BACKUP_UNAVAILABLE`、`504 BACKUP_TIMEOUT`、`502 BACKUP_FAILED`。失败不会清理旧备份（沿用 `Run` 语义）。

#### POST `/api/backups/verify`

无参数、空 JSON 请求体。由 guardd 逐份对 manifest 跟踪的备份在**内存中**执行完整 `VerifyFile`（AES-GCM 认证/解密/头部与载荷一致性/配置校验和），不写文件、不改配置/guardd 路由状态、不需要 `vantage-api` 读文件。`200` 响应（即使存在失败项也是 `200`，以 `ok` 区分；同时写失败审计）：

```json
{"ok":false,"total":2,"passed":1,"failed":1,
 "results":[{"name":"vantage-backup-...vngbak","ok":false,"size":1234,"reason":"decrypt_failed"},
            {"name":"vantage-backup-...vngbak","ok":true,"size":1234}]}
```

`reason` 为固定码：`missing`、`not_regular`、`unreadable`、`size_mismatch`、`too_large`、`decrypt_failed`、`invalid_file`；不回显原始错误、路径、密文或明文。结果按 manifest `createdAt` 新→旧。单次最多校验 `1000` 份（超过返回 `422 BACKUP_TOO_MANY`，请用 CLI `verify-all`）。其它失败码：`409 BACKUP_BUSY`、`503 BACKUP_DISABLED`、`503 BACKUP_UNAVAILABLE`、`504 BACKUP_TIMEOUT`、`502 BACKUP_FAILED`（例如 manifest 损坏）。

#### GET `/api/backups/download/{name}`

- `name` 必须严格匹配托管命名 `<prefix>-YYYYMMDDTHHMMSSZ-<12 hex>.vngbak`（无 `/`、`\\`、`..`、控制字符）且在 manifest 中有记录；否则 `400 BACKUP_INVALID_NAME`。合法格式但未入 manifest / 文件缺失 → `404 BACKUP_NOT_FOUND`；文件为符号链接/非普通文件/大小与 manifest 不一致/非备份 magic → `409 BACKUP_FILE_UNSAFE`；任务进行中 → `409 BACKUP_BUSY`。
- 成功 `200`，响应头：`Content-Type: application/octet-stream`、`Content-Disposition: attachment; filename="<name>"`、`Content-Length`、`Cache-Control: no-store`、`X-Content-Type-Options: nosniff`；响应体为**原始密文文件字节**（与磁盘文件逐字节相同，不含明文/口令/额外包装）。
- 读取路径：API 不直接读备份文件，也不落地临时密文；guardd 先校验目录/manifest/文件安全性，按 `256 KiB` 原始密文分块返回（每块 JSON base64 约 350 KiB，远低于 IPC 1 MiB 行上限），首块附带整份密文的 SHA-256 与总大小；API 在内存中拼接（上限为格式上限 `MaxBackupBytes = 33,574,952` 字节，约 32 MiB + 包头）并核对总大小、块边界、整文件 SHA-256 与备份 magic，任一不符返回 `502 BACKUP_DOWNLOAD_INTEGRITY`，不发送部分数据。每块请求都是新的 guardd IPC 连接，带独立 10 秒超时；guardd 在每块重新校验名称、manifest 跟踪、非符号链接、大小与 magic。manifest 跟踪文件在下载期间被并发清理/替换时，API 丢弃已拼出的整份数据并返回错误。
- 该路由只返回上述受管密文，不接受任何路径参数或任意文件名，也不返回 manifest、口令文件、快照、状态目录或其它任何文件。

#### 明确不提供

`POST /api/backups/restore`、`/api/backups/prune`、`/api/backups/delete` 等均未注册（`404`）；API socket 的备份操作集合只有 `backup-status`、`backup-run`、`backup-verify`、`backup-download`。恢复、独立 prune、口令轮换、离机复制仍仅通过 `vantage-ctl backup ...` 在主机端执行。

### 8.3 guardd API socket 受限协议（与 `router` 共用同一 socket，独立 op 名）

复用 `go/internal/ipc` 的按行 JSON 协议与 peer UID 白名单（`VANTAGE_GUARD_API_UIDS` / `vantage-api` 用户；未授权 peer 在读取请求前即被 `FORBIDDEN` 拒绝）。新增请求字段 `name`/`offset`/`length` 与响应字段 `backupStatus`/`backupRun`/`backupVerify`/`backupChunk`；其余操作若携带这些字段或备份操作携带任何额外字段均返回 `INVALID_REQUEST`。请求解码仍 `DisallowUnknownFields`。

| `op` | 请求参数 | `ok:true` 响应字段 |
| --- | --- | --- |
| `backup-status` | 无 | `backupStatus`（同上 `Status`，但无 API 层的 `reachable/supported/available`） |
| `backup-run` | 无 | `backupRun`（同上 `RunSummary`） |
| `backup-verify` | 无 | `backupVerify`（同上 `VerifySummary`） |
| `backup-download` | `name`（严格托管名，且在 manifest 中）、`offset`（`>=0`）、`length`（`1..262144`） | `backupChunk: {name, offset, totalSize, sha256(仅 offset=0), data(base64)}` |

协议错误码：`BACKUP_DISABLED`（消息为静态 notice）、`BACKUP_BUSY`、`INVALID_NAME`、`NOT_FOUND`、`UNSAFE_FILE`、`INVALID_REQUEST`、`TOO_MANY`、`BACKUP_TIMEOUT`、`BACKUP_CANCELED`、`BACKUP_FAILED`、`FORBIDDEN`。guardd 不返回任何路径或原始错误文本。

### 8.4 并发、超时与生命周期

- guardd `backup.Service` 用读写锁实现单飞：`run`/`verify` 取排他锁（`TryLock`，已有任务立即 `BACKUP_BUSY`，不排队），`download` 取共享读锁（有任务立即 `BACKUP_BUSY`，多个下载可并行）。`run` 还受既有 `.vantage-backup.lock` 目录锁保护，与 CLI `vantage-ctl backup run/prune` 互斥（锁被占用同样映射为 `BACKUP_BUSY` → HTTP 409）。
- guardd 任务超时 `90s`（`Service.jobTimeout`）；API IPC 超时：status `3s`、run/verify `100s`、每块 download `10s`、dial `2s`；HTTP 下载总时长由块数×单块超时自然有界。备份任务在 guardd 的每连接 goroutine 中执行，不占用主循环，不影响 guardd 探针心跳/看门狗；`run` 的 scrypt/IO 可能短时占用 CPU。
- API 模块在 `vantage-api` 退出时 `Close()` 取消在途 guardd 调用；guardd 退出时等待在途任务/下载后清零内存口令。下载不写任何临时文件，API 与 guardd 都不缓存密文到磁盘。

### 8.5 测试与边界

- `go/internal/backup` 新增 `Service` 单测：缺口令/弱口令/非法目录（相对路径、`..`、普通文件、Unix 下 `0755` 目录）/非法保留/空源均 disabled 且不创建目录、不泄漏口令或路径；`Run` 保留轮转（keep=2，第 3 次清理 1 份）与 manifest 一致；`Status` 最近 20 份截断、`totalEntries`、`busy`、`lastOperation`、无路径/指纹/口令/明文；`Verify` 全部通过、篡改密文 `decrypt_failed`、错误口令同一泛化原因、目录/符号链接/大小不符/非备份内容/缺失的固定 `reason`；分块下载（37 字节块）重组与磁盘密文逐字节相同、首块 SHA-256 正确、无明文/口令；路径穿越/非托管名/未入 manifest/空名/越界 offset 与 length/未跟踪托管命名文件/符号链接/错误大小/非 magic 全部拒绝；`Run`/`Verify`/下载与 `opMu` 互斥及目录锁占用返回 `ErrBusy` 且不删他人锁；损坏 manifest 时四操作均失败、不误删且错误不含 canary；校验 1000 份上限与 status 截断；disabled 时仍可读既有 manifest 元数据。
- `go/cmd/vantage-guardd` 新增：无口令默认 disabled；env 口令与口令文件两种启用路径；两者同时设置、弱口令/含换行口令、非数字/越界 keep、相对/`..` 目录、缺失口令文件均 disabled 且 notice 不回显口令/路径；guardd API handler 对 `backup-status/run/verify/download` 的参数走私、非法/穿越名、未跟踪名、`restore-lkg`/`backup-restore`/`backup-prune`/`backup-delete` 全部拒绝，不触碰 router backend；无口令时 status 仍返回说明、其它备份操作 `BACKUP_DISABLED`。
- `go/internal/backupweb` 新增使用真实 `ipc.Server`（Unix socket，注入 peer 身份）与真实 `httpapi.Server`（demo 模式、真实登录会话）的端到端测试：未登录 `401`；operator/viewer 对四个路由全部 `403` 且不触发任何操作；缺少 `X-Vantage-Client` 的 POST `403 CSRF_FAILED`、非 JSON `415`；admin `run` 三次（keep=2）→ 磁盘仅剩最新 2 份、第 3 次 `pruned=1`；`status` 的最近条目/`lastOperation`/`retention`/`limits` 且 JSON 不含口令、明文 canary、目录、指纹；`verify` 全通过；`download` 以 100 字节块跨多次 IPC 重组后与磁盘密文逐字节相同（随后再以默认块大小下载另一份），响应头正确；审计含 `backups.run/verify/download` 成功记录，详情/目标不含口令、明文、路径、指纹；拒绝非法名、未跟踪托管命名文件（含目录内外来文件）、多种 `..`/`%2F`/`%5C`/双重编码穿越、`restore/prune/delete` 路由不存在（`404`）、`GET /api/backups/run` 非 200；Unix 上跟踪文件被替换为符号链接时下载 `409 BACKUP_FILE_UNSAFE` 且不返回密文；拒绝后原密文仍可完整下载。
- 同一端到端套件另覆盖：guardd 无口令时 `available/configured=false`、`run/verify/download` 均 `503 BACKUP_DISABLED` 且不创建目录、失败尝试写审计；并发 `run` 阻塞在快照源时第二个 `run`、`verify`、`download` 立即 `409 BACKUP_BUSY`，首个任务完成后可继续 `verify` 成功；旧 guardd 拒绝备份 op 时 status `reachable:true,supported:false,code:"UNSUPPORTED"`、写操作 `503 BACKUP_UNAVAILABLE`；socket 不存在 → status `GUARD_UNREACHABLE`；`VANTAGE_GUARD_SOCKET=off` → 路由保留但 `GUARD_UNREACHABLE` 且写操作 `503`；未授权 peer 在 `ipc.Server` 层即被 `FORBIDDEN` 拒绝且拿不到任何状态/下载数据（直接连接读取拒绝行恒为 `FORBIDDEN`；客户端在服务端读取请求前即关闭连接时，完整请求可能因 RST 竞态表现为 `GUARD_IO`，Windows 上更常见，同样不产生任何操作或数据）；直接 IPC 请求验证未知字段、参数走私、`restore/delete/prune` 拒绝、穿越名 `INVALID_NAME`、未跟踪托管名 `NOT_FOUND`、超大 length `INVALID_REQUEST`；客户端对篡改的整文件摘要返回 `INTEGRITY`、对 chunk 名称不符返回 `GUARD_PROTOCOL`，均不返回部分数据。
- `go/internal/config` 新增：`VANTAGE_GUARD_SOCKET` 默认值、显式覆盖、`off/disabled/none/direct` 禁用、相对/`..`/控制字符/超长拒绝；`ALERT_GUARD_SOCKET` 不影响备份模块。
- 未在真实 VyOS 上部署或运行；所有测试使用临时目录、临时 Unix socket 与快速 KDF（`N=16384`）加速，真实默认 KDF 为既有 `N=32768,R=8,P=1`。Windows 测试跳过 POSIX 权限位与符号链接部分；Linux 上这些断言生效。真实环境需在实验机验证：guardd.env 中口令文件权限（root:root 0600）、备份目录 `0700`、`vantage-api` 对 socket 的访问、以及通过反向代理打开 Web 下载后浏览器保存的密文字节与磁盘一致。


## 9. 整合归档（.tar.gz）、WebDAV 目的地与离线 TUI 导入（2026-12-30）

本轮把正常备份改为**每次一个整合的 `.tar.gz` 归档**，本地目录为默认目的地，新增可选的 root-only WebDAV 上传目的地，并在离线救援 TUI 加入紧急导入（仅路由配置）。旧的 `.vngbak` 密文文件继续可被 list/verify/verify-all/prune/restore/import 读取与恢复。

### 9.1 归档内容与格式（v1）

```text
<prefix>-YYYYMMDDTHHMMSSZ-<12 hex>.tar.gz   (当前托管备份默认命名；mode 0600，临时文件 + fsync + 原子 rename + 目录 fsync)
└── gzip(tar, USTAR)
    ├── manifest.json           有界明文清单（≤ 16 KiB，非敏感元数据，无凭据/明文配置/口令）
    └── router-config.vngbak    旧版 AES-256-GCM/scrypt 加密信封（明文路由配置仅存在于 GCM 密文内）
```

- **包含什么**：guardd LKG 原生路由配置快照（critical emergency restore payload）以及一份有界清单。**不包含** Vantage SQLite 数据库、设置、用户、WebAuthn/TOTP、审计记录、`VANTAGE_DATA_KEY`、Vault、租约或前端产物；清单明确记录 `databaseIncluded:false`、`restorePolicy:"router-config-only"`、`payloads:[{name:"router-config.vngbak",type:"router-config",encrypted:true}]`。因此本归档**不是**整机/整套 Vantage 灾备；数据库与主密钥仍按既有运维流程备份。
- **manifest.json 字段**：`kind:"vantage-consolidated-backup"`、`formatVersion:1`、`createdAt`、`hostname`、`snapshot`、`sourceFingerprint`、`encryption:"AES-256-GCM/scrypt"`、`databaseIncluded:false`、`restorePolicy:"router-config-only"`、`payloads[{name,type,size,sha256,encrypted:true}]`。解析使用严格 JSON（未知字段拒绝），版本必须为 1；若声明 `databaseIncluded:true`、未知 payload 类型或未加密 payload 一律拒绝（旧二进制不会误当数据库已恢复）。
- **认证与校验**：manifest 为明文（与旧格式 header 同级，仅非敏感元数据），真正机密性与完整性来自内层 `.vngbak` 的 AES-256-GCM + AAD scrypt 密钥派生。读取/校验/恢复时：先检查 gzip magic 与上限 → 只接受固定白名单成员名的**普通文件**（禁止目录/符号链接/硬链接/设备/PAX 异常成员；不落盘、不做路径拼接，因此 `../`、绝对路径等直接拒绝）→ 校验 manifest 严格字段/上限 → 核对 payload 实际大小与 SHA-256 → 用口令解密内层信封并验证 GCM tag、header/payload 一致性、内嵌 fingerprint 与配置 SHA-256 → 交叉核对 manifest 的 snapshot/fingerprint/hostname/createdAt 与内层明文 header 完全一致。gzip CRC/长度 trailer 会被完整读取校验，tar end marker 之后的多余数据或 gzip 尾部之后的垃圾数据也会被拒绝。
- **上限**：manifest ≤ 16 KiB；payload ≤ 旧格式上限（原生配置 ≤ 32 MiB）；gzip 文件 ≤ `MaxArchiveBytes = MaxBackupBytes + 16 KiB + 64 KiB`（约 33.66 MB，托管文件/下载/服务统一使用 `MaxManagedBackupBytes`）；解压后的 tar 流同样有硬上限（防 gzip bomb）；成员数 ≤ 4 且 v1 实际固定为 2。
- **创建**：`backup create --output FILE` 在 FILE 以 `.tar.gz` 结尾时写归档，否则写旧 `.vngbak`（保持脚本兼容）；`backup run`、guardd 服务/Web “立即备份”与定时任务始终写 `.tar.gz` 归档。明文配置只在内存中用于构造内层密文，不产生明文临时文件。
- **扩展边界**：为未来把 Vantage DB 等加密 payload 纳入归档，格式已预留 `payloads` 列表；新增 payload 类型需要提升 `formatVersion` 并实现对应恢复语义与运行中一致性/主密钥检查。本版本不实现 DB 归档，也不会把缺失的 DB 报告为已备份。

### 9.2 CLI 恢复与导入

```sh
# 先停止 guardd
systemctl stop vantage-guardd

# 恢复/导入（root，必须 --yes）；两种文件均接受，扩展名必须与内容 magic 一致
vantage-ctl backup restore /config/vantage/backups/vantage-backup-20261230T120000Z-0123456789ab.tar.gz --yes --passphrase-file /root/vantage-backup.pass
vantage-ctl backup import  /root/old-legacy.vngbak --yes --passphrase-file /root/vantage-backup.pass
```

- `backup import FILE --yes` 是 `backup restore FILE --yes` 的等价别名；成功输出包含 `container: tar.gz`（或 `vngbak`）、`payloads: router-config`、`Vantage database NOT included or restored`、`outcome: RESTORED`。
- 恢复流程不变：root + Linux + `--yes` + guardd 离线（WAL 无活跃事务、admin socket 不应答；不确定则 fail-closed）→ 捕获当前配置写紧急快照 → 解密归档并验证 → 暂存 0600 文件 → `LoadCommit` → 实时指纹比对 → 仅匹配时 `Confirm` → `Save`；不匹配时重新加载并验证紧急快照，绝不确认未验证目标。恢复失败/取消不改配置。
- 恢复只替换路由配置；**不触碰** Vantage SQLite 数据库、用户、设置、审计、`VANTAGE_DATA_KEY`、guardd LKG 清单或 WAL。
- 扩展名/魔数检查：gzip 内容的文件必须命名为 `.tar.gz`；`.tar.gz` 文件若内容不是归档则拒绝；旧 `.vngbak`（以及历史 `.vngbk` 等任何非 `.tar.gz` 后缀）保持兼容。

### 9.3 离线救援 TUI 导入（纯 ASCII，本地 root 控制台）

1. 先停止 guardd；以 root 启动离线控制台：`vantage-ctl --direct`（或在线 TUI 失去 guardd 连接自动切换离线）。
2. 进入 **Snapshots** 视图（键 `2`）。提示行显示 `i Import`，空 Diff 区域提示 `Press i to import a backup (.tar.gz or .vngbak) and restore router config.`。
3. 按 `i` 打开有界路径输入（≤ 512 个可打印 ASCII 字符；不支持浏览器/远程上传，只读本机文件路径），输入 `.tar.gz` 或旧 `.vngbak` 路径并回车。
4. TUI 调用 `backup.InspectFile` 校验归档结构/manifest/载荷校验和/内层 header 一致性并读取元数据（无需口令），然后显示二次确认：`CONFIRM: Restore router config only (DB NOT restored) from <file> [<container>, snapshot <snap>, host <host>]?`。确认前不会调用任何恢复动作；按 `n`/Esc 取消。
5. 按 `y` 后：若已提供 `--passphrase-file` 或 `VANTAGE_BACKUP_PASSPHRASE` 则直接使用；否则进入**掩码口令输入** `PASSPHRASE (hidden): ****`（只显示星号，口令保存在独立缓冲区，不进入 `ScreenState.Input`，回车提交后清零；Esc 取消并清零）。TUI 中不接受 `--passphrase-file -`（stdin 读取）。
6. 提交后调用与 `backup restore` 相同的 `backup.Restore` 管线（root 检查、guardd 离线探测、紧急快照、LoadCommit、指纹校验、Confirm、Save）；成功显示 `Backup imported: router config restored and saved (DB not restored).`，失败显示错误且不宣称成功。
7. 在线（guardd 正在运行）时按 `i` 会被拒绝并提示先停止 guardd 再使用 `vantage-ctl --direct`；因为无法安全占用运行中的系统。TUI 渲染保持 80×24 纯 ASCII、无 ANSI 转义。

### 9.4 本地目录、manifest 与保留

- `backup run` / guardd `Service.Run` 仍使用同一受管目录（guardd 默认 `/config/vantage/backups`，0700 root-only）与目录锁；每次生成一个 `.tar.gz` 归档并记录到 `.vantage-backup-manifest.json`（0600，原子写）。
- manifest 条目新增可选字段：`container`（`"tar.gz"`/`"vngbak"`，旧 manifest 无此字段时按文件名后缀推断）、`uploadStatus`（`"ok"`/`"failed"`）、`uploadCode`（静态错误码，仅失败时）、`uploadedAt`。manifest version 仍为 1，旧条目仍可读；新字段被严格校验。
- 保留规则不变：只删除 **manifest 已记录 + 严格托管命名 + 磁盘上普通文件非符号链接 + 内容 magic 与容器匹配**（`.tar.gz` → gzip magic `1f 8b`；`.vngbak` → `VNGBKUP1`）且超出最新 `--keep` 的本地归档；外来文件、未跟踪文件、坏 magic、符号链接/目录/设备一律不删。混合目录（旧 `.vngbak` + 新 `.tar.gz`）可一起 list/verify-all/prune/restore。
- 失败语义不变：创建失败不 prune、不改 manifest；上传失败只把上传状态记为 `failed`，**不删除或破坏本地归档**。

### 9.5 WebDAV 目的地（可选，root-only 配置）

| 变量 | 说明 |
| --- | --- |
| `VANTAGE_BACKUP_WEBDAV_URL` | 目录 URL（末尾自动补 `/`）。必须 `https://`；仅回环主机（`localhost`、`127.0.0.0/8`、`::1`）允许 `http://`（测试/本地）。禁止 URL 内嵌用户名口令、query、fragment、`..`/`.` 路径段、控制字符；长度 ≤ 2048。 |
| `VANTAGE_BACKUP_WEBDAV_USERNAME` | Basic Auth 用户名（非空、≤255、无控制字符、不含 `:`）。 |
| `VANTAGE_BACKUP_WEBDAV_PASSWORD_FILE` | 推荐。仅属主可读的 0600 普通文件（非符号链接/目录/设备），去除末尾 CR/LF；空文件拒绝。 |
| `VANTAGE_BACKUP_WEBDAV_PASSWORD` | 环境变量替代（root-only env）；与 `_FILE` 同时设置视为配置冲突。 |

- guardd 启动时由 `loadGuardBackupService` 读取上述 root-only env；CLI `backup run` 读取进程环境。**Web/API/前端不接收、不保存、不回显** URL 路径、用户名、口令或口令文件路径。
- 配置非法（URL 非 HTTPS、缺用户名、缺口令、口令文件权限过宽/缺失、同时设置两个口令来源等）**不会禁用本地备份**：本地归档照常创建与保留；本次运行的上传状态记为 `failed`，`uploadCode` 为静态码（如 `WEBDAV_INSECURE_URL`、`WEBDAV_INVALID_URL`、`WEBDAV_MISSING_PASSWORD`、`WEBDAV_PASSWORD_FILE`、`WEBDAV_AMBIGUOUS_PASSWORD` 等）。CLI 输出 `webdav upload: FAILED (code=...); local backup kept` 并退出 1；guardd `lastOperation` 记为 `ok:false`/`UPLOAD_FAILED`，HTTP `POST /api/backups/run` 仍返回 200 与本地 `RunSummary`（含 `uploadStatus/uploadCode`）。
- 上传：本地归档写入并记录 manifest 之后，按 `PUT <目录URL><归档文件名>` 发送，仅设置 `Authorization: Basic ...`（`req.SetBasicAuth`）、`Content-Type: application/gzip`、固定 `User-Agent` 与 `Content-Length`；**不接受任意自定义 header**。使用独立 `http.Transport`：`Proxy:nil`（不走环境代理，避免凭据被代理看到）、`TLS MinVersion 1.2` 且强制证书校验（不跳过）、连接/握手/响应头超时、整体上下文超时（默认 60s 且不超过 60s，同时受 guardd 90s 任务超时约束）。`CheckRedirect` 返回 `http.ErrUseLastResponse`，任何 3xx 记为 `WEBDAV_REDIRECT` 失败且不向重定向目标发送凭据。响应体最多丢弃 4 KiB。2xx 视为成功；401/403 → `WEBDAV_AUTH`；其它非 2xx → `WEBDAV_HTTP_STATUS`；超时 → `WEBDAV_TIMEOUT`；网络/TLS 错误 → `WEBDAV_NETWORK`。**上传结果与日志/错误只含静态码，不含 URL、路径、用户名、口令或原始网络错误**。
- **保留**：只上传新归档，不向 WebDAV 发送 DELETE/MOVE；远端保留（例如配合 NAS 快照/版本化/object lock）由管理员手工或外部工具管理。若旧本地归档被 prune，远端副本不会随之删除。
- 上传是 `backup run`/`Service.Run` 同步流程的一部分（在目录锁内），失败不回滚本地归档；不实现断点续传、重试队列或后台重传。远端目录需已存在且支持对目标路径 PUT。

### 9.6 Web API 与管理员界面变化

- `GET /api/backups/status` 新增：`entries[].container`、`entries[].uploadStatus/uploadCode/uploadedAt`、`webdav:{configured,target,code,notice}`（`target` 仅 `scheme://host[:port]`，不含路径/凭据）、`lastUpload:{name,status,code,at,target?}`、`lastOperation.uploadStatus/uploadCode`；`limits.maxDownloadBytes` 更新为 `MaxManagedBackupBytes`。原有字段保持兼容；状态、校验、下载响应仍不含口令、明文、路径、指纹或密文。
- `POST /api/backups/run` 返回 `RunSummary` 新增 `container`、`uploadStatus`、`uploadCode`、`uploadTarget`（脱敏）、`uploadedAt`；上传失败仍 HTTP 200 并带 `uploadStatus:"failed"`，本地备份已保留，审计详情标注上传失败码。
- `POST /api/backups/verify` 对 `.tar.gz` 与 `.vngbak` 均执行完整校验（归档结构/清单/载荷校验和 + 内层 GCM 解密认证）；失败 `reason` 仍为固定码：归档结构/校验损坏 → `invalid_file`；口令错或内层 GCM 认证失败 → `decrypt_failed`。
- `GET /api/backups/download/{name}` 接受托管命名的 `.tar.gz` 与 `.vngbak`：归档返回 `Content-Type: application/gzip`，旧文件返回 `application/octet-stream`；`Content-Disposition` 文件名与所选一致。仍通过 256 KiB IPC 分块 + 整文件 SHA-256 + 容器 magic（gzip `1f 8b` 或 `VNGBKUP1`）校验后才在 API 内存中拼出完整文件；上限为 `MaxManagedBackupBytes`。前端下载前按后缀校验对应 magic。
- 管理面板（`BackupManagerPanel`）：事实区展示“WebDAV 目的地”（已配置时显示脱敏 `scheme://host` 与启用/异常状态，未配置显示仅本地）与“最近 WebDAV 上传”（成功/失败码/时间/归档名）；条目列表显示容器徽标（`tar.gz`/`vngbak`）与上传结果；创建成功/上传失败提示区分“本地归档已保留”；下载按钮为“下载归档”；恢复说明改为“主机 CLI 或离线 TUI `i` 导入，仅恢复路由配置，不恢复数据库”。**仍不提供 Web restore/prune/delete**；不接收口令或 WebDAV 凭据。
- CLI 参考卡片补充 `.tar.gz` 归档、WebDAV env、`backup import` 与离线 TUI `i` 导入说明。

### 9.7 测试与边界（本轮）

- `go/internal/backup` 新增：归档创建/格式成员/清单字段/权限/无明文与口令/InspectFile 免口令/VerifyFile 与 openBackupData 往返/错误口令 `ErrDecrypt`/旧 `.vngbak` 兼容/扩展名与 magic 不一致拒绝；归档 Restore 成功顺序与结果；归档 ciphertext 篡改（连同 manifest 校验和更新）、载荷校验和不符、manifest 元数据与内层 header 不一致、截断/尾部垃圾/gzip trailer 损坏；路径穿越/绝对路径/符号链接/硬链接/目录/设备/重复 manifest/成员顺序/未知字段/版本 2/数据库声明/数据库 payload/未加密 payload/超大 payload/坏校验和/坏快照名/空 payload/重复 payload 声明等恶意归档全部拒绝且不落盘；混合 `.vngbak`+`.tar.gz` 的 list/verify-all/prune 与容器字段校验；WebDAV env 校验（HTTPS 强制、回环 http、URL userinfo/query/fragment/`..`、用户名/口令文件权限/空文件/双来源等）；httptest 伪 WebDAV：PUT 成功（方法/路径/Basic Auth/Content-Type/无额外 header/字节一致/无明文或口令）、401、507、3xx 拒绝（重定向目标零请求、零 Authorization）、超时、自签名 TLS 校验失败、本地文件/名称守卫、错误文本不泄漏用户名/口令/URL 路径/原始网络错误；`Run` 成功/失败/配置非法时的 manifest 上传字段与本地保留；`Service.Status/Run` 的 WebDAV 脱敏与 `lastUpload`/`UPLOAD_FAILED`、状态 JSON 不泄漏凭据/路径/口令。
- `go/cmd/vantage-ctl` 新增：`backup create --output x.tar.gz` 归档创建与 `verify`；`backup import` 无 `--yes` 守卫、归档导入成功（fake 后端事件顺序、暂存清理）、篡改归档在触碰后端前拒绝、`.vngbak` 改名 `.tar.gz` 扩展名不一致拒绝；`backup run` 配合 WebDAV env 成功/失败/配置非法（退出码、stdout/stderr 不泄漏、本地归档保留且可 verify、manifest 上传状态）；TUI `i` 键完整状态机：提示/路径输入/头部校验/二次确认/掩码口令输入（仅星号、不写入 Input、提交/取消清零）/配置口令（env 与文件）直通/在线拒绝/无效归档拒绝/恢复失败不宣称成功/渲染纯 ASCII 80×24。`go/internal/rescue` 新增 Snapshots 视图 `i Import` 提示与 `PromptSecret` 掩码渲染/长掩码截断测试。
- `go/internal/backupweb` 端到端测试更新为归档默认（`Content-Type: application/gzip`、gzip magic、`application/gzip` 下载头、`MaxManagedBackupBytes` 限额）且继续覆盖 RBAC/CSRF/审计/穿越/符号链接/并发等。
- 未部署、未 SSH 生产或 Lab、未在真实 VyOS 上执行 TUI/vbash 恢复；所有测试为临时目录、httptest、fake 后端与快速 KDF。
- 已知边界：归档不含 Vantage DB/用户/审计/主密钥；WebDAV 仅上传新归档，不删除远端旧文件、不重试、不处理远端目录自动创建；导入仅恢复路由配置，数据库恢复不在本次范围；旧 `.vngbak` 可继续被新二进制读取，但旧二进制不能读取新 `.tar.gz` 归档。
