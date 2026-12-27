# Docker 商店与 Podman 管理台设计

## 1. 产品分工

- **Docker 商店 `/apps`**：面向“发现、下载、安装、使用”。以熟悉的 Docker 镜像和容器应用为单位，展示本地镜像是否已就绪、体积、健康状态；一键配置端口/环境变量安装。底层仍只通过 **Podman 的 Docker 兼容 API** 运行，不要求安装 Docker daemon。
- **Podman 管理 `/containers`**：面向“运维、观测、编排”。一个页面集中管理容器、镜像、网络、存储卷、资源占用、Compose 栈；支持手动拉取任意公开镜像并显示进度。
- **Compose 面板**：Docker 商店里的单容器模板适合一键安装；需要数据库、缓存、前后端多个容器协作时使用原生 Compose 栈。定义由管理员在界面编辑、校验、部署，不执行宿主上的 `docker compose`/`podman-compose` 命令。

命名上把面向用户的商店叫 Docker 商店，是因为镜像、tag、ports、volumes、Compose 是用户熟悉的 Docker 生态概念；运行时状态卡会明确显示 Podman、Docker 兼容或模拟引擎，不把 Podman 伪装成 Docker daemon。

## 2. 镜像下载与本地就绪

`POST /api/images/pull`（仅管理员）接受镜像引用，如 `nginx:1.27`、`redis:7-alpine`、`ghcr.io/owner/app:latest`。未写 tag 时规范化为 `:latest`；只接受小写仓库路径、合法 tag 或 `@sha256:` digest，拒绝空格、shell 字符及附加字段。私有 registry 认证不在本版范围，不接收或保存 registry 密码。

- 后端建立有界的内存拉取任务（保留最近 50 条），相同引用正在拉取时合并到同一任务。
- `GET /api/images/pull/:id` 返回 `queued → pulling → done|error`、`progress.status`、已下载/总量、百分比。真实引擎流式 JSON 进度会按各 layer 聚合与限频；演示引擎提供快速确定性进度但不会联网。
- 前端弹窗显示进度条、字节进度与错误，结束时自动刷新镜像列表/商店就绪状态。
- 商店模板对比 `imagePresent`：本地已有准确 tag 才显示“镜像已就绪”，否则提示安装时拉取。安装仍会自动拉取缺少的镜像；下载按钮只是让管理员可以提前下载、检查或供 Compose 使用。
- 任务状态不落库，Vantage 重启后历史进度清空；已下载镜像由 Podman 持久化。

## 3. 占用、健康与服务在线

### 3.1 占用

`GET /api/containers` 返回 `usage`：

| 字段 | 含义 | 实时来源 |
| --- | --- | --- |
| `imagesBytes` | 本地镜像总大小 | `/images/json` 的 Size |
| `containersWritableBytes` | 容器可写层，不含镜像与命名卷 | `/containers/json?size=1` 的 SizeRw；引擎不支持时标记未知 |
| `volumesBytes` | 命名卷占用 | 卷 UsageData；未报告时 `volumesSizeKnown:false` |
| `totalBytes` | **已知**占用合计，不是宿主总磁盘 | 上述已知项相加 |
| `reclaimableImagesBytes` | 未被容器使用的镜像占用估算 | 可删除的未使用镜像 |
| `reclaimableVolumesBytes` | 未挂载到容器的卷占用估算 | 未使用卷 |

不得把未知卷大小显示为 0；界面明确写“引擎未报告/已知占用合计”。demo 为合成的镜像、可写层、卷大小，全部标注模拟。删除卷仍是破坏性操作，是否真正回收宿主磁盘取决于引擎/文件系统。

### 3.2 健康与在线

- 容器 `health`：`healthy | unhealthy | starting | none | unknown`。实时值来自容器列表 `State.Health.Status` 或 `Status` 中的 `(healthy)/(unhealthy)/(health: starting)`；没有健康检查为 `none`，不把它等同于故障。
- 在线状态来自引擎容器 state；应用卡片和 Compose 服务行同时展示“运行状态 + 健康状态”。停止/退出即离线；运行但健康检查失败标为异常；Compose 栈只要有运行服务且存在 unhealthy 就标为 `degraded`。
- **不伪造主动 HTTP 探测。** Vantage 不会把任意 `webUrl` 当健康检查目标去发起服务端请求；容器自身 HEALTHCHECK 才反映应用内部健康，容器 running 只代表进程在运行。浏览器可点击“打开界面”由用户访问实际服务。

## 4. 原生 Compose 栈

### 4.1 为什么自研受限编排层

直接拼接 `podman compose`/`docker-compose` 命令会把 YAML 中的宿主路径、`privileged`、设备、host 网络等直接暴露到控制台宿主机，也依赖外部 CLI/Compose provider 及版本。Vantage 改为：

1. 使用 `yaml` 库严格解析 YAML（128 KB、唯一键、禁止警告/歧义语法、限制别名展开）。
2. 校验并转换到明确的数据模型；高权限字段直接拒绝。
3. 通过既有 Podman 兼容适配器创建栈专属网络、命名卷、容器；按 `depends_on` 拓扑顺序启动。
4. 用 `vantage.stack`、`vantage.service`、`vantage.compose` 标签关联资源，不依赖名称猜测。

### 4.2 支持的安全子集

| 类别 | 支持 |
| --- | --- |
| 顶层 | `services`（1–16 个）、`networks`、`volumes`；旧 `version` 与内部 `name` 忽略并警告 |
| 服务 | `image`、`restart: no/always/unless-stopped/on-failure`、`depends_on`（列表，自动拓扑排序）、`labels` |
| 命令 | `command` / `entrypoint`：字符串按容器内 `/bin/sh -c` 处理，或字符串数组；只在目标容器内运行 |
| 环境 | `environment` 映射或 `KEY=VALUE` 列表；值规范化为字符串；不支持从宿主环境透传空值 |
| 端口 | `主机端口:容器端口[/tcp\|udp]`、`IPv4:主机端口:容器端口`；长语法 `target/published/protocol/host_ip/mode:host`；固定数字端口，无范围/随机端口。**未写 IP 时默认 `127.0.0.1`**，显式 `0.0.0.0` 允许但返回 DNAT/防火墙暴露警告 |
| 持久化 | 仅命名卷 `source:/container/path` 或 `{type: volume, source, target}`；顶层可声明 local 卷；自动声明被服务使用的命名卷并警告 |
| 网络 | 服务列表/映射到栈内 bridge 网络（可省略，自动 default）；顶层 `driver: bridge` 与 `internal`；每服务可多网络 |
| 健康 | `healthcheck.test`（字符串/`CMD`/`CMD-SHELL`/`NONE`）、`interval`、`timeout`、`retries`、`start_period`、`disable`；Compose 时长如 `10s`、`1m30s`、`500ms` |
| 标签 | 映射或 `KEY=VALUE` 列表，禁止使用保留的 `vantage.*` 前缀 |

**明确拒绝：** `privileged`、host 网络、`pid/ipc/uts/userns` host、`cap_add/cap_drop`、设备直通、`security_opt`、`sysctls`、自定义 user/runtime、`volumes_from`、extends、build、deploy 资源声明、secrets/configs、宿主目录 bind、tmpfs、外部卷、非 local 卷驱动、`driver_opts`、macvlan/host 网络驱动、只读挂载、网络 aliases/静态 IP。错误在保存/部署前显示，不静默忽略。

### 4.3 资源命名与生命周期

- 栈名小写字母开头、字母数字短横线 2–20 字符。
- 网络 `vantage-stack-<stack>-<network>`；命名卷 `vantage-stack-<stack>-<volume>`；容器 `vantage-stack-<stack>-<service>`；全部限制在引擎命名长度内。
- **部署**：预检容器名/端口/网络冲突→创建网络与卷→按依赖顺序创建并启动容器。中途任何失败回滚本次已创建容器、卷、网络，不留下半套服务。失败定义保留并显示 `lastError`，管理员可下线清理。
- **启动/停止/重启**：按依赖顺序操作（停止为逆序）；demo/实时的容器动作由适配器执行。缺少服务容器时提示重新部署。
- **重新部署**：先校验新 YAML；无效不改动运行栈。校验通过后重建服务容器并保留命名卷/网络数据；重新部署会短暂中断服务。若运行时创建失败，回滚此次新容器并记录失败，旧容器不会自动恢复，因此生产修改前应保留可恢复的 Compose 定义。
- **下线**：停止并删除该栈容器与栈网络，从 Vantage 移除定义；默认保留命名卷，管理员可显式 `removeVolumes:true` 同时删除。数据卷删除不可恢复。
- Compose 栈中的服务不算作 Docker 商店单个应用，不出现在已安装应用计数中；在容器页可见其 `stack/service` 标签，在 Compose 面板按栈管理。

### 4.4 安全与敏感信息

- **细粒度权限（2026-12-27 整改）：** 默认 `operator` 仅 `containers.managed.operate`（可看脱敏后的栈摘要与启停/重启，原始 YAML 被剥离）；`compose.yaml.read`、`compose.deploy` 需管理员逐项授予。管理员隐式全部权限。部署/重新部署/下线或查看原始定义的非管理员若未获授权返回403并审计；审计不记录 env。
- **Compose `environment` 敏感值：** 定义需保存以便回看/重部署。配置 `VANTAGE_DATA_KEY` 后 `composeYaml` 以 AES-256-GCM 加密写入 `container.stacks.v1`（`enc:v1:<iv>:<tag>:<ciphertext>`），POSIX DB/WAL/SHM 自动 `0600`、目录 `0700`；缺/错 key 或篡改拒绝读取，不会回退明文。未配 key 时为兼容明文；启用 key 前已存在的旧明文页/WAL/备份不会自动擦除，需轮换旧秘密或重建库。使用随机一次性密码，密钥独立妥善备份。审计仅记录栈名、服务数量、运行计数，不记录 env。
- **部署前拦截与并发：** 3 个内置示例的端口全部回环；Redis 示例 `REDIS_ARGS` 带 `--requirepass change-this-redis-password`，n8n 保留数据库占位密码。原样部署/重部署含已知占位值返回 `400 VALIDATION_ERROR`，必须改为强密码。`AsyncMutex` 串行 deploy/redeploy/down/lifecycle；并发4路同名严格1成功+3×409仅一条记录。
- `command/entrypoint/healthcheck` 是容器内指令，不经过 Vantage 宿主 shell；但镜像本身仍可执行任意代码。获 `compose.deploy` 的非管理员等同被授予该主机上部署容器权限，应仅授予受信任运维。应使用可信镜像、固定 tag/digest、rootless Podman，并定期清理未使用栈。
- **真实 VM 复验：** 2026-12-27 新构建对接隔离 VyOS VM rootful Podman 5.8.8，配置 `VANTAGE_DATA_KEY` 后部署只含隐式 `"16379:6379"` 的栈，实际绑定 `127.0.0.1:16379`，Redis HEALTHCHECK `healthy`，`sudo nft list chain inet netavark NETAVARK-HOSTPORT-DNAT` 含 `ip daddr 127.0.0.1 tcp dport 16379`。测试定义、栈容器、卷、镜像及临时密钥已清理。
- 示例只作模板，不代表已实际拉取/运行这些第三方镜像；生产使用前请核对镜像版本、许可证、架构与安全公告。

## 5. API 摘要

| 方法与路径 | 权限 | 用途 |
| --- | --- | --- |
| `POST /api/images/pull` | admin | 创建/复用拉取任务 202 |
| `GET /api/images/pulls` / `/api/images/pulls/:id` | admin/operator | 任务列表/轮询进度 |
| `GET /api/stacks` | admin；或 `containers.managed.operate` / `compose.yaml.read` | 栈摘要；原始 `composeYaml` 仅 admin/`compose.yaml.read`，否则 null；非管理员 engine endpoint 清空 |
| `GET /api/stacks/examples` | admin 或 `containers.managed.operate` | 3 个安全示例 Compose，端口回环 |
| `POST /api/stacks/validate` | admin 或 `containers.managed.operate` | 只校验不部署，返回规范化摘要/warnings/error |
| `POST /api/stacks` | admin 或 `compose.deploy` | 部署并启动；占位密码400；并发互斥 |
| `POST /api/stacks/:name/start|stop|restart` | admin 或 `containers.managed.operate` | 栈生命周期，写操作互斥，返回脱敏 YAML |
| `POST /api/stacks/:name/redeploy` | admin 或 `compose.deploy` | 校验后停止旧容器再重建，保留卷；并发互斥 |
| `POST /api/stacks/:name/down` | admin 或 `compose.deploy` | 先停止再删除运行容器并下线；body `{removeVolumes:boolean}` |

## 6. 验证状态与下一步

- 自动化覆盖：Compose 解析/高权限拒绝/循环依赖/时长与健康检查、demo 多服务部署、健康状态、镜像来源、启动顺序、冲突回滚、保留/删除卷、重新部署；镜像拉取进度/去重/权限/脱敏；容器适配器的拉取流、SizeRw/health、多网络/命令/健康检查 mock 测试。
- **真实隔离 VM 验收（2026-12-27，VyOS 2026.11，amd64，内置 Podman 5.8.8）：** 通过 SSH 加密隧道把 Vantage live 适配器连接到测试 VM rootful Podman API，实际完成：
  - 引擎识别 `podman / available:true / 5.8.8 / API 1.44 / overlay`，读取真实镜像与 `SizeRw`；镜像/可写层占用为真实值，卷 UsageData 未报告时保持 `volumesSizeKnown:false`。
  - 手动拉取 `redis:7-alpine`：任务 `simulated:false`，最终 `done`、40,382,816 字节、约 7.5 秒，镜像真实出现在本地列表。
  - 原生 Compose 部署 `vantage-lab`：真实拉取 nginx/redis、创建 bridge 网络与两个命名卷、按依赖启动；返回 `running 2/2`，Redis 真实 HEALTHCHECK 为 `healthy`。真实验证了停止 `0/2 exited`、再启动 `2/2 healthy`、下线删除运行中容器/网络/两个命名卷。
  - 真实验收发现并修复：Podman 兼容列表不含 health 时对 Vantage 托管容器补充 inspect；实时端口按容器端口/protocol 映射回模板名称以生成正确 `webUrl`；商店/栈卸载与下线前先停止运行中容器，避免真实引擎 `container state improper` 拒绝删除。
- **仍有边界：** VM 的 rootless Podman bridge 缺少 `pasta/slirp4netns`，`--network=host` 的 hello-world 可运行但默认 bridge 失败；上述真实验收使用 rootful Podman。测试 VM 是精简 lab 环境，rootful conmon 的宿主端口发布访问超时（容器内部 File Browser 页面实际返回 HTML）。File Browser 上游已归档且镜像健康检查仍假设80端口，模板已改用非 root 高位端口8080并提示归档风险，但真实状态可能显示 `unhealthy`；不建议把它作为生产首选。未做真实 Podman 压测、私有仓库或所有模板逐一安装验证。
- 后续：私有 registry 凭据/密钥存储、digest 固定与更新提醒、Compose `configs/secrets` 的安全后端、受限只读 bind 的可选显式开关、构建镜像、导出标准 `compose.yaml`/备份恢复、栈级聚合日志与告警、实时 CPU/内存统计。
