# iStoreOS 插件兼容性评估与 Vantage 应用中心

## 结论

**不能把 iStoreOS/iStore 的 `.ipk`、`.apk`、LuCI 插件或 `.run` 安装包直接安装到 VyOS 上的 Vantage。** 这不是 UI 适配问题，而是运行时、包管理器和依赖体系不同。

官方 iStore 仓库自述为“标准的 OpenWrt 软件中心实现”，安装依赖 `luci-compat`，并按固件架构和 OpenWrt 版本解析依赖；官方也明确说明即使能装 iStore，其中的插件也不一定适配每个固件。

| 层次 | iStore / iStoreOS | Vantage / VyOS | 可否直接兼容 |
| --- | --- | --- | --- |
| 系统底座 | OpenWrt，procd、UCI、ubus | VyOS（Linux 路由系统） | 否 |
| 包格式 | opkg `ipk` / apk `apk`、`Packages.gz` / `packages.adb` | 不运行 opkg/apk 安装 LuCI 包 | 否 |
| 插件 UI | LuCI Lua/JS 控制器与菜单 | React 独立控制台 | 否，需重写 |
| 生命周期 | 安装脚本、`docker exec`、UCI 配置、taskd | 声明式容器模板 + Podman 兼容 API | 仅容器镜像等参数可人工转写 |
| 架构/设备 | 按 x86_64/aarch64、设备树、`/dev` 选择镜像或参数 | 取决于容器宿主与镜像架构 | 不能自动推断 |

### 调研证据

- iStore 的 `luci-app-store/Makefile` 定位为 `LuCI based ipk/apk store`，依赖 `libuci-lua`、`luci-lib-taskd` 等；`is-opkg` 调用 `apk`/`opkg`，`dotrun` 会直接执行上传的 `.run`。
- iStore 应用元数据（`app-meta-*`）只有标题、简介、标签、LuCI 入口、依赖、UCI 名称等，**不包含 Docker 镜像、端口、卷或环境变量**。容器如何运行藏在各个 `luci-app-*` 包的脚本中。
- 例如 Uptime Kuma 脚本可用 `louislam/uptime-kuma:1`、端口 `3001:3001`、卷 `/app/data`、`TZ` 等参数人工转写为声明式模板；Immich 是多容器 Compose；Jellyfin、Home Assistant 等依赖特权、host 网络、设备直通、按硬件选择镜像或安装后 `docker exec` 下载脚本，这些不应也不能自动降级成安全声明字段。
- iStore 应用中心不是独立 Docker/Compose 商店。官方 app-hub 是源码聚合仓，元数据目录仅用于文档展示。
- 因此 Vantage **不做假的“一键安装 ipk”**，提供 iStore 风格的应用商店体验：可浏览、搜索、分类、一键配置安装；后端是经过 schema 校验的声明式容器应用模板。可由管理员将简单的 Docker 应用人工整理为 `.vapp.json`。

参考：[iStore README](https://github.com/linkease/istore)、[is-opkg](https://github.com/istoreos/istore/blob/main/luci/luci-app-store/root/bin/is-opkg)、[openwrt-app-meta](https://github.com/istoreos/openwrt-app-meta)、[istoreos-app-hub](https://github.com/istoreos/istoreos-app-hub)。

## Vantage 应用模板（`.vapp.json`）

模板是纯 JSON 数据，不执行任何脚本。文件放在 `PLUGIN_DIR`（默认项目根目录 `plugins/`），管理员在应用中心点击“重新扫描插件”或调用 `POST /api/apps/reload` 后生效。

```json
{
  "schemaVersion": 1,
  "id": "uptime-kuma",
  "name": "Uptime Kuma",
  "version": "1.0.0",
  "description": "轻量自托管可用性监控",
  "category": "monitoring",
  "icon": "activity",
  "image": "louislam/uptime-kuma:1",
  "tags": ["监控", "告警"],
  "ports": [{ "name": "web", "label": "监控面板", "containerPort": 3001, "protocol": "tcp", "hostPort": 3001 }],
  "volumes": [{ "name": "data", "label": "监控数据", "containerPath": "/app/data" }],
  "env": [{ "key": "TZ", "label": "时区", "type": "text", "default": "Asia/Shanghai" }],
  "web": { "port": "web" }
}
```

支持字段：

- `schemaVersion` 必须为 `1`；`id` 小写短横线；`version`、`description`、`category`、`icon`。
- `image`：小写仓库路径、tag 或 `@sha256:` 摘要。生产建议固定 digest；内置模板为便于首次体验使用上游滚动 tag。
- `ports`：最多 12 个，主机/容器端口 1–65535，`tcp|udp`，名称唯一；`web.port` 必须引用一个 TCP 端口。
- `volumes`：最多 12 个**命名卷**，只能写容器内绝对路径，不支持任意宿主目录 bind。
- `env`：最多 20 个大写键，类型 `text|password|select|number|boolean`；`password` 值写入容器时传给 Podman，但不会进入 SQLite、标签、API 回读、diff 或审计（只显示掩码）。
- `tags`、`website`（仅 HTTPS）、`minMemoryMB`、`notes` 只作展示说明。
- 不支持：`privileged`、host 网络、任意 `command`、`entrypoint`、capabilities、设备直通、`docker exec`、安装钩子、多容器 Compose、远程脚本或 UI 插件代码注入。

### 安全边界

声明式模板降低了“插件即任意安装脚本”的风险，但**镜像本身仍是需要信任的代码**，容器运行时也不是强沙箱。仅管理员可安装、重新扫描、删除；操作员可启停/重启；只读访客仅查看。缺失或不安全字段的清单会被拒绝并显示在应用的插件错误提示中。不要把 `PLUGIN_DIR` 指向不可信用户可写目录。

## Podman 运行时（生产优先）

实时模式默认连接 Podman 的 Docker 兼容 API，不再假设必须有 Docker daemon：

- 默认 rootful Linux socket：`unix:///run/podman/podman.sock`；若设置了 `XDG_RUNTIME_DIR`，默认使用 `$XDG_RUNTIME_DIR/podman/podman.sock`。
- 可显式设置 `PODMAN_HOST` / `CONTAINER_HOST`；旧 `DOCKER_HOST` 作为兼容回退。Windows 开发环境的默认回退为 Docker Desktop named pipe，仅因本机无 Podman socket。
- 启动 rootful Podman 服务示例：`sudo systemctl enable --now podman.socket`；rootless：`systemctl --user enable --now podman.socket`。Vantage 进程用户必须有该 socket 的访问权限。
- 非本机 TCP 端点不推荐；明文 `tcp://` 需要显式 `CONTAINER_ALLOW_INSECURE_TCP=true`，仅限隔离实验。
- 引擎状态通过 API 识别显示 `Podman` 或 `Docker`；不可用时应用中心仍可浏览模板，但安装/生命周期操作被禁用并显示错误，不伪造已连接状态。
- **验证边界：** 当前开发机未安装 Podman/Docker，也没有对应 socket。因此真实引擎适配器通过本地模拟 HTTP 端点单测其请求/响应映射；完整安装、拉镜像及 rootless 端口/卷行为需要在真实 Podman 主机上验收。演示模式全部是明确标注的合成状态，不接触宿主容器引擎。

### 内置模板说明

- AdGuard Home、Nginx Proxy Manager、Uptime Kuma、File Browser、Syncthing：常规命名卷 + 桥接端口，可由 Vantage 管理。
- Home Assistant：仅提供安全的非特权桥接容器与 `/config` 命名卷；不包含 iStore 的特权 host 网络、USB 设备直通或自动下载 HACS 脚本。需要 Zigbee/Z-Wave 等设备直通时应使用独立部署方案，Vantage 不会偷偷放开特权。
- 默认主机端口使用 8081/8181/3001/8123/8082/8384 等高位端口，避免与 VyOS 本机 DNS/Web 服务冲突；安装时可修改映射。
