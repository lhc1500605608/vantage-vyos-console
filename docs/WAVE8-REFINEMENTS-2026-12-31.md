# 第八阶段：精简提示、Webhook 请求、系统设置与运维报表（2026-12-31）

仅部署测试机 `10.233.0.190`，生产未改；未写 NVMe。190 上用户已有主题与头像保留。全量 Go 测试在 Windows 出现一次既有 guardd IPC socket 偶发失败，单独复跑通过；其余包通过。`npm test` 214 通过/1 跳过，`npm run typecheck`、`npm run build`、Linux 静态构建通过。

## 1. 文案与导航

- 侧栏 Vantage 下不再显示任何页名/设备名；实时模式药丸移除；主题调色板按钮移除，改由系统设置管理外观。
- 全局 `.switch` 轨道改 `border-radius:999px`，恢复椭圆胶囊形状。
- 移除正常状态的常驻 info 提示与数据来源说明：ClientsPage 的 Kea/ARP/邻居/数据来源/可达性长句、Firewall/NAT/Routing/VPN/DHCP/Secrets/Users/AppCenter/Registry/WoL 等静态说明；保留真实错误、权限阻止、破坏性/断网确认与运行时告警。
- 后端 `GET /api/system` 健康正常时不再返回“健康指标为只读采集…unknown”通知；仅本机运行态不可用时提示。全站旧“未采集/未观测”保持为“未知/—/暂无数据”。
- WAN 无会话 live 状态只显示一条黄色提示“未配置 PPPoE 会话。”，管理员保留新建入口；不显示版本说明、汇总、负载/规划路线图、只读徽标或采集时间。后端不支持只显示黄色提示。有会话时才按实际配置显示概览/版本冲突/负载。
- 备份管理/CLI 参考去掉 v1/旧 vngbak 兼容说明、格式校验过程、仅路由配置/不含数据库等常驻免责声明；正常 `status.notice` 不渲染，真实失败/警告保留。系统设置页去掉冗长解释。

## 2. 温度与概览

- 前端 `keyTemperatures` 将异构 hwmon/thermal 名称归为 CPU、主板、硬盘、显卡四类；只选择每类代表温度，未知传感器不猜测、不展示原始长列表。显卡仅存在时显示。分类匹配 coretemp/k10temp/zenpower/x86_pkg_temp、acpitz/it87/nct/f7/w83 等、nvme/drivetemp/composite、amdgpu/nouveau/nvidia 等。
- Overview 健康区保留 CPU/内存/根分区仪表，删除“最高温度 + 原始传感器名”仪表与冗长说明；紧下方只列 CPU 温度、主板温度、硬盘温度、显卡温度（如有）。完整系统详情仍可显示 swap/磁盘/EDAC，概览不再堆叠。
- 190 浏览器实测只显示 CPU温度33.0°C、主板温度27.8°C、硬盘温度17.9°C；无“另N个”、无“采集于”、无 EDAC 干扰；CPU 使用率有真实读数。

## 3. Webhook 完整请求

- 持久渠道新增 `method`（POST/PUT/PATCH，默认 POST）、自定义 `headers`、`bodyMode`（vantage/json/form/text）与 `bodyTemplate`。模板单次替换占位符 `{{id}} {{event}} {{severity}} {{title}} {{message}} {{timestamp}} {{instance}} {{hostname}} {{payload}}`；json/form 自动转义，text 原样；最终 body 参与 HMAC 签名。
- 请求头/模板加密持久化，列表只返回 method、头名称（secret标记）、bodyMode/bodyConfigured；值、模板、URL路径/query、secret不回显。最多32头，禁止 CR/LF、Host/Content-Length/Transfer-Encoding/Connection/Upgrade/Proxy-*/X-Vantage-*；body≤256KiB。保留 HTTPS/TLS/重定向拒绝/SSRF边界。
- UI 通道表单加入 HTTP 方法、请求体格式、动态请求头行、清除已保存头、自定义模板输入；编辑空白保留已存敏感值。
- 190 实测：创建 PUT 渠道，自定义 `X-Custom-Token` 与 JSON 模板；单渠道测试接收 `PUT`、头正确、`application/json`、带 HMAC，解析正文得到 event/title/severity/timestamp；API/DB回显不含头值/模板/secret；删除渠道并关闭回环接收器。

## 4. 系统设置：镜像源与代理

- 新增 `/settings` 系统设置页（侧栏系统组）：外观（复用主题设置）、容器镜像源（Docker 官方 / 国内 DaoCloud / 自定义主机）、容器镜像代理。
- `GET/PUT /api/settings/system`、`POST /api/settings/system/proxy/ack`；管理员写，密码 AES-256-GCM 加密且永不回显；无数据密钥可存 URL-only 配置但拒绝存密码。
- 写 rootless Podman `registries.conf` 与 `podman-proxy.env` 均0600原子替换；`deploy/go/vantage-podman.service` 增加可选 `EnvironmentFile=-/config/vantage/data/podman-proxy.env`，仅 rootless engine 读取。保存后提醒需重启 Podman，API 本身不越权重启。
- 190 实测：初始手工 DaoCloud 配置导入显示国内镜像；切换 Docker 官方再切回 DaoCloud，文件内容正确；保存回环 HTTP/HTTPS 代理与加密凭据，文件脱敏/0600；root 重启 Podman 后 `/proc/PID/environ` 证实 HTTP_PROXY/HTTPS_PROXY/NO_PROXY 生效。随后清空代理、删除 env 文件、重启 Podman 验证环境变量消失，保留 DaoCloud mirror。
- 边界：Docker 商店搜索/标签仍使用部署期 `DOCKER_HUB_API_URL`，不随镜像源/代理即时切换；本轮只配置镜像拉取来源及 rootless engine 代理。

## 5. API Key 权限勾选

- 创建面板不再用“角色”下拉；改成“完全权限”复选框或逐项勾选8个权限。完全权限后端角色 admin；取消时按勾选派生 viewer/operator，并可一键只读/读写/清空。完全权限勾选后隐藏具体权限列表，列表卡显示完全权限/自定义权限/只读及具体项。
- 190 Chrome 实测：创建面板出现完全权限/只读/读写、8个权限复选框、无角色下拉；勾选完全权限后具体权限区隐藏；取消不创建密钥。后端真实 Bearer/X-API-Key/403/撤销401在上一轮已实测。

## 6. Podman 资源趋势与运行报表

- `GET /api/containers/insights`（viewer可读，非管理员隐藏 endpoint）返回实时汇总与最多6小时、约10s间隔的内存环形序列；只有页面轮询触发懒采样，无后台goroutine泄漏。运行容器统计最多4并发、4s总预算。
- 报表包含容器总数/运行/异常/停止/未使用，镜像总数/已用/未用，Compose运行/异常。异常为 unhealthy/dead/restarting/removed/unknown；未使用容器为 created 未启动；镜像按实际容器引用计已用。
- ContainersPage 顶部新增“资源与运行概览”：CPU、内存、网络收发三张SVG面积图 + 容器/镜像/Compose汇总卡，遵循当前主题。
- 190真实测试：通过 Vantage 拉取 alpine 并运行 CPU 忙循环容器。首次实测发现 Podman stream=false 的 `precpu_stats` 始终为0，CPU图表误报0；修复为跨采样累计 `cpu_usage.total_usage` 纳秒差/墙钟时间，首帧回退，容器消失清理基线。复测序列 CPU约100.0%、内存40,030,208字节、网络累计发送806→1016字节；报表 容器1/运行1、镜像1/已用1、Compose0/0。测试后删除容器/镜像并恢复DNS，清理后0容器/0镜像。API重启清空测试历史缓存。
- 边界：硬件资源未启用cgroup限额时 `--cpus/--memory` 会被rootless cgroup拒绝，这是实际测试中发现的环境约束；不影响无限制容器指标。网络计数在无运行容器或无网络数据时保持 null，不伪造0。

## 7. 终端操作与待办

- live `client.block` 将发现的终端 IP 生成带 `[VP:client:<id>]` 的受控转发链 drop（IPv4/IPv6），拒绝路由器/网关/管理地址/重复；`client.unblock` 删除跨族全部匹配托管规则，兼容旧payload。190实测对发现终端10.233.0.153拉黑：guard applied、quarantinedIds与管理规则出现；解除后规则删除、配置无残留。
- Clients抽屉新增拉黑/解除、固定IP、唤醒。`dhcp.reservation.update`补丁支持修改/删除映射，沿用地址池/子网/网关/重复/租约冲突校验；190无DHCP地址池，固定IP仅通过Go单测覆盖，未虚构实际配置。
- 网页可由root/管理员配置 WebDAV主机：`GET/PUT/DELETE /api/backups/webdav`，URL/用户名/密码加密存储，仅回显脱敏host与配置标记。`backup-run`通过同级Unix socket把本次目标临时传给guardd，`RunWithWebDAV`不修改全局状态/不落盘凭据；未配置时沿用guardd环境变量。备份管理新增“配置 WebDAV”模态框。
- 190实测界面API保存回环WebDAV+Basic凭据，运行备份上传收到 `/dav/...tar.gz` 3655字节、gzip magic正确、Basic鉴权正确、`Content-Type: application/gzip`，status上传 `ok`，随后删除配置。真实外网WebDAV仍未验证。
- **数据库备份未实现，已写 [BACKUP-DB-TODO.md](BACKUP-DB-TODO.md)**：包含数据范围（配置默认、审计/遥测可选）、全链路加密与密钥信封、`PRAGMA user_version`唯一schema版本、旧版本仅向前迁移/新版本拒绝、SQLite在线一致快照/完整性与外键检查、离线恢复顺序与回滚、会话/API Key/任务冲突语义、故障测试矩阵与P0–P4验收。当前归档仍仅路由配置，不恢复数据库/API Key/密钥。
- Webhook加密渠道仍需纳入离线数据密钥轮换脚本；本轮未改轮换工具。
