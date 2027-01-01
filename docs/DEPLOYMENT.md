# Vantage VyOS Console 部署与升级指南

Vantage 支持 **VyOS 原生部署（含 `vantage-guardd` 配置守卫与 WebUI 在线升级）** 和 **Docker / Podman 容器部署** 两种形态，所有发布产物均通过 `deploy/build-release.sh` 与 GitHub Actions 自动打包并附带 `SHA256SUMS`。

---

## 1. VyOS 一键命令行部署与升级

### 首次安装（自动初始化环境与开机自启钩子）
```sh
curl -fsSL https://raw.githubusercontent.com/lhc1500605608/vantage-vyos-console/main/deploy/go/vantage-deploy.sh -o /tmp/vantage-deploy.sh
sudo sh /tmp/vantage-deploy.sh install --version latest
```
> 首次安装若检测到 `/config/vantage/env/api.env` 不存在，会自动生成随机 `VANTAGE_DATA_KEY` 并使用初始管理员账号 **`admin` / `Vantage@2026!`**（可通过 `VANTAGE_INIT_PASSWORD=...` 覆盖）。请编辑填入 `VYOS_API_KEY` 后执行 `sudo systemctl restart vantage-api`，并在首次登录后前往「账户安全」修改默认密码。

### 命令行一键在线升级（含自动快照、SHA-256 校验与健康检查失败自动回滚）
```sh
sudo sh /config/vantage/vantage-deploy.sh upgrade --version latest
```

### 离线包升级 / 紧急回滚 / 状态查看
```sh
# 使用本地打包的发行包（推荐附带 --sha256）
sudo sh /config/vantage/vantage-deploy.sh upgrade \
  --tarball /tmp/vantage-vyos-console-v0.3.0-linux-amd64.tar.gz \
  --sha256 <64位SHA256>

# 回滚到升级前自动保存的快照
sudo sh /config/vantage/vantage-deploy.sh rollback

# 查看运行版本、服务状态与健康检查
sudo sh /config/vantage/vantage-deploy.sh status
```

---

## 2. WebUI 在线升级与离线包升级

在 VyOS 原生部署模式下，管理员登录控制台进入 **「系统与变更 → 版本与在线升级」**：
1. **检查更新**：实时比对当前构建版本与 GitHub Releases 最新版本及更新说明。
2. **一键在线升级**：后端仅从允许的 GitHub Release 域名下载对应架构（`linux-amd64` / `linux-arm64`）压缩包与 `SHA256SUMS`，严格校验 SHA-256 后移交 `vantage-guardd`（root）执行：
   - 防路径穿越 / 禁用符号链接 / 白名单文件结构校验
   - 新二进制 `--version` 自检
   - 备份当前版本至 `/config/vantage/rollback/pre-<timestamp>`
   - 原子替换 `bin/` 与 `web/` 并平滑重启服务
   - 前端自动轮询 `/api/health` 并在新版本上线后自动刷新
3. **离线升级包上传**：针对无外网的隔离路由器，可直接上传 `deploy/build-release.sh` 构建的 `.tar.gz` 包（支持填写预期 SHA-256）。

---

## 3. Docker / Podman 容器部署

仓库根目录已提供多阶段构建的 `Dockerfile` 与 `docker-compose.yml`（默认非 root `uid=999` 运行，内置健康检查）。

```sh
# 1. 启动（默认 demo 预览模式；连接真实 VyOS 时配置 VYOS_MODE=live 及 VYOS_API_URL/VYOS_API_KEY）
docker compose up -d

# 2. 更新镜像并重建容器
docker compose pull && docker compose up -d
```

常用环境变量：
- `VYOS_MODE`：`live`（真实 VyOS HTTPS API）或 `demo`
- `VYOS_API_URL` / `VYOS_API_KEY` / `VYOS_TLS_INSECURE`
- `DASHBOARD_ADMIN_USER` / `DASHBOARD_ADMIN_PASSWORD`
- `VANTAGE_DATA_KEY`（32 字节密钥，可用 `openssl rand -hex 32` 生成）
- 数据持久化卷：`/data`（保存 SQLite 数据库与外观资源）

---

## 4. 构建与发布新版本

本地构建标准发行包（含 `SHA256SUMS`）：
```sh
VERSION=v0.3.0 ARCH=amd64 sh deploy/build-release.sh
```
推送形如 `v0.3.0` 的 Git Tag 会自动触发 `.github/workflows/release.yml`，同时发布：
- GitHub Release（`linux-amd64` & `linux-arm64` `.tar.gz` + `SHA256SUMS`）
- GHCR 多架构镜像 `ghcr.io/lhc1500605608/vantage-vyos-console:latest` / `:v0.3.0`
