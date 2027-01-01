<div align="center">

# Vantage

**面向 VyOS 的现代中文网络运维控制台与配置安全守卫**

[![Release](https://img.shields.io/github/v/release/lhc1500605608/vantage-vyos-console?include_prereleases&style=flat-square&color=1f6feb)](https://github.com/lhc1500605608/vantage-vyos-console/releases)
[![Stars](https://img.shields.io/github/stars/lhc1500605608/vantage-vyos-console?style=flat-square&logo=github&color=f59e0b)](https://github.com/lhc1500605608/vantage-vyos-console/stargazers)
[![Forks](https://img.shields.io/github/forks/lhc1500605608/vantage-vyos-console?style=flat-square&logo=git&color=6366f1)](https://github.com/lhc1500605608/vantage-vyos-console/network/members)
[![Issues](https://img.shields.io/github/issues/lhc1500605608/vantage-vyos-console?style=flat-square&color=F48D73)](https://github.com/lhc1500605608/vantage-vyos-console/issues)
[![Last Commit](https://img.shields.io/github/last-commit/lhc1500605608/vantage-vyos-console?style=flat-square&color=2ea043)](https://github.com/lhc1500605608/vantage-vyos-console/commits/main)
[![Visitors](https://api.visitorbadge.io/api/visitors?path=https%3A%2F%2Fgithub.com%2Flhc1500605608%2Fvantage-vyos-console&label=Visitors&countColor=%230e8a16&style=flat-square)](https://github.com/lhc1500605608/vantage-vyos-console)
[![License: MITNC-1.1](https://img.shields.io/badge/License-MITNC--1.1-red?style=flat-square)](./LICENSE)

[![Go](https://img.shields.io/badge/Go-1.26-00ADD8?style=flat-square&logo=go&logoColor=white)](https://go.dev/)
[![React](https://img.shields.io/badge/React-19-61DAFB?style=flat-square&logo=react&logoColor=111827)](https://react.dev/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.9-3178C6?style=flat-square&logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![SQLite](https://img.shields.io/badge/SQLite-Embedded-003B57?style=flat-square&logo=sqlite&logoColor=white)](https://www.sqlite.org/)
[![VyOS](https://img.shields.io/badge/VyOS-2026.x%20%2F%201.5%2B-FF9000?style=flat-square&logo=linux&logoColor=white)](https://vyos.io/)
[![Podman / Docker](https://img.shields.io/badge/Podman%20%2F%20Docker-Ready-892CA0?style=flat-square&logo=podman&logoColor=white)](./docker-compose.yml)
[![Memory](https://img.shields.io/badge/RSS-~55%20MiB-2ea043?style=flat-square)](./docs/GO-NATIVE.md)

[![Antigravity](https://img.shields.io/badge/Built%20with-Antigravity-4285F4?style=flat-square&logo=googlegemini&logoColor=white)](https://antigravity.google/)
[![DeepSeek Harness](https://img.shields.io/badge/Co--built%20with-DeepSeek%20Harness-4D6BFE?style=flat-square&logo=deepseek&logoColor=white)](https://www.deepseek.com/)
[![Release CI](https://github.com/lhc1500605608/vantage-vyos-console/actions/workflows/release.yml/badge.svg)](https://github.com/lhc1500605608/vantage-vyos-console/actions/workflows/release.yml)

<p>
  <a href="#核心特性">核心特性</a> ·
  <a href="#系统架构">系统架构</a> ·
  <a href="#快速部署与升级">快速部署与升级</a> ·
  <a href="#变更安全与纵深防御">安全设计</a> ·
  <a href="#界面预览">界面预览</a> ·
  <a href="#本地开发与测试">开发指南</a> ·
  <a href="#许可证">许可证</a>
</p>

<img src="docs/screenshots/overview-light.png" alt="Vantage 概览界面" width="96%" />

</div>

---

## 为什么选择 Vantage

- **极致轻量的原生 Go 三件套**：静态编译的 `vantage-api` + `vantage-guardd` + `vantage-ctl` 直接托管 React 前端与 SQLite 数据库，无需 Node.js、Nginx、Redis 或外部数据库，实机常驻内存仅 **~55 MiB**。
- **不怕断网失联的配置守卫**：所有高危写操作经过 `暂存 → 逐行 Diff → 提交确认（commit-confirm）→ 自动回滚` 全链路保护；独立故障域守护进程 `vantage-guardd` 持续监测管理接口连通性，失联自动回滚，并附带纯 ASCII 应急终端 `vantage-ctl`。
- **完整的一体化路由与容器运维**：覆盖接口、多拨 WAN、静态路由、NAT 端口转发向导（含自动防火墙放行与 Hairpin 回流）、DHCP 地址池与静态 DNS、IPv4/IPv6 防火墙对象库、Conntrack 实时连接审计、WireGuard/Tailscale 远程接入，以及可选的无根 Podman / Docker 商店与 Compose 编排。
- **部署到升级闭环**：支持 VyOS 一键 CLI 安装/升级/回滚、Docker Compose 容器化部署，以及 WebUI 管理员一键在线升级与离线 `.tar.gz` 升级（严格 SHA-256 校验 + 自动回滚快照）。

---

## 核心特性

| 领域 | 能力概览 |
| --- | --- |
| **网络与路由** | 概览态势与主机健康监控、接口管理、多拨 WAN / PPPoE 受控运维、静态路由、NAT 端口转发向导（自动联动防火墙 + Hairpin NAT）、DHCP 地址池 / 静态分配 / 多源租约采集、静态 DNS 映射 |
| **防火墙与安全中心** | 转发 / 入站 / 出站三链规则编排与优先级交换、地址 / 网段 / 端口 / MAC 对象库、内核丢包日志采集、防护评分与威胁处置、一键双链封禁来源 IP、终端隔离与限速 |
| **流量审计与诊断** | 实时 Conntrack 连接表、NetFlow v5 与 HTTP 流记录接入、应用/域名/终端洞察与 CSV 防注入导出、内置 Ping / Traceroute / DNS / TCP 探测与 Wake-on-LAN |
| **容器与应用生态** | 可选无根 Podman 管理（容器实时 SSE 日志、原子更新回滚、镜像/网络/卷清理）、Docker Hub 镜像搜索与模板商店、安全子集 Compose 栈编排与 `${SECRET:name}` 密钥注入 |
| **远程接入** | WireGuard Peer 全生命周期管理（纯前端 Curve25519 密钥生成、二维码与 `.conf` 导出，私钥绝不落库）、Tailscale 只读态势面板 |
| **身份、备份与外观** | 多用户细粒度 RBAC、活跃会话管理与超时策略、TOTP / WebAuthn Passkeys / 恢复码、OIDC SSO、AES-256-GCM 加密配置与 SQLite 灾备归档（支持 WebDAV 定时备份）、多主题质感/玻璃透明度与自定义壁纸 |

---

## 系统架构

```mermaid
flowchart LR
    Browser["浏览器 / 移动端 WebUI"] -->|HTTPS / HTTP| API["vantage-api (非特权 uid=999)\nREST API · SPA · SQLite"]
    API -->|HTTPS API Key| VyOS["VyOS HTTP API"]
    API -->|Unix Socket (受限 OP)| Guardd["vantage-guardd (root)\ncommit-confirm · 失联回滚\n加密备份 · 原子自升级 · 只读观测"]
    API -.->|可选 Unix Socket| Podman["Rootless Podman\n容器 · Compose · 应用商店"]
    SSH["SSH / 串口管理员"] --> CTL["vantage-ctl\n纯 ASCII 应急 TUI / CLI"]
    CTL -->|Admin Unix Socket| Guardd
```

---

## 快速部署与升级

> 完整参数、环境变量与排错指引请见 [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)。

### 1. VyOS 一键命令行安装 / 升级 / 回滚（推荐）

```sh
# 首次安装（自动初始化配置、systemd 服务与跨版本持久化启动钩子）
curl -fsSL https://raw.githubusercontent.com/lhc1500605608/vantage-vyos-console/main/deploy/go/vantage-deploy.sh -o /tmp/vantage-deploy.sh
sudo sh /tmp/vantage-deploy.sh install --version latest

# 一键在线升级（自动 SHA-256 校验、创建回滚快照、原子替换并在探活失败时自动回滚）
sudo sh /config/vantage/vantage-deploy.sh upgrade --version latest

# 查看运行状态 / 紧急回滚到上一版本
sudo sh /config/vantage/vantage-deploy.sh status
sudo sh /config/vantage/vantage-deploy.sh rollback
```

### 2. Docker / Podman Compose 部署

```sh
git clone https://github.com/lhc1500605608/vantage-vyos-console.git
cd vantage-vyos-console

# 默认以 demo 模式启动（http://127.0.0.1:8787）；连接真实 VyOS 时配置 VYOS_MODE=live 及 API 参数
docker compose up -d

# 更新镜像并重建
docker compose pull && docker compose up -d
```

### 3. WebUI 在线升级与离线包升级

在 VyOS 原生部署下，管理员进入 **「系统与变更 → 版本与在线升级」** 即可：
- 一键检查 GitHub Release 最新版本与更新日志；
- 点击 **「升级至最新版本」**，由后端校验 `SHA256SUMS` 并交由 `vantage-guardd` 完成新二进制自检、快照留存、原子替换与平滑重启，页面自动重连刷新；
- 隔离网络环境下，可直接上传由 `deploy/build-release.sh` 构建的 `.tar.gz` 离线升级包。

---

## 变更安全与纵深防御

- **单一事务与提交确认**：同一时刻只允许一项配置事务；所有写入经 `guardd` 路径白名单校验并在 `commit-confirm` 保护窗口内生效，超时未确认自动回滚并核对配置指纹。
- **最小权限隔离**：`vantage-api` 始终以无特权账号运行；备份口令、LKG 快照、系统自升级与特权观测全部隔离在 `vantage-guardd` 侧，API 无法读取明文口令或执行任意命令。
- **零信任凭据保护**：VyOS API Key、Secrets Vault、TOTP 密钥、Compose YAML 与 WebDAV 凭据均以 `VANTAGE_DATA_KEY` 域分隔 AES-256-GCM 加密存储；运行配置快照自动脱敏敏感字段。
- **会话与审计安全**：`HttpOnly + SameSite=Strict` 会话 Cookie、活跃会话管理、SSE 长连接撤销实时踢出、CSRF 同源与自定义头校验、追加式操作审计日志。

---

## 界面预览

<table>
  <tr>
    <td width="50%">
      <img src="docs/screenshots/overview-light.png" alt="概览 - 浅色" />
      <p align="center"><sub>概览仪表盘（浅色主题）</sub></p>
    </td>
    <td width="50%">
      <img src="docs/screenshots/overview-dark.png" alt="概览 - 深色" />
      <p align="center"><sub>概览仪表盘（深色主题）</sub></p>
    </td>
  </tr>
  <tr>
    <td width="50%">
      <img src="docs/screenshots/change-review.png" alt="变更中心" />
      <p align="center"><sub>变更中心 · 逐行 Diff 与风险评估</sub></p>
    </td>
    <td width="50%">
      <img src="docs/screenshots/firewall.png" alt="防火墙编排" />
      <p align="center"><sub>防火墙规则与对象库编排</sub></p>
    </td>
  </tr>
  <tr>
    <td width="50%">
      <img src="docs/screenshots/app-center.png" alt="Docker 商店" />
      <p align="center"><sub>Docker 镜像商店与模板部署</sub></p>
    </td>
    <td width="50%">
      <img src="docs/screenshots/security.png" alt="安全中心" />
      <p align="center"><sub>安全中心 · 防护评分与封禁处置</sub></p>
    </td>
  </tr>
</table>

---

## 本地开发与测试

环境要求：**Go ≥ 1.26**、**Node.js ≥ 22.13**。

```sh
# 1. 安装前端依赖并启动 Vite 开发服务器（http://127.0.0.1:5173）
npm ci
npm run dev

# 2. 启动本地 Go API（默认 demo 演示模式，监听 http://127.0.0.1:8787）
cd go && go run ./cmd/vantage-api

# 3. 运行全量测试与生产构建
cd go && go test ./internal/... ./cmd/...
npm run typecheck && npm run build

# 4. 本地打包 VyOS 发行包（含 SHA256SUMS）
VERSION=v0.3.0 ARCH=amd64 sh deploy/build-release.sh
```

> 演示模式默认账号：`admin / admin`（管理员）、`operator / ops-demo`（操作员）、`viewer / view-demo`（只读访客）。请勿将默认口令的演示模式暴露到公网。

---

## 文档索引

| 文档 | 内容 |
| --- | --- |
| [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | VyOS CLI 一键部署、Docker Compose、WebUI 升级与 Release 构建手册 |
| [docs/GO-NATIVE.md](docs/GO-NATIVE.md) | Go 原生三件套架构、`vantage-guardd` 与 `vantage-ctl` 应急 TUI 详解 |
| [docs/ENCRYPTED-BACKUP.md](docs/ENCRYPTED-BACKUP.md) | 加密配置备份、SQLite 灾备归档、WebDAV 同步与离线恢复指南 |
| [docs/PHASE2-SECURITY.md](docs/PHASE2-SECURITY.md) / [PHASE3](docs/PHASE3-SECURITY.md) | RBAC、TOTP / Passkeys、Secrets Vault、OIDC 与主密钥轮换安全设计 |
| [docs/API.md](docs/API.md) | REST API 接口参考 |

---

## Star History

<div align="center">
  <a href="https://star-history.com/#lhc1500605608/vantage-vyos-console&Date">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=lhc1500605608/vantage-vyos-console&type=Date&theme=dark" />
      <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/svg?repos=lhc1500605608/vantage-vyos-console&type=Date" />
      <img alt="Star History Chart" src="https://api.star-history.com/svg?repos=lhc1500605608/vantage-vyos-console&type=Date" width="80%" />
    </picture>
  </a>
</div>

---

## 许可证

本项目采用 **[MIT + No Capture License (MITNC-1.1)](https://github.com/the-shop/mitnc)**（`SPDX-License-Identifier: LicenseRef-MITNC-1.1`，源码可用协议），完整条款请参阅 [LICENSE](./LICENSE)。

- 对非排除方（包括个人、团队、企业与科研机构）完全开放 MIT 风格的免费使用、修改、分发、再许可与商业使用权限；
- 明确保留文本与数据挖掘（TDM）权利，排除在公共作品上训练通用 AI 模型却实施**非对称研究限制**或**非对称 VIP 门控**的受控实体及其关联集团。
