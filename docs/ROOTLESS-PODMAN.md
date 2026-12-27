# Rootless Podman 与独立域名 HTTPS 部署指南

本指南配合 Vantage 的 Docker 商店、Podman 管理台与 Compose 栈使用。它是运维模板，不会由 Vantage 自动修改宿主机、安装软件包或重载代理。真实设备操作前先在隔离环境验证；不要把生产凭据写入仓库。

## 1. 推荐拓扑

```text
浏览器
  │ HTTPS（独立主机名，独立证书）
  ▼
Caddy / Nginx（可信反向代理，仅暴露 443）
  ├── vantage.example.internal ──► 127.0.0.1:8787  Vantage 控制台
  ├── files.example.internal   ──► 127.0.0.1:8082  某容器应用 UI
  └── ...
                                       │
                               Vantage 服务账号
                                       │ 仅 Unix socket（同一 UID 的 rootless Podman）
                                       ▼
                              Podman + netavark/pasta
                                       │
                         容器只发布到 127.0.0.1 或明确指定内网口
```

- Vantage 与每个容器应用使用**不同 DNS 名与证书**。不要把容器端口放在控制台同域名的其他端口上，也不要让 `vantage.example.internal/api` 反向代理到容器。
- Vantage 会话 Cookie 已收窄为 `Path=/api; HttpOnly; SameSite=Strict`，但独立域名仍是隔离浏览器来源、Cookie、Service Worker 与权限的根本措施。设置 `CONTAINER_PUBLIC_HOST=vantage.example.internal` 生成正确打开链接。
- Vantage 仅监听 `127.0.0.1:8787`，由反向代理 TLS 终止。设置 `COOKIE_SECURE=true`、`TRUST_PROXY=true`，并保持 `CSRF_REQUIRE_HEADER=true`。仅在可信代理后启用 `TRUST_PROXY`；限流按 socket 对端地址，不信任伪造 `X-Forwarded-For`，因此反代后多用户共享代理桶，需要在代理层增加按真实客户端的限速。
- 模板：[Caddyfile.example](../deploy/Caddyfile.example)、[nginx-vantage.conf](../deploy/nginx-vantage.conf)、[vantage.service.example](../deploy/vantage.service.example)。替换域名、证书路径、UID/路径并先用 `caddy validate` 或 `nginx -t` 检查。

## 2. Rootless Podman 前置条件

一般 systemd Linux 发行版：

1. 创建专用服务账号（示例 `vantage`），不要用 root 运行 Node/Vantage。
2. 安装 rootless Podman 及用户态网络组件：`podman`、`netavark`、`aardvark-dns`、`pasta`（或 `slirp4netns` 作为后备）、`fuse-overlayfs`（老内核/文件系统需要时）、`newuidmap`/`newgidmap`、`uidmap`。包名随发行版变化，以发行版官方 rootless Podman 文档为准。
3. 确认 `/etc/subuid` 与 `/etc/subgid` 为该账号分配了从属 UID/GID 范围（通常安装 `podman`/`shadow` 包时创建）：
   ```bash
   grep '^vantage:' /etc/subuid /etc/subgid
   ```
4. 让用户管理器在未交互登录时持续运行：
   ```bash
   sudo loginctl enable-linger vantage
   ```
5. 以该账号运行无特权 Podman，并启用用户 socket：
   ```bash
   sudo -iu vantage podman info
   sudo -iu vantage systemctl --user enable --now podman.socket
   sudo -iu vantage systemctl --user status podman.socket --no-pager
   ```
   实际 socket 通常为 `/run/user/<vantage-uid>/podman/podman.sock`。Vantage 服务与该 socket 必须是同一 UID，或由系统管理员仅授权该专用账号；不要放宽 socket 为所有用户可写。
6. 在该账号环境中验证：
   ```bash
   sudo -iu vantage podman info --format '{{.Host.Security.Rootless}} {{.Host.NetworkBackend}} {{.Host.OCIRuntime.Name}}'
   sudo -iu vantage curl --unix-socket /run/user/$(id -u)/podman/podman.sock http://d/_ping
   ```
   预期 `true`、`netavark`，`_ping` 返回 `OK`。Vantage `.env` 配置：
   ```dotenv
   PODMAN_HOST=unix:///run/user/1000/podman/podman.sock   # 把 1000 换成实际 UID
   CONTAINER_DEFAULT_BIND_IP=127.0.0.1
   ```
   `CONTAINER_HOST` 可作为兼容名；无需启用 `CONTAINER_ALLOW_INSECURE_TCP`，推荐只用 Unix socket。不要把 socket 暴露到 TCP/公网；socket 等价于该账号可运行容器的权限。

### 精简 VyOS / 自建镜像注意事项

- Vantage 只调用 Podman 的 Docker 兼容 HTTP API，不需要 Docker daemon 或 Docker CLI。
- Rootless 容器默认 bridge 网络需要 `pasta`（Podman 5 默认）或 `slirp4netns`。本项在隔离 VyOS 2026.11 实验机实测：系统自带 Podman 5.8.8，`--network=host` 的 hello-world 可运行，但默认 bridge 报 `could not find pasta`；这不是 Vantage Compose 解析问题，应安装发行版提供的用户态网络助手后再验收。
- 不要在 VyOS 上盲目用其它发行版仓库覆盖系统包；使用 VyOS 支持的软件来源、定制镜像或独立 Linux 主机运行容器工作负载。若只能用 rootful Podman，应另设低权限 socket 路径/代理，避免把 root socket 暴露给非专用账号。Vantage 实时适配器已用隔离 VM rootful Podman 5.8.8 真实验证。
- rootless 低端口（<1024）通常不能直接发布。Vantage 内置示例使用高位主机端口（如 8082、18080、16379），默认绑定回环；外部访问由 TLS 反向代理转发到回环端口。
- 观测到 cgroup/user session 警告时，确认 `loginctl enable-linger`、用户管理器与 `XDG_RUNTIME_DIR` 正常；不要用禁用 cgroup 限制来掩盖问题。rootless 资源限制与 rootful 不同，应实测内存、pids、overlay 存储与 SELinux/AppArmor。

## 3. 发布地址与软路由防火墙

- 商店安装默认 `127.0.0.1`，Compose 隐式端口默认同样回环；`CONTAINER_PUBLIC_HOST` 只影响链接生成，不会改变发布地址。
- 需要 LAN 访问时，推荐“应用只绑定回环 + HTTPS 反向代理独立域名”。若显式绑定内网 IP，确认该地址确为受控接口。
- **不要随意选择 `0.0.0.0`。** 在软路由/多网卡/同机 VyOS 上，容器运行时 netavark 的 `PREROUTING` DNAT 可能先于 VyOS `INPUT` 转发表，使端口绕过原本只保护设备自身的规则；应同时在 VyOS `forward`/宿主防火墙明确放行策略。Vantage UI 对通配绑定显示警告；Compose 校验返回 warnings。
- 2026-12-27 在隔离 VM 真实部署隐式 `16379:6379` 后，netavark nftables `NETAVARK-HOSTPORT-DNAT` 包含 `ip daddr 127.0.0.1 tcp dport 16379`，Podman 返回 `127.0.0.1:16379`。这是默认最小暴露面行为的实测证据。
- 外部代理只需访问 Vantage 和需要的应用回环端口；管理界面不建议裸露到公网。需要远程访问时优先内网 VPN，并在代理层做访问控制与限速。

## 4. 密钥与备份

- 配置 `VANTAGE_DATA_KEY`（至少 32 字节随机值，推荐 64 位 hex）以启用 Compose 定义静态加密；独立 Secrets Vault 与 TOTP MFA 密钥同样依赖该主密钥。密钥放 `/etc/vantage/vantage.env` 并限制权限，不要提交、不要仅和数据库备份放同一位置。
- POSIX 下 Vantage 自动将数据目录设 `0700`、SQLite/WAL/SHM 设 `0600`。容器引擎数据仍由 Podman 与系统账号权限保护，应分别备份并限制读取。
- 启用静态加密前已存在的明文页/WAL/备份不会自动擦除；曾保存真实密码的库应轮换旧秘密或重建。详见 [AUDIT-REMEDIATION.md](AUDIT-REMEDIATION.md)。
- 反向代理模板不包含任何真实证书、密钥或密码；systemd 示例不自动安装。部署后先验证：HTTPS/HSTS、Cookie Path/Secure、登录 MFA、写入带 `X-Vantage-Client`、只读角色无越权、容器只监听预期地址、审计无敏感信息。
