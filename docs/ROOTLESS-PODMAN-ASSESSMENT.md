# Rootless Podman 生产适配记录

> 2026-12-30 更新：前置阻塞已解除，真实硬件与生产均已部署独立 rootless engine；文末“落地结果”记录实际验证与剩余边界。以下第一节保留最初的只读评估背景。

## 已确认条件

- Podman 5.8.8、newuidmap/newgidmap（uidmap）、fuse-overlayfs、runc、`/dev/fuse` 与 systemd `user@.service` 存在。
- cgroup v2 controllers 可委派，具备 rootless 所需基础。
- 既有 rootful 容器：homepage、vyos-client；Vantage 当前 `PODMAN_HOST=disabled`，未接触 rootful socket。
- API 专用账户 `vantage-api` uid=999 gid=993，无 `/etc/subuid`、`/etc/subgid` 分配。

## 当前阻塞

1. `slirp4netns` 与 `pasta` 均不存在；`apt-cache policy passt slirp4netns` 没有可安装候选（uidmap/fuse-overlayfs 有且已安装）。VyOS 默认软件源未提供 rootless Podman 默认网络后端。
2. 仅有 `--network=none` 或 `--network=host` 不能作为安全的应用商店默认：host 网络会绕过容器网络隔离。
3. 为 `vantage-api` 增加 subuid/subgid 需要写入用户数据库/`/etc/subuid`，并启用 linger 与 user systemd Podman socket；这些尚未实施，避免在无法真实拉取/网络隔离验证时留下半可用状态。
4. 需要独立 rootless 存储/网络命名空间，不能把 API 指向既有 rootful Podman socket。

## 建议的后续安全适配

1. 先在与生产同版本 VyOS 隔离环境安装/提供 `passt` 或 `slirp4netns`（优先受支持打包方式），验证其能跨 VyOS 配置保存/重启保留。
2. 创建专用 rootless 用户或使用已创建的 `vantage-api`，配置 subuid/subgid（不与其它用户冲突）、linger、`XDG_RUNTIME_DIR=/run/user/UID`，启动 rootless `podman system service` 专用 socket。
3. 设置 API env `PODMAN_HOST=unix:///run/user/<uid>/podman/podman.sock`，保持 rootful socket 不可见；启用 `meta.features` 容器/仓库。
4. 真实验证：rootless `podman info`、网络隔离、无特权拉取小型镜像、容器创建/健康/停止/删除、存储清理、与 rootful 容器互不可见；验证重启后 rootless service/socket 与现有 rootful 容器不受影响。
5. 在上述完成前继续保持生产容器管理和应用商店禁用；本评估不阻塞 WAN/PPPoE/Vault 主线路功能推进。

## 下一步功能优先级

生产 P0（除用户 MFA 绑定）已完成。接下来优先实现 Vault 引用凭据的 PPPoE 新建/安全认证写入，凭据只在 apply 时解析、不入 attempt/DB/diff/log；MTU/MRU 成对安全维护与多分流写入随后推进。

## 落地结果（真实硬件 `10.233.0.190`）

- **兼容层**：真实硬件与生产均为 VyOS 2026.11 / glibc 2.36。使用 Debian bookworm `passt_0.0~git20230309.7c7625d-1_amd64.deb` 内的 `pasta` 与 `pasta.avx2`；Kali 当前 passt 需 glibc 2.38，未使用。生产持久副本放 `/config/vantage/podman/bin`，不动 VyOS 软件源或系统包。
- **账户与存储**：`vantage-api` uid999 配置 `subuid/subgid 1000000:65536`、linger；私有 socket `/run/user/999/podman/podman.sock`，rootless graph `/config/vantage/data/.local/share/containers/storage`，与 rootful store 分离。服务 `vantage-podman.service` 以 `vantage-api` 运行 `podman --cgroup-manager=cgroupfs system service`，不是 rootful socket 代理。
- **服务依赖**：unit 以 `Requires/After=user-runtime-dir@999.service` 等待 logind 运行目录；`/etc/tmpfiles.d/vantage-podman.conf` 确保目录归属。生产首次启动曾在 lingering 目录创建竞态下 `newuidmap Operation not permitted`，manual `podman info` 建好 pause 后恢复；补上依赖后连续两次 restart 均 active、`_ping=OK`。
- **安装资产**：[vantage-podman.service](../deploy/go/vantage-podman.service)、[setup-rootless-podman.sh](../deploy/go/setup-rootless-podman.sh)、[registries.conf.example](../deploy/go/registries.conf.example)。API 模板 `ProtectHome=read-only` 允许连接同 UID socket，同时不开放 home 写权限；生产 API unit 已同步并重启。
- **镜像网络**：测试网络直连 `registry-1.docker.io:443` 超时，经 DaoCloud 公共 registry mirror 成功。rootless `registries.conf` 将 `docker.io` 指向 `docker.m.daocloud.io`；镜像站会看到请求的镜像名，这是第三方可用性依赖，可在文件替换为自建 pull-through cache。生产同一配置已就绪，生产 Hub API `200`；生产未安装测试容器。
- **真实硬件全链路**：直接 rootless CLI 拉取 alpine 并运行，容器内 uid0、egress OK。Vantage `/api/containers` `available=true, engine=podman, version=5.8.8, apiVersion=1.44, overlay, cpus=6`；Vantage `/api/images/pull` 拉取 `docker.io/library/alpine:3.20` 状态 done；`/api/apps/install` 安装 File Browser 并 running，`http://127.0.0.1:8082/` HTTP200；日志 API 200、应用 stop/start 成功、`/api/apps/.../uninstall` 移除容器。测试镜像、命名卷、匿名卷与 staging 已清理，仅保留引擎与配置。测试用临时 DNS 已恢复，live 重启仍会使这些测试部署消失。
- **生产结果**：`vantage-podman` enabled/active，API `/api/containers` 返回 available=true、Podman5.8.8、rootless store 空（0容器/0镜像/0卷，1默认网络），`/api/apps` available=true/catalog7/installed0；API/guardd/nginx active、health ok。既有 rootful `homepage` 与 `vyos-client` 仍 Up，未被停止或接管。
- **持久化边界**：安装脚本在 `/config/vantage` 放二进制/unit/配置，并追加独立 boot hook 段恢复映射、linger、tmpfiles、unit 并启动；生产尚未为该段做维护窗口重启验证。不要据此宣称重启持久性已实测。
