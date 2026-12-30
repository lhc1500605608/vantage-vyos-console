# Rootless Podman 生产适配前置评估（只读）

日期：2026-12-30。生产 VyOS 2026.11，未修改任何 rootless/rootful 容器或包配置。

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
