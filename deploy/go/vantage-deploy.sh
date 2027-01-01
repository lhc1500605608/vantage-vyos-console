#!/bin/sh
# Vantage VyOS Console — One-click CLI installer, upgrader and rollback tool.
# Run as root on the target VyOS router.
#
# Examples:
#   sudo sh vantage-deploy.sh install --version latest
#   sudo sh vantage-deploy.sh upgrade --version latest
#   sudo sh vantage-deploy.sh upgrade --tarball /tmp/vantage-vyos-console-v0.3.0-linux-amd64.tar.gz --sha256 <hex>
#   sudo sh vantage-deploy.sh rollback
#   sudo sh vantage-deploy.sh status
set -eu

BASE=/config/vantage
ROLLBACK_ROOT="$BASE/rollback"
HOOK=/config/scripts/vyos-postconfig-bootup.script
DEFAULT_REPO="lhc1500605608/vantage-vyos-console"

log()  { printf '[vantage-deploy] %s\n' "$*"; }
warn() { printf '[vantage-deploy] WARN: %s\n' "$*" >&2; }
die()  { printf '[vantage-deploy] ERROR: %s\n' "$*" >&2; exit 1; }

require_root() {
  if [ "$(id -u)" -ne 0 ]; then
    die "please run as root (e.g. sudo sh $0 $*)"
  fi
}

detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64) echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    *) die "unsupported architecture: $(uname -m)" ;;
  esac
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    die "sha256sum/shasum not found"
  fi
}

read_api_endpoint() {
  HOST="127.0.0.1"
  PORT="80"
  if [ -f "$BASE/env/api.env" ]; then
    env_host=$(grep -E '^HOST=' "$BASE/env/api.env" | tail -n 1 | cut -d= -f2- | tr -d ' "\r')
    env_port=$(grep -E '^PORT=' "$BASE/env/api.env" | tail -n 1 | cut -d= -f2- | tr -d ' "\r')
    if [ -n "$env_host" ] && [ "$env_host" != "0.0.0.0" ] && [ "$env_host" != "::" ]; then
      HOST="$env_host"
    fi
    if [ -n "$env_port" ]; then
      PORT="$env_port"
    fi
  fi
  printf 'http://%s:%s/api/health' "$HOST" "$PORT"
}

wait_healthy() {
  url=$(read_api_endpoint)
  log "Waiting for health check at $url ..."
  i=0
  while [ "$i" -lt 25 ]; do
    if command -v curl >/dev/null 2>&1; then
      if curl -fsS --max-time 2 "$url" 2>/dev/null | grep -q '"status":"ok"'; then
        return 0
      fi
    elif command -v wget >/dev/null 2>&1; then
      if wget -qO- -T 2 "$url" 2>/dev/null | grep -q '"status":"ok"'; then
        return 0
      fi
    fi
    i=$((i + 1))
    sleep 1
  done
  return 1
}

download_file() {
  url="$1"
  dest="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fSL --proto '=https' --tlsv1.2 --max-time 180 -o "$dest" "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -q --https-only --timeout=180 -O "$dest" "$url"
  else
    die "curl or wget is required to download release bundles"
  fi
}

resolve_release_tag() {
  repo="$1"
  requested="$2"
  if [ "$requested" != "latest" ] && [ -n "$requested" ]; then
    printf '%s' "$requested"
    return 0
  fi
  api_url="https://api.github.com/repos/${repo}/releases/latest"
  tmp_json=$(mktemp)
  download_file "$api_url" "$tmp_json" || { rm -f "$tmp_json"; die "failed to query GitHub Releases API ($api_url)"; }
  tag=$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$tmp_json" | head -n 1)
  rm -f "$tmp_json"
  [ -n "$tag" ] || die "no published release found in $repo"
  printf '%s' "$tag"
}

create_rollback_snapshot() {
  ts=$(date -u +%Y%m%dT%H%M%SZ)
  snap="$ROLLBACK_ROOT/pre-$ts"
  mkdir -p "$snap/bin" "$snap/web"
  chmod 0700 "$ROLLBACK_ROOT" "$snap"
  for bin in vantage-api vantage-guardd vantage-ctl; do
    if [ -f "$BASE/bin/$bin" ]; then
      cp -p "$BASE/bin/$bin" "$snap/bin/$bin"
    fi
  done
  if [ -d "$BASE/web" ]; then
    cp -a "$BASE/web/." "$snap/web/" 2>/dev/null || true
  fi
  if [ -f "$BASE/data/vantage.sqlite" ]; then
    cp -p "$BASE/data/vantage.sqlite" "$snap/vantage.sqlite.bak"
  fi
  ln -sfn "$snap" "$ROLLBACK_ROOT/latest"
  printf '%s' "$snap"
}

restore_snapshot() {
  snap="$1"
  [ -d "$snap/bin" ] || die "rollback snapshot missing bin/: $snap"
  log "Restoring binaries and web UI from $snap ..."
  for bin in vantage-api vantage-guardd vantage-ctl; do
    if [ -f "$snap/bin/$bin" ]; then
      install -o root -g root -m 0755 "$snap/bin/$bin" "$BASE/bin/${bin}.restore"
      mv -f "$BASE/bin/${bin}.restore" "$BASE/bin/$bin"
    fi
  done
  if [ -d "$snap/web" ]; then
    rm -rf "$BASE/web.restore"
    mkdir -p "$BASE/web.restore"
    cp -a "$snap/web/." "$BASE/web.restore/" 2>/dev/null || true
    find "$BASE/web.restore" -type d -exec chmod 0755 {} +
    find "$BASE/web.restore" -type f -exec chmod 0644 {} +
    chown -R root:root "$BASE/web.restore"
    rm -rf "$BASE/web.old"
    if [ -d "$BASE/web" ]; then mv "$BASE/web" "$BASE/web.old"; fi
    mv "$BASE/web.restore" "$BASE/web"
    rm -rf "$BASE/web.old"
  fi
  systemctl restart vantage-guardd.service || true
  systemctl restart vantage-api.service || true
}

bootstrap_env_if_missing() {
  stage="$1"
  FRESH_INSTALL_PASS=""
  FRESH_INSTALL_HOST=""
  if [ ! -f "$BASE/env/api.env" ]; then
    data_key=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
    admin_pass="${VANTAGE_INIT_PASSWORD:-Vantage@2026!}"
    mgmt_ip=$(ip -4 -o addr show scope global 2>/dev/null | awk '{split($4,a,"/"); print a[1]; exit}')
    [ -n "$mgmt_ip" ] || mgmt_ip="0.0.0.0"
    FRESH_INSTALL_PASS="$admin_pass"
    FRESH_INSTALL_HOST="$mgmt_ip"
    cat > "$BASE/env/api.env" <<EOF
VYOS_MODE=live
VYOS_API_URL=https://127.0.0.1
VYOS_API_KEY=CHANGE_ME
VYOS_TLS_INSECURE=true
ROUTER_SITE=VyOS Router
DASHBOARD_ADMIN_USER=admin
DASHBOARD_ADMIN_PASSWORD=${admin_pass}
VANTAGE_DATA_KEY=${data_key}
HOST=${mgmt_ip}
PORT=80
DATA_DIR=/config/vantage/data
COOKIE_SECURE=false
TRUST_PROXY=false
VANTAGE_GUARD_SOCKET=/run/vantage/guardd-api.sock
PODMAN_HOST=disabled
PLUGIN_DIR=/config/vantage/plugins
EOF
    chown root:vantage-api "$BASE/env/api.env"
    chmod 0640 "$BASE/env/api.env"
  fi
  if [ ! -f "$BASE/env/guardd.env" ]; then
    mgmt_iface=$(ip -4 -o addr show scope global 2>/dev/null | awk '{print $2; exit}')
    mgmt_ip=$(ip -4 -o addr show scope global 2>/dev/null | awk '{split($4,a,"/"); print a[1]; exit}')
    [ -n "$mgmt_iface" ] || mgmt_iface="eth0"
    [ -n "$mgmt_ip" ] || mgmt_ip="127.0.0.1"
    cat > "$BASE/env/guardd.env" <<EOF
VANTAGE_GUARD_INTERFACE=${mgmt_iface}
VANTAGE_GUARD_MANAGEMENT_IPS=${mgmt_ip}
VANTAGE_GUARD_MANAGEMENT_PORTS=22,80
VANTAGE_GUARD_CONFIRM_MINUTES=2
VANTAGE_GUARD_PROBATION=40s
VANTAGE_GUARD_PROBE_INTERVAL=3s
VANTAGE_GUARD_FAIL_THRESHOLD=5
EOF
    chown root:root "$BASE/env/guardd.env"
    chmod 0600 "$BASE/env/guardd.env"
    warn "Generated starter $BASE/env/guardd.env (interface=${mgmt_iface}, ip=${mgmt_ip})."
  fi
}

install_boot_hook() {
  if [ -f "$HOOK" ] && ! grep -q '^# BEGIN VANTAGE GO SERVICES' "$HOOK"; then
    cp -p "$HOOK" "$BASE/systemd/vyos-postconfig-bootup.script.orig"
    cat >> "$HOOK" <<'EOF'

# BEGIN VANTAGE GO SERVICES (managed by /config/vantage; persists over image upgrades)
if [ -x /config/vantage/bin/vantage-guardd ]; then
  mkdir -p /run/vantage
  chmod 0755 /run/vantage
  cp -f /config/vantage/systemd/vantage-guardd.service /etc/systemd/system/vantage-guardd.service
  cp -f /config/vantage/systemd/vantage-api.service /etc/systemd/system/vantage-api.service
  systemctl daemon-reload
  systemctl enable --now vantage-guardd.service
  systemctl enable --now vantage-api.service
fi
# END VANTAGE GO SERVICES
EOF
    chmod 0755 "$HOOK"
  fi
}

apply_stage() {
  stage="$1"
  mode="$2"

  for bin in vantage-api vantage-guardd vantage-ctl; do
    [ -f "$stage/bin/$bin" ] || die "bundle missing bin/$bin"
  done
  [ -d "$stage/web" ] || die "bundle missing web/"

  # Smoke-test new binaries before touching /config/vantage
  chmod 0755 "$stage/bin/"*
  "$stage/bin/vantage-api" --version >/dev/null || die "new vantage-api binary failed --version check"
  "$stage/bin/vantage-guardd" --version >/dev/null || die "new vantage-guardd binary failed --version check"

  id vantage-api >/dev/null 2>&1 || useradd --system --no-create-home --home-dir "$BASE/data" --shell /usr/sbin/nologin vantage-api
  install -d -o root -g root -m 0755 "$BASE" "$BASE/bin" "$BASE/systemd" "$BASE/plugins"
  install -d -o root -g root -m 0700 "$BASE/guardd" "$BASE/guardd/snapshots" "$ROLLBACK_ROOT"
  install -d -o root -g vantage-api -m 0750 "$BASE/env"
  install -d -o vantage-api -g vantage-api -m 0700 "$BASE/data"

  snap=""
  if [ "$mode" = "upgrade" ] && [ -x "$BASE/bin/vantage-api" ]; then
    snap=$(create_rollback_snapshot)
    log "Saved rollback snapshot at $snap"
  fi

  # Atomic binary swap
  for bin in vantage-api vantage-guardd vantage-ctl; do
    install -o root -g root -m 0755 "$stage/bin/$bin" "$BASE/bin/${bin}.next"
    mv -f "$BASE/bin/${bin}.next" "$BASE/bin/$bin"
  done

  # Atomic web directory swap
  rm -rf "$BASE/web.next" "$BASE/web.prev"
  mkdir -p "$BASE/web.next"
  cp -a "$stage/web/." "$BASE/web.next/"
  find "$BASE/web.next" -type d -exec chmod 0755 {} +
  find "$BASE/web.next" -type f -exec chmod 0644 {} +
  chown -R root:root "$BASE/web.next"
  if [ -d "$BASE/web" ]; then
    mv "$BASE/web" "$BASE/web.prev"
  fi
  mv "$BASE/web.next" "$BASE/web"
  rm -rf "$BASE/web.prev"

  if [ -f "$stage/systemd/vantage-guardd.service" ]; then
    install -o root -g root -m 0644 "$stage/systemd/vantage-guardd.service" "$BASE/systemd/vantage-guardd.service"
    cp -f "$BASE/systemd/vantage-guardd.service" /etc/systemd/system/vantage-guardd.service
  fi
  if [ -f "$stage/systemd/vantage-api.service" ]; then
    install -o root -g root -m 0644 "$stage/systemd/vantage-api.service" "$BASE/systemd/vantage-api.service"
    cp -f "$BASE/systemd/vantage-api.service" /etc/systemd/system/vantage-api.service
  fi

  bootstrap_env_if_missing "$stage"
  install_boot_hook

  systemctl daemon-reload
  systemctl enable vantage-guardd.service vantage-api.service >/dev/null 2>&1 || true
  systemctl restart vantage-guardd.service
  systemctl restart vantage-api.service

  if wait_healthy; then
    log "Success! Running $("$BASE/bin/vantage-api" --version)"
    if [ -n "${FRESH_INSTALL_PASS:-}" ]; then
      cat <<EOF

==============================================================
  Vantage 初始安装完成！
  访问地址:   http://${FRESH_INSTALL_HOST:-127.0.0.1}
  默认账号:   admin
  默认密码:   ${FRESH_INSTALL_PASS}
  配置文件:   /config/vantage/env/api.env
  提示: 请先填入 VYOS_API_KEY 后执行 systemctl restart vantage-api，
        并在首次登录后前往「账户安全」立即修改默认密码。
==============================================================

EOF
    fi
    return 0
  fi

  warn "Health check failed after $mode!"
  if [ -n "$snap" ]; then
    warn "Automatically rolling back to $snap ..."
    restore_snapshot "$snap"
    die "Upgrade failed health check and was rolled back to previous version."
  fi
  die "Service did not pass health check. Inspect: journalctl -u vantage-api -u vantage-guardd -n 50"
}

cmd_deploy() {
  mode="$1"
  shift
  require_root "$mode"
  repo="$DEFAULT_REPO"
  ver="latest"
  tarball=""
  expected_sha=""

  while [ "$#" -gt 0 ]; do
    case "$1" in
      --repo) repo="$2"; shift 2 ;;
      --version) ver="$2"; shift 2 ;;
      --tarball) tarball="$2"; shift 2 ;;
      --sha256) expected_sha="$2"; shift 2 ;;
      *) die "unknown option: $1" ;;
    esac
  done

  workdir=$(mktemp -d)
  trap 'rm -rf "$workdir"' EXIT

  if [ -z "$tarball" ]; then
    arch=$(detect_arch)
    tag=$(resolve_release_tag "$repo" "$ver")
    bundle="vantage-vyos-console-${tag}-linux-${arch}.tar.gz"
    base_url="https://github.com/${repo}/releases/download/${tag}"
    tarball="$workdir/$bundle"
    sums="$workdir/SHA256SUMS"
    log "Downloading ${bundle} from ${repo} (${tag}) ..."
    download_file "${base_url}/${bundle}" "$tarball"
    if [ -z "$expected_sha" ]; then
      download_file "${base_url}/SHA256SUMS" "$sums"
      expected_sha=$(awk -v f="$bundle" '$2 == f || $2 == ("*" f) {print $1; exit}' "$sums")
      [ -n "$expected_sha" ] || die "SHA256SUMS does not contain entry for $bundle"
    fi
  fi

  [ -f "$tarball" ] || die "tarball not found: $tarball"
  if [ -n "$expected_sha" ]; then
    actual_sha=$(sha256_file "$tarball")
    if [ "$(printf '%s' "$actual_sha" | tr 'A-F' 'a-f')" != "$(printf '%s' "$expected_sha" | tr 'A-F' 'a-f')" ]; then
      die "SHA256 mismatch! expected=$expected_sha actual=$actual_sha"
    fi
    log "SHA256 verified: $actual_sha"
  else
    warn "No --sha256 supplied for local tarball; skipping checksum verification."
  fi

  stage="$workdir/stage"
  mkdir -p "$stage"
  tar -xzf "$tarball" -C "$stage"
  apply_stage "$stage" "$mode"
}

cmd_status() {
  echo "=== Vantage Installation Status ==="
  if [ -x "$BASE/bin/vantage-api" ]; then
    echo "API:    $("$BASE/bin/vantage-api" --version 2>&1 || true)"
  else
    echo "API:    not installed"
  fi
  if [ -x "$BASE/bin/vantage-guardd" ]; then
    echo "Guardd: $("$BASE/bin/vantage-guardd" --version 2>&1 || true)"
  else
    echo "Guardd: not installed"
  fi
  systemctl is-active vantage-guardd.service vantage-api.service 2>/dev/null || true
  url=$(read_api_endpoint)
  echo "Health ($url):"
  if command -v curl >/dev/null 2>&1; then
    curl -fsS --max-time 3 "$url" 2>/dev/null || echo "unreachable"
    echo ""
  fi
}

cmd_rollback() {
  require_root rollback
  target="${1:-$ROLLBACK_ROOT/latest}"
  [ -d "$target" ] || die "no rollback snapshot found at $target"
  restore_snapshot "$target"
  if wait_healthy; then
    log "Rollback completed and service is healthy."
  else
    die "Rollback finished but health check did not pass."
  fi
}

CMD="${1:-help}"
[ "$#" -gt 0 ] && shift

case "$CMD" in
  install)  cmd_deploy install "$@" ;;
  upgrade)  cmd_deploy upgrade "$@" ;;
  rollback) cmd_rollback "$@" ;;
  status)   cmd_status ;;
  *)
    cat <<EOF
Vantage VyOS Console CLI Deploy & Upgrade Tool

Usage:
  vantage-deploy.sh install  [--version latest|vX.Y.Z] [--tarball FILE] [--sha256 HEX] [--repo OWNER/REPO]
  vantage-deploy.sh upgrade  [--version latest|vX.Y.Z] [--tarball FILE] [--sha256 HEX] [--repo OWNER/REPO]
  vantage-deploy.sh rollback [SNAPSHOT_DIR]
  vantage-deploy.sh status
EOF
    ;;
esac
