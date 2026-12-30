#!/bin/sh
# Optional Vantage rootless Podman engine setup. Run as root on VyOS.
# Vantage must already be installed with its dedicated uid 999 vantage-api account.
# Usage: setup-rootless-podman.sh /path/to/stage
# stage/ contains compatible Linux amd64 pasta + pasta.avx2 binaries (for example
# from Debian bookworm passt) and optionally registries.conf for an offline mirror.
# Does not enable VyOS container service, touch its rootful socket, or alter networking.
set -eu

if [ "$(id -u)" -ne 0 ]; then
  echo "run as root" >&2
  exit 1
fi
STAGE=${1:-}
if [ -z "$STAGE" ] || [ ! -f "$STAGE/pasta" ] || [ ! -f "$STAGE/pasta.avx2" ]; then
  echo "usage: $0 STAGE_WITH_COMPATIBLE_PASTA_AND_PASTA_AVX2" >&2
  exit 1
fi
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
for dep in /usr/bin/podman /usr/bin/newuidmap /usr/bin/newgidmap /usr/bin/fuse-overlayfs /usr/bin/runc; do
  if [ ! -x "$dep" ]; then
    echo "missing rootless Podman prerequisite: $dep" >&2
    exit 1
  fi
done
UIDNUM=$(id -u vantage-api 2>/dev/null || true)
if [ "$UIDNUM" != "999" ]; then
  echo "this unit expects vantage-api uid 999 (found: ${UIDNUM:-absent})" >&2
  exit 1
fi

BASE=/config/vantage
HOOK=/config/scripts/vyos-postconfig-bootup.script
install -d -o root -g root -m 0755 "$BASE/podman" "$BASE/podman/bin"
install -o root -g root -m 0755 "$STAGE/pasta" "$BASE/podman/bin/pasta"
install -o root -g root -m 0755 "$STAGE/pasta.avx2" "$BASE/podman/bin/pasta.avx2"

if ! grep -q '^vantage-api:' /etc/subuid; then
  usermod --add-subuids 1000000-1065535 vantage-api
fi
if ! grep -q '^vantage-api:' /etc/subgid; then
  usermod --add-subgids 1000000-1065535 vantage-api
fi
loginctl enable-linger vantage-api

install -d -o vantage-api -g vantage-api -m 0700 "$BASE/data/.config" "$BASE/data/.config/containers"
if [ ! -f "$BASE/data/.config/containers/registries.conf" ]; then
  REGCONF="$STAGE/registries.conf"
  if [ ! -f "$REGCONF" ]; then
    REGCONF="$HERE/registries.conf.example"
  fi
  install -o vantage-api -g vantage-api -m 0600 "$REGCONF" "$BASE/data/.config/containers/registries.conf"
fi

install -o root -g root -m 0644 "$HERE/vantage-podman.service" "$BASE/systemd/vantage-podman.service"
install -o root -g root -m 0644 "$HERE/vantage-podman.service" /etc/systemd/system/vantage-podman.service
TMPFILES="$BASE/systemd/vantage-podman.tmpfiles.conf"
if [ ! -f "$TMPFILES" ]; then
  printf 'd /run/user/%s 0700 vantage-api vantage-api -\n' "$UIDNUM" > "$TMPFILES"
  chmod 0644 "$TMPFILES"
fi
install -d -m 0755 /etc/tmpfiles.d
install -o root -g root -m 0644 "$TMPFILES" /etc/tmpfiles.d/vantage-podman.conf
systemd-tmpfiles --create /etc/tmpfiles.d/vantage-podman.conf
systemctl daemon-reload
systemctl enable --now vantage-podman.service

if [ -f "$HOOK" ] && ! grep -q '^# BEGIN VANTAGE ROOTLESS PODMAN' "$HOOK"; then
  cat >> "$HOOK" <<'EOF'

# BEGIN VANTAGE ROOTLESS PODMAN (managed by /config/vantage; independent of rootful Podman)
if [ -x /config/vantage/podman/bin/pasta ] && id vantage-api >/dev/null 2>&1; then
  grep -q '^vantage-api:' /etc/subuid || usermod --add-subuids 1000000-1065535 vantage-api || true
  grep -q '^vantage-api:' /etc/subgid || usermod --add-subgids 1000000-1065535 vantage-api || true
  loginctl enable-linger vantage-api || true
  cp -f /config/vantage/systemd/vantage-podman.tmpfiles.conf /etc/tmpfiles.d/vantage-podman.conf
  systemd-tmpfiles --create /etc/tmpfiles.d/vantage-podman.conf || true
  cp -f /config/vantage/systemd/vantage-podman.service /etc/systemd/system/vantage-podman.service
  chmod 0644 /etc/systemd/system/vantage-podman.service
  systemctl daemon-reload
  systemctl enable --now vantage-podman.service
fi
# END VANTAGE ROOTLESS PODMAN
EOF
  chmod 0755 "$HOOK"
fi

echo "rootless Podman socket: unix:///run/user/$UIDNUM/podman/podman.sock"
echo "set PODMAN_HOST=unix:///run/user/$UIDNUM/podman/podman.sock in $BASE/env/api.env, then restart vantage-api"
