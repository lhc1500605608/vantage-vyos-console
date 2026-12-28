#!/bin/sh
# Run as root on the target VyOS router from a staging directory containing bin/, web/, env/api.env.
# Idempotent. Does not overwrite an existing api.env/guardd.env or existing guardd journal/snapshots.
# Staging must provide env/api.env and env/guardd.env; never commit real credentials or keys.
set -eu
STAGE=${1:-$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)}
if [ ! -f "$STAGE/env/api.env" ] || [ ! -f "$STAGE/env/guardd.env" ]; then
  echo "staging must contain env/api.env and env/guardd.env" >&2
  exit 1
fi
BASE=/config/vantage
HOOK=/config/scripts/vyos-postconfig-bootup.script

id vantage-api >/dev/null 2>&1 || useradd --system --no-create-home --home-dir "$BASE/data" --shell /usr/sbin/nologin vantage-api
install -d -o root -g root -m 0755 "$BASE" "$BASE/bin" "$BASE/systemd" "$BASE/plugins"
install -d -o root -g root -m 0700 "$BASE/guardd" "$BASE/guardd/snapshots"
install -d -o root -g vantage-api -m 0750 "$BASE/web" "$BASE/env"
install -d -o vantage-api -g vantage-api -m 0700 "$BASE/data"
install -o root -g root -m 0755 "$STAGE/bin/vantage-guardd" "$BASE/bin/vantage-guardd"
install -o root -g root -m 0755 "$STAGE/bin/vantage-ctl" "$BASE/bin/vantage-ctl"
install -o root -g root -m 0755 "$STAGE/bin/vantage-api" "$BASE/bin/vantage-api"
rm -rf "$BASE/web"/* "$BASE/web"/.[!.]* 2>/dev/null || true
cp -R "$STAGE/web/." "$BASE/web/"
find "$BASE/web" -type d -exec chmod 0750 {} +
find "$BASE/web" -type f -exec chmod 0640 {} +
chown -R root:vantage-api "$BASE/web"
if [ ! -f "$BASE/env/api.env" ]; then
  install -o root -g vantage-api -m 0640 "$STAGE/env/api.env" "$BASE/env/api.env"
fi
if [ ! -f "$BASE/env/guardd.env" ]; then
  install -o root -g root -m 0600 "$STAGE/env/guardd.env" "$BASE/env/guardd.env"
fi
install -o root -g root -m 0644 "$STAGE/systemd/vantage-guardd.service" "$BASE/systemd/vantage-guardd.service"
install -o root -g root -m 0644 "$STAGE/systemd/vantage-api.service" "$BASE/systemd/vantage-api.service"
cp "$BASE/systemd/vantage-guardd.service" /etc/systemd/system/vantage-guardd.service
cp "$BASE/systemd/vantage-api.service" /etc/systemd/system/vantage-api.service
systemctl daemon-reload
systemctl enable vantage-guardd.service vantage-api.service >/dev/null
# Preserve the VyOS stock hook and append one idempotent managed block. It runs after configuration is applied.
if ! grep -q '^# BEGIN VANTAGE GO SERVICES' "$HOOK"; then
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
systemctl restart vantage-guardd.service
systemctl restart vantage-api.service
