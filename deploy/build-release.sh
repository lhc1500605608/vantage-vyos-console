#!/usr/bin/env sh
# Build a verified Vantage release tarball + SHA256SUMS for VyOS deployment & WebUI/CLI upgrades.
# Usage: VERSION=v0.3.0 ARCH=amd64 ./deploy/build-release.sh [output_dir]
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
OUT_DIR=${1:-"$ROOT/release-dist"}
ARCH=${ARCH:-amd64}
VERSION=${VERSION:-$(git -C "$ROOT" describe --tags --always 2>/dev/null || echo "v0.3.0-dev")}
COMMIT=$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo "unknown")
BUILD_TIME=$(date -u +%Y-%m-%dT%H:%M:%SZ)
BUNDLE_NAME="vantage-vyos-console-${VERSION}-linux-${ARCH}.tar.gz"

STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT

echo "==> Building WebUI (Vite)..."
(cd "$ROOT" && npm run build)

echo "==> Building Go binaries (linux/${ARCH}, version=${VERSION}, commit=${COMMIT})..."
LDFLAGS="-s -w -X vantage/internal/version.Version=${VERSION} -X vantage/internal/version.Commit=${COMMIT} -X vantage/internal/version.BuildTime=${BUILD_TIME}"
mkdir -p "$STAGE/bin" "$STAGE/web" "$STAGE/systemd" "$STAGE/env"

for bin in vantage-api vantage-guardd vantage-ctl; do
  (
    cd "$ROOT/go"
    CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -trimpath -ldflags "$LDFLAGS" -o "$STAGE/bin/$bin" "./cmd/$bin"
  )
done

cp -R "$ROOT/dist/." "$STAGE/web/"
cp "$ROOT/deploy/go/vantage-api.service" "$STAGE/systemd/"
cp "$ROOT/deploy/go/vantage-guardd.service" "$STAGE/systemd/"
cp "$ROOT/deploy/go/api.env.example" "$STAGE/env/"
cp "$ROOT/deploy/go/guardd.env.example" "$STAGE/env/"
cp "$ROOT/deploy/go/install-on-vyos.sh" "$STAGE/install-on-vyos.sh"
cp "$ROOT/deploy/go/vantage-deploy.sh" "$STAGE/vantage-deploy.sh"
chmod 0755 "$STAGE/bin/"* "$STAGE/install-on-vyos.sh" "$STAGE/vantage-deploy.sh"
printf '%s\n' "$VERSION" > "$STAGE/VERSION"

mkdir -p "$OUT_DIR"
tar -C "$STAGE" -czf "$OUT_DIR/$BUNDLE_NAME" .

(
  cd "$OUT_DIR"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$BUNDLE_NAME" > SHA256SUMS
  else
    shasum -a 256 "$BUNDLE_NAME" > SHA256SUMS
  fi
)

echo "==> Release artifact ready:"
echo "    $OUT_DIR/$BUNDLE_NAME"
cat "$OUT_DIR/SHA256SUMS"
