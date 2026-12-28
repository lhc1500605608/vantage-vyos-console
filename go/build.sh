#!/bin/sh
# Build the three on-box binaries as static Linux amd64 executables.
set -eu
cd "$(dirname "$0")"
ROOT=$(pwd)
OUT=${1:-"$ROOT/bin/linux-amd64"}
mkdir -p "$OUT"
for name in vantage-guardd vantage-ctl vantage-api; do
  echo "building $name (linux/amd64, CGO_ENABLED=0)"
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w -buildid=' -o "$OUT/$name" "./cmd/$name"
done
printf '%s\n' "built into $OUT"
file "$OUT/vantage-guardd" "$OUT/vantage-ctl" "$OUT/vantage-api" 2>/dev/null || true
