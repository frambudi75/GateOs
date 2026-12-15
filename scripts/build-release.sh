#!/usr/bin/env bash
set -euo pipefail

# Build GateOS release artifacts for x86_64 (amd64) and ARM64 (arm64).
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${ROOT_DIR}/bin"
VERSION="${1:-0.4.0}"

mkdir -p "$OUT_DIR"

echo "[1/3] Building Vue 3 + TypeScript Web UI..."
(cd "$ROOT_DIR/frontend" && npm ci && npm run build)

for arch in amd64 arm64; do
  echo "[2/3] Cross-compiling gateosd & gateos-tui for linux/${arch}..."
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -buildvcs=false -ldflags "-s -w" -o "$OUT_DIR/gateosd-linux-${arch}" "$ROOT_DIR/cmd/gateosd"
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -buildvcs=false -ldflags "-s -w" -o "$OUT_DIR/gateos-tui-linux-${arch}" "$ROOT_DIR/cmd/gateos-tui"
done

echo "[3/3] Generating SHA-256 release manifest (v${VERSION})..."
(cd "$OUT_DIR" && sha256sum gateosd-linux-* gateos-tui-linux-* > "gateos-${VERSION}.sha256")
echo "Release artifacts ready in $OUT_DIR"
