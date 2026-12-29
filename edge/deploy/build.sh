#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EDGE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
DIST_DIR="${EDGE_DIR}/dist"

if [ -x "${HOME}/.local/go/bin/go" ]; then
  export PATH="${HOME}/.local/go/bin:${PATH}"
fi

command -v go >/dev/null 2>&1 || { echo "Error: go compiler not found in PATH" >&2; exit 1; }

mkdir -p "${DIST_DIR}"
cd "${EDGE_DIR}"

echo "Building linux/amd64..."
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "${DIST_DIR}/kwikr-edge-linux-amd64" .

echo "Building linux/arm64 (OpenWrt / GL-MT5000)..."
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "${DIST_DIR}/kwikr-edge-linux-arm64" .

echo ""
echo "Built artifacts:"
ls -lh "${DIST_DIR}"/kwikr-edge-linux-*
if command -v file >/dev/null 2>&1; then
  echo ""
  file "${DIST_DIR}"/kwikr-edge-linux-*
fi
