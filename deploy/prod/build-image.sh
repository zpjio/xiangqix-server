#!/usr/bin/env bash
set -euo pipefail

# Builds the production Docker image using a minimal staged build context
# containing only xiangqix-server + xiangqix/crates (excluding target/ and node_modules/).
# Usage:
#   ./deploy/prod/build-image.sh [image-tag]
# Example:
#   ./deploy/prod/build-image.sh registry.cn-hangzhou.aliyuncs.com/xiangqix/server:1.0.0

TAG="${1:-xiangqix-server:latest}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVER_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
WS_ROOT="$(cd "$SERVER_ROOT/.." && pwd)"

if [[ ! -d "$WS_ROOT/xiangqix/crates/xq_sync_proto" ]]; then
  echo "error: expected sibling repo at $WS_ROOT/xiangqix/crates/xq_sync_proto" >&2
  exit 1
fi

if [[ ! -d "$WS_ROOT/xiangqix-admin-pages" ]]; then
  echo "error: expected sibling repo at $WS_ROOT/xiangqix-admin-pages" >&2
  exit 1
fi

STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGE_DIR"' EXIT

mkdir -p "$STAGE_DIR/xiangqix" "$STAGE_DIR/xiangqix-server" "$STAGE_DIR/xiangqix-admin-pages"
cp "$WS_ROOT/xiangqix/Cargo.toml" "$STAGE_DIR/xiangqix/"
cp -R "$WS_ROOT/xiangqix/crates" "$STAGE_DIR/xiangqix/crates"

cp "$SERVER_ROOT/Cargo.toml" "$SERVER_ROOT/Cargo.lock" "$SERVER_ROOT/rust-toolchain.toml" "$STAGE_DIR/xiangqix-server/"
cp -R "$SERVER_ROOT/crates" "$STAGE_DIR/xiangqix-server/crates"
cp -R "$SERVER_ROOT/migrations" "$STAGE_DIR/xiangqix-server/migrations"

rsync -a \
  --exclude node_modules \
  --exclude dist \
  --exclude .git \
  "$WS_ROOT/xiangqix-admin-pages/" "$STAGE_DIR/xiangqix-admin-pages/"

echo "==> Building Docker image $TAG"
docker build \
  -f "$SCRIPT_DIR/Dockerfile" \
  -t "$TAG" \
  "$STAGE_DIR"

echo "Built $TAG"
