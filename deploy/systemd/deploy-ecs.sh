#!/usr/bin/env bash
set -euo pipefail

# Build and deploy xiangqix-server onto an Aliyun ECS instance via Workbench CLI.
# Transfers a minimal source tarball via chunked base64 over `workbench exec` (safe even when
# OSS intermediary uploads are blocked by local VPN/TUN proxies).
#
# Usage:
#   ./deploy/systemd/deploy-ecs.sh [--install-caddy] [instance-id]

INSTALL_CADDY=false
INSTANCE_ID="i-2ze84bo1cg54xam94q38"

for arg in "$@"; do
  case "$arg" in
    --install-caddy)
      INSTALL_CADDY=true
      ;;
    -*)
      echo "unknown option: $arg" >&2
      exit 2
      ;;
    *)
      INSTANCE_ID="$arg"
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVER_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
WS_ROOT="$(cd "$SERVER_ROOT/.." && pwd)"

if [[ ! -d "$WS_ROOT/xiangqix/crates/xq_sync_proto" ]]; then
  echo "error: expected sibling repo at $WS_ROOT/xiangqix/crates/xq_sync_proto" >&2
  exit 1
fi

ADMIN_PAGES_ROOT="$WS_ROOT/xiangqix-admin-pages"
ADMIN_DIST_PATH=""
if [[ -d "$ADMIN_PAGES_ROOT" ]]; then
  if [[ ! -d "$ADMIN_PAGES_ROOT/dist" ]]; then
    echo "==> Building xiangqix-admin-pages dist (requires Node.js locally)"
    if command -v npm >/dev/null 2>&1; then
      (cd "$ADMIN_PAGES_ROOT" && if [[ -f package-lock.json ]]; then npm ci; else npm install; fi && npm run build)
    else
      echo "error: npm not found; build xiangqix-admin-pages/dist before deploy" >&2
      exit 1
    fi
  fi
  ADMIN_DIST_PATH="xiangqix-admin-pages/dist"
else
  echo "warning: $ADMIN_PAGES_ROOT not found; ECS deploy will skip admin UI assets" >&2
fi

TAR_FILE="$(mktemp /tmp/xiangqix-server-src.XXXXXX.tar.gz)"
trap 'rm -f "$TAR_FILE"' EXIT

echo "==> Packaging minimal source tarball"
COPYFILE_DISABLE=1 tar -C "$WS_ROOT" \
  --exclude='target' \
  --exclude='.git' \
  --exclude='node_modules' \
  --exclude='.DS_Store' \
  --exclude='._*' \
  -czf "$TAR_FILE" \
  xiangqix/Cargo.toml \
  xiangqix/crates \
  xiangqix-server/Cargo.toml \
  xiangqix-server/Cargo.lock \
  xiangqix-server/rust-toolchain.toml \
  xiangqix-server/crates \
  xiangqix-server/migrations \
  xiangqix-server/deploy/systemd/xiangqix-server.service \
  xiangqix-server/deploy/systemd/Caddyfile \
  xiangqix-server/deploy/systemd/backup-pg-oss.sh \
  ${ADMIN_DIST_PATH:+$ADMIN_DIST_PATH}

LOCAL_SHA="$(shasum -a 256 "$TAR_FILE" | awk '{print $1}')"
echo "==> Uploading bundle ($(wc -c < "$TAR_FILE" | tr -d ' ') bytes, sha256=${LOCAL_SHA:0:12}...) to $INSTANCE_ID"

python3 - "$TAR_FILE" "$INSTANCE_ID" "$LOCAL_SHA" <<'PY'
import base64
import subprocess
import sys

tar_path, instance_id, expected_sha = sys.argv[1:4]
with open(tar_path, "rb") as f:
    b64 = base64.encodebytes(f.read()).decode("ascii")

subprocess.run(
    ["workbench", "exec", "-i", instance_id, "--timeout", "30", "-c", "rm -f /tmp/xqs-src.b64 /tmp/xiangqix-server-src.tar.gz"],
    check=True,
)

chunk_size = 32768
chunks = [b64[i : i + chunk_size] for i in range(0, len(b64), chunk_size)]
for idx, chunk in enumerate(chunks, 1):
    cmd = f"cat <<'__XQS_B64__' >> /tmp/xqs-src.b64\n{chunk}\n__XQS_B64__"
    subprocess.run(
        ["workbench", "exec", "-i", instance_id, "--timeout", "60", "-c", cmd],
        check=True,
    )
    print(f"    uploaded chunk {idx}/{len(chunks)}")

decode_cmd = (
    "set -euo pipefail; "
    "base64 -d /tmp/xqs-src.b64 > /tmp/xiangqix-server-src.tar.gz; "
    "rm -f /tmp/xqs-src.b64; "
    f"echo '{expected_sha}  /tmp/xiangqix-server-src.tar.gz' | sha256sum -c -"
)
subprocess.run(
    ["workbench", "exec", "-i", instance_id, "--timeout", "60", "-c", decode_cmd],
    check=True,
)
PY

echo "==> Extracting, installing units, building release binary on ECS"
workbench exec -i "$INSTANCE_ID" --timeout 900 -c "
set -euo pipefail
mkdir -p /opt/xiangqix/src
rm -rf /opt/xiangqix/src/xiangqix /opt/xiangqix/src/xiangqix-server/crates /opt/xiangqix/src/xiangqix-server/migrations
tar -xzf /tmp/xiangqix-server-src.tar.gz -C /opt/xiangqix/src
rm -f /tmp/xiangqix-server-src.tar.gz
find /opt/xiangqix/src -name '._*' -delete

install -m 0644 /opt/xiangqix/src/xiangqix-server/deploy/systemd/xiangqix-server.service /etc/systemd/system/xiangqix-server.service
install -m 0750 /opt/xiangqix/src/xiangqix-server/deploy/systemd/backup-pg-oss.sh /opt/xiangqix/backup-pg-oss.sh

if [ '$INSTALL_CADDY' = 'true' ]; then
  install -m 0644 /opt/xiangqix/src/xiangqix-server/deploy/systemd/Caddyfile /etc/caddy/Caddyfile
  caddy validate --config /etc/caddy/Caddyfile
  systemctl enable --now caddy
  systemctl reload caddy
fi

cd /opt/xiangqix/src/xiangqix-server
CARGO_BUILD_JOBS=2 cargo build --release --locked -p xqs_api --bin xiangqix-server
install -m 0755 target/release/xiangqix-server /usr/local/bin/xiangqix-server
if [ -d /opt/xiangqix/src/xiangqix-admin-pages/dist ]; then
  install -d -m 0755 -o xqs -g xqs /usr/local/share/xiangqix-admin
  rm -rf /usr/local/share/xiangqix-admin/*
  cp -R /opt/xiangqix/src/xiangqix-admin-pages/dist/. /usr/local/share/xiangqix-admin/
  chown -R xqs:xqs /usr/local/share/xiangqix-admin
fi
systemctl daemon-reload
systemctl enable --now xiangqix-server
systemctl restart xiangqix-server
sleep 2
systemctl is-active xiangqix-server
curl -fsS http://127.0.0.1:8080/healthz
echo ''
curl -fsS http://127.0.0.1:8080/readyz
echo ''
"
