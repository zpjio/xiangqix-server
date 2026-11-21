#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "==> cargo fmt (check)"
cargo fmt --all -- --check

echo "==> cargo clippy"
cargo clippy --workspace --all-targets -- -D warnings

echo "==> cargo test"
cargo test --workspace

echo "==> OpenAPI drift check"
TMP_SPEC="$(mktemp)"
trap 'rm -f "$TMP_SPEC"' EXIT
cargo run -q -p xqs_api --bin gen-openapi -- --output "$TMP_SPEC"
if [[ ! -f "$ROOT/openapi/openapi.json" ]]; then
  echo "error: openapi/openapi.json is missing; run: cargo run -p xqs_api --bin gen-openapi -- --output openapi/openapi.json" >&2
  exit 1
fi
diff -u "$ROOT/openapi/openapi.json" "$TMP_SPEC"

echo "OK"
