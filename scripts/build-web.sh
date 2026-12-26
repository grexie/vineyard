#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WEB_DIR="$ROOT_DIR/apps/vineyard-web"

echo "Building apps/vineyard-web (wasm32-wasip2)..."
cargo build \
  --manifest-path "$WEB_DIR/Cargo.toml" \
  --target wasm32-wasip2 \
  --release

WASM_BIN="$WEB_DIR/target/wasm32-wasip2/release/vineyard_web.wasm"

if command -v solid >/dev/null 2>&1; then
  echo "Packaging vineyard-web.solid..."
  solid build "$WASM_BIN" -o "$WEB_DIR/vineyard-web.solid" --name vineyard-web
  solid inspect "$WEB_DIR/vineyard-web.solid"
fi

ls -lh "$WASM_BIN"
