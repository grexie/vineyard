#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WEB_DIR="$ROOT_DIR/apps/vineyard-web"

echo "Syncing canonical Agent Skill and install scripts..."
cp "$ROOT_DIR/skills/vineyard/SKILL.md" "$WEB_DIR/public/SKILL.md"
cp "$ROOT_DIR/scripts/install.sh" "$WEB_DIR/public/install.sh"
cp "$ROOT_DIR/scripts/install.ps1" "$WEB_DIR/public/install.ps1"

echo "Building apps/vineyard-web (wasm32-wasip2)..."
cargo build \
  --manifest-path "$WEB_DIR/Cargo.toml" \
  --target wasm32-wasip2 \
  --release

WASM_BIN="$WEB_DIR/target/wasm32-wasip2/release/vineyard_web.wasm"

if command -v solid >/dev/null 2>&1; then
  echo "Packaging vineyard-web.solid and multi-VFS bundle..."
  solid build "$WASM_BIN" -o "$WEB_DIR/vineyard-web.solid" --name vineyard-web
  (cd "$WEB_DIR" && solid build solid.toml -o vineyard-web-bundle.solid)
  solid inspect "$WEB_DIR/vineyard-web-bundle.solid"
  echo "Building Solid Hosted health sidecar..."
  "$WEB_DIR/health-sidecar/build.sh"
fi

ls -lh "$WASM_BIN"
