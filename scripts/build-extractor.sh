#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WASM_CRATE="$ROOT_DIR/crates/vineyard-extractor-wasm"
OUT_ASSETS="$ROOT_DIR/crates/vineyard/assets"
OUT_DIST="$ROOT_DIR/dist"

mkdir -p "$OUT_ASSETS" "$OUT_DIST"

echo "Building vineyard-extractor-wasm (wasm32-wasip2)..."
cargo build \
  --manifest-path "$WASM_CRATE/Cargo.toml" \
  --target wasm32-wasip2 \
  --release

WASM_BIN="$WASM_CRATE/target/wasm32-wasip2/release/vineyard-extractor-wasm.wasm"
cp "$WASM_BIN" "$OUT_ASSETS/vineyard_extractor.wasm"

if command -v solid >/dev/null 2>&1; then
  echo "Packaging .solid component artifact..."
  solid build "$WASM_BIN" -o "$OUT_DIST/vineyard-extractor.solid" --name vineyard-extractor
  solid inspect "$OUT_DIST/vineyard-extractor.solid"
fi

ls -lh "$OUT_ASSETS/vineyard_extractor.wasm"
