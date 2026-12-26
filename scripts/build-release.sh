#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${1:-v0.1.0}"
OUT_DIR="${ROOT_DIR}/dist/releases/${VERSION}"

mkdir -p "${OUT_DIR}"
rm -f "${OUT_DIR}/SHA256SUMS.txt"

echo "Building vineyardd release artifacts (${VERSION}) -> ${OUT_DIR}"

package_unix() {
  local name="$1"
  local bin_path="$2"
  local stage
  stage="$(mktemp -d)"
  cp "${bin_path}" "${stage}/vineyardd"
  chmod +x "${stage}/vineyardd"
  tar -czf "${OUT_DIR}/vineyardd-${name}.tar.gz" -C "${stage}" vineyardd
  rm -rf "${stage}"
  echo "  ✓ vineyardd-${name}.tar.gz ($(du -h "${OUT_DIR}/vineyardd-${name}.tar.gz" | awk '{print $1}'))"
}

package_win() {
  local name="$1"
  local bin_path="$2"
  local stage
  stage="$(mktemp -d)"
  cp "${bin_path}" "${stage}/vineyardd.exe"
  (cd "${stage}" && zip -q -9 "${OUT_DIR}/vineyardd-${name}.zip" vineyardd.exe)
  rm -rf "${stage}"
  echo "  ✓ vineyardd-${name}.zip ($(du -h "${OUT_DIR}/vineyardd-${name}.zip" | awk '{print $1}'))"
}

# Ensure Solid wasip2 extractor is fresh before compiling host binaries
"${ROOT_DIR}/scripts/build-extractor.sh"

# 1. macOS arm64 (native on Apple Silicon)
echo "==> Building darwin-arm64 (aarch64-apple-darwin)"
cargo build --manifest-path "${ROOT_DIR}/Cargo.toml" --release --bin vineyardd --target aarch64-apple-darwin
package_unix "darwin-arm64" "${ROOT_DIR}/target/aarch64-apple-darwin/release/vineyardd"

# 2. macOS amd64 (cross on macOS)
echo "==> Building darwin-amd64 (x86_64-apple-darwin)"
cargo build --manifest-path "${ROOT_DIR}/Cargo.toml" --release --bin vineyardd --target x86_64-apple-darwin
package_unix "darwin-amd64" "${ROOT_DIR}/target/x86_64-apple-darwin/release/vineyardd"

# 3. Linux amd64 (cargo-zigbuild glibc 2.31 for broad distro compatibility)
echo "==> Building linux-amd64 (x86_64-unknown-linux-gnu.2.31)"
cargo zigbuild --manifest-path "${ROOT_DIR}/Cargo.toml" --release --bin vineyardd --target x86_64-unknown-linux-gnu.2.31
package_unix "linux-amd64" "${ROOT_DIR}/target/x86_64-unknown-linux-gnu/release/vineyardd"

# 4. Linux arm64 (cargo-zigbuild glibc 2.31)
echo "==> Building linux-arm64 (aarch64-unknown-linux-gnu.2.31)"
cargo zigbuild --manifest-path "${ROOT_DIR}/Cargo.toml" --release --bin vineyardd --target aarch64-unknown-linux-gnu.2.31
package_unix "linux-arm64" "${ROOT_DIR}/target/aarch64-unknown-linux-gnu/release/vineyardd"

# 5. Windows amd64 (cargo-zigbuild)
echo "==> Building windows-amd64 (x86_64-pc-windows-gnu)"
cargo zigbuild --manifest-path "${ROOT_DIR}/Cargo.toml" --release --bin vineyardd --target x86_64-pc-windows-gnu
package_win "windows-amd64" "${ROOT_DIR}/target/x86_64-pc-windows-gnu/release/vineyardd.exe"

# 6. Windows arm64 (cargo-zigbuild via aarch64-pc-windows-gnullvm)
echo "==> Building windows-arm64 (aarch64-pc-windows-gnullvm)"
rustup target add aarch64-pc-windows-gnullvm >/dev/null 2>&1 || true
cargo zigbuild --manifest-path "${ROOT_DIR}/Cargo.toml" --release --bin vineyardd --target aarch64-pc-windows-gnullvm
package_win "windows-arm64" "${ROOT_DIR}/target/aarch64-pc-windows-gnullvm/release/vineyardd.exe"

# Generate SHA256SUMS.txt
(
  cd "${OUT_DIR}"
  shasum -a 256 vineyardd-*.tar.gz vineyardd-*.zip > SHA256SUMS.txt
)
echo ""
echo "Release artifacts ready in ${OUT_DIR}:"
cat "${OUT_DIR}/SHA256SUMS.txt"
