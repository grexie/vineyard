#!/bin/sh
# Vineyard daemon (vineyardd) installer for macOS and Linux (arm64 / amd64)
# Usage: curl -fsSL https://vineyard.grexie.com/install.sh | sh
set -eu

REPO="grexie/vineyard"
BIN_NAME="vineyardd"
INSTALL_DIR="${VINEYARD_INSTALL_DIR:-$HOME/.local/bin}"
VERSION="${VINEYARD_VERSION:-latest}"

say() {
  printf '%s\n' "$*"
}

err() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || err "required command not found: $1"
}

detect_os() {
  case "$(uname -s)" in
    Darwin) echo "darwin" ;;
    Linux) echo "linux" ;;
    MINGW*|MSYS*|CYGWIN*) err "Windows detected — run in PowerShell: irm https://vineyard.grexie.com/install.ps1 | iex" ;;
    *) err "unsupported operating system: $(uname -s)" ;;
  esac
}

detect_arch() {
  case "$(uname -m)" in
    arm64|aarch64) echo "arm64" ;;
    x86_64|amd64) echo "amd64" ;;
    *) err "unsupported architecture: $(uname -m)" ;;
  esac
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    echo ""
  fi
}

main() {
  need_cmd curl
  need_cmd tar

  OS="$(detect_os)"
  ARCH="$(detect_arch)"
  ASSET="${BIN_NAME}-${OS}-${ARCH}.tar.gz"

  if [ "$VERSION" = "latest" ]; then
    BASE_URL="https://github.com/${REPO}/releases/latest/download"
  else
    BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
  fi

  TMP_DIR="$(mktemp -d)"
  trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

  say "Downloading ${ASSET}..."
  curl -fsSL "${BASE_URL}/${ASSET}" -o "${TMP_DIR}/${ASSET}" \
    || err "failed to download ${BASE_URL}/${ASSET}"

  if curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt" 2>/dev/null; then
    EXPECTED="$(awk -v f="$ASSET" '$2 == f || $2 == "*"f {print $1; exit}' "${TMP_DIR}/SHA256SUMS.txt")"
    ACTUAL="$(sha256_file "${TMP_DIR}/${ASSET}")"
    if [ -n "$EXPECTED" ] && [ -n "$ACTUAL" ]; then
      if [ "$EXPECTED" != "$ACTUAL" ]; then
        err "SHA-256 checksum mismatch for ${ASSET} (expected ${EXPECTED}, got ${ACTUAL})"
      fi
      say "Verified SHA-256 checksum."
    fi
  fi

  tar -xzf "${TMP_DIR}/${ASSET}" -C "${TMP_DIR}"
  mkdir -p "${INSTALL_DIR}"
  # Atomic same-filesystem replace avoids macOS Apple Silicon code-signature vnode invalidation
  cp "${TMP_DIR}/${BIN_NAME}" "${INSTALL_DIR}/.${BIN_NAME}.tmp"
  chmod +x "${INSTALL_DIR}/.${BIN_NAME}.tmp"
  mv -f "${INSTALL_DIR}/.${BIN_NAME}.tmp" "${INSTALL_DIR}/${BIN_NAME}"

  say ""
  say "Installed ${BIN_NAME} to ${INSTALL_DIR}/${BIN_NAME}"
  case ":${PATH}:" in
    *":${INSTALL_DIR}:"*) ;;
    *)
      say ""
      say "Add ${INSTALL_DIR} to your PATH:"
      say "  export PATH=\"${INSTALL_DIR}:\$PATH\""
      ;;
  esac
  say ""
  say "Next step — connect your node outbound to vineyard.grexie.com:"
  say "  1. Sign in with a Passkey at https://vineyard.grexie.com"
  say "  2. Copy your one-line 'vineyardd --connect' command from Settings & Nodes"
  say "  3. Optional: pass --data-dir ~/.vineyard --max-disk-percent 10 --crawl"
}

main "$@"
