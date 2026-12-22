#!/bin/sh
# Install scanit-web-check from the latest GitHub release.
# Usage: curl -fsSL https://raw.githubusercontent.com/scanitsec/scanit-web-checks/main/install.sh | sh
# Override the destination with INSTALL_DIR=/some/dir, pin a version with VERSION=v0.1.0.
set -eu

REPO="scanitsec/scanit-web-checks"
VERSION="${VERSION:-latest}"
INSTALL_DIR="${INSTALL_DIR:-$HOME/.local/bin}"

os="$(uname -s | tr '[:upper:]' '[:lower:]')"
arch="$(uname -m)"
case "$arch" in
  x86_64|amd64) arch="amd64" ;;
  arm64|aarch64) arch="arm64" ;;
  *) echo "unsupported architecture: $arch" >&2; exit 1 ;;
esac
case "$os" in
  darwin|linux) ;;
  *) echo "unsupported OS: $os (download the Windows build from the releases page)" >&2; exit 1 ;;
esac

asset="scanit-web-check_${os}_${arch}.tar.gz"
if [ "$VERSION" = "latest" ]; then
  base="https://github.com/$REPO/releases/latest/download"
else
  base="https://github.com/$REPO/releases/download/$VERSION"
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

echo "Downloading $asset ($VERSION)..."
curl -fsSL "$base/$asset" -o "$tmp/$asset"
curl -fsSL "$base/checksums.txt" -o "$tmp/checksums.txt"

echo "Verifying checksum..."
cd "$tmp"
if command -v sha256sum >/dev/null 2>&1; then
  grep " $asset\$" checksums.txt | sha256sum -c -
else
  grep " $asset\$" checksums.txt | shasum -a 256 -c -
fi

tar -xzf "$asset"
mkdir -p "$INSTALL_DIR"
install -m 0755 scanit-web-check "$INSTALL_DIR/scanit-web-check"

echo "Installed to $INSTALL_DIR/scanit-web-check"
case ":$PATH:" in
  *":$INSTALL_DIR:"*) ;;
  *) echo "Note: $INSTALL_DIR is not on your PATH. Add: export PATH=\"$INSTALL_DIR:\$PATH\"" ;;
esac
"$INSTALL_DIR/scanit-web-check" --version
