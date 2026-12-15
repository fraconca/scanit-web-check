#!/bin/sh
# Build release tarballs and checksums for every supported platform.
# Usage: scripts/build-release.sh [version]   (default: read from CHANGELOG latest release)
set -eu
cd "$(dirname "$0")/.."

VERSION="${1:-v0.1.0}"
OUT="dist"
rm -rf "$OUT"
mkdir -p "$OUT"

for target in darwin/arm64 darwin/amd64 linux/amd64 linux/arm64 windows/amd64; do
  os="${target%/*}"
  arch="${target#*/}"
  name="scanit-web-check_${os}_${arch}"
  bin="scanit-web-check"
  [ "$os" = "windows" ] && bin="scanit-web-check.exe"
  echo "Building $name ($VERSION)..."
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -ldflags="-s -w" -o "$OUT/$bin" ./cmd/scanit-web-check
  if [ "$os" = "windows" ]; then
    (cd "$OUT" && zip -q "$name.zip" "$bin" && rm "$bin")
  else
    tar -czf "$OUT/$name.tar.gz" -C "$OUT" "$bin"
    rm "$OUT/$bin"
  fi
done

cd "$OUT"
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum scanit-web-check_* > checksums.txt
else
  shasum -a 256 scanit-web-check_* > checksums.txt
fi
echo "Release $VERSION ready in $OUT/:"
ls -1
