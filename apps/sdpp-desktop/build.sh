#!/bin/sh
# Cross-compiles SDPP Desktop for Windows, macOS and Linux (amd64 + arm64) and packages the downloads.
#
#   ./build.sh [VERSION] [OUT]        (defaults: 0.1.0, ./dist)
#
# Pure Go (CGO_ENABLED=0), so it runs on any OS with Go 1.22+ and needs no C toolchain.
set -eu
cd "$(dirname "$0")"
VERSION="${1:-0.1.0}"
OUT="${2:-dist}"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
BIN="$OUT/.build"
rm -rf "$BIN"
mkdir -p "$BIN"

export CGO_ENABLED=0
go vet ./...
go test ./...

for t in windows/amd64 windows/arm64 darwin/arm64 darwin/amd64 linux/amd64 linux/arm64; do
  goos="${t%/*}"
  goarch="${t#*/}"
  exe=sdpp
  [ "$goos" = windows ] && exe=sdpp.exe
  echo "building $t"
  GOOS="$goos" GOARCH="$goarch" go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o "$BIN/$goos-$goarch/$exe" .
done

go run ./tools/package -version "$VERSION" -bin "$BIN" -out "$OUT" -license LICENSE
rm -rf "$BIN"
echo "Release files in $OUT"
