#!/bin/sh
# Cross-compiles SDPP for Windows, macOS and Linux (amd64 + arm64) and packages the downloads:
#   sdpp-desktop-*  the app + command-line tool (default build)
#   sdpp-cli-*      the command-line-only tool (go build -tags cli; smaller, no app window)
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

export CGO_ENABLED=0
go vet ./...
go vet -tags cli .
go test ./...
go test -tags cli .

for flavor in desktop cli; do
  BIN="$OUT/.build-$flavor"
  rm -rf "$BIN"
  mkdir -p "$BIN"
  tags=""
  [ "$flavor" = cli ] && tags=cli
  for t in windows/amd64 windows/arm64 darwin/arm64 darwin/amd64 linux/amd64 linux/arm64; do
    goos="${t%/*}"
    goarch="${t#*/}"
    exe=sdpp
    [ "$goos" = windows ] && exe=sdpp.exe
    echo "building $flavor $t"
    GOOS="$goos" GOARCH="$goarch" go build -trimpath -tags "$tags" -ldflags "-s -w -X main.version=$VERSION" -o "$BIN/$goos-$goarch/$exe" .
  done
  go run ./tools/package -version "$VERSION" -flavor "$flavor" -bin "$BIN" -out "$OUT" -license LICENSE
  rm -rf "$BIN"
done
echo "Release files in $OUT"
