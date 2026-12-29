#!/bin/sh
# Builds SDPP for Windows, macOS and Linux (amd64 + arm64) and packages the downloads:
#   sdpp-desktop-*  the app + command-line tool (default build)
#   sdpp-cli-*      the command-line-only tool (go build -tags cli; smaller, no app window)
#
#   ./build.sh [VERSION] [OUT]        (defaults: 0.7.0-preview.10, ./dist)
#
# Windows and Linux builds are pure Go (CGO_ENABLED=0) and cross-compile from any OS with Go.
# On a Mac (Xcode command-line tools), the macOS desktop builds use cgo for the WebKit app
# window and are packaged as an ad-hoc-signed "SDPP Desktop.app". On other systems the macOS
# desktop build is a pure-Go binary that opens the app in a browser window instead.
set -eu
cd "$(dirname "$0")"
VERSION="${1:-0.7.0-preview.10}"
OUT="${2:-dist}"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
MAC_APP=0
[ "$(uname -s)" = Darwin ] && MAC_APP=1

export CGO_ENABLED=0
go vet ./...
go vet -tags cli .
go test ./...
go test -tags cli .
if [ "$MAC_APP" = 1 ]; then
  CGO_ENABLED=1 go vet .
fi

# make_icns turns assets/icon-1024.png into the app icon (macOS only).
make_icns() {
  set_dir="$OUT/.sdpp.iconset"
  rm -rf "$set_dir"
  mkdir -p "$set_dir"
  for s in 16 32 128 256 512; do
    sips -z "$s" "$s" assets/icon-1024.png --out "$set_dir/icon_${s}x${s}.png" >/dev/null
    d=$((s * 2))
    sips -z "$d" "$d" assets/icon-1024.png --out "$set_dir/icon_${s}x${s}@2x.png" >/dev/null
  done
  iconutil -c icns "$set_dir" -o "$OUT/.sdpp.icns"
  rm -rf "$set_dir"
}

# build_mac_app GOARCH DIR builds DIR/SDPP Desktop.app with the WebKit window (macOS only).
build_mac_app() {
  arch=arm64
  [ "$1" = amd64 ] && arch=x86_64
  app="$2/SDPP Desktop.app"
  mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
  CGO_ENABLED=1 GOOS=darwin GOARCH="$1" CC="clang -arch $arch" CXX="clang++ -arch $arch" \
    MACOSX_DEPLOYMENT_TARGET=11.0 \
    go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o "$app/Contents/MacOS/sdpp" .
  # Bundle versions are numeric; the executable and archive retain the preview label.
  sed "s/{{VERSION}}/${VERSION%%-*}/g" tools/macos/Info.plist > "$app/Contents/Info.plist"
  cp "$OUT/.sdpp.icns" "$app/Contents/Resources/sdpp.icns"
  codesign --force --deep --sign - "$app"
}

[ "$MAC_APP" = 1 ] && make_icns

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
    if [ "$flavor" = desktop ] && [ "$goos" = darwin ] && [ "$MAC_APP" = 1 ]; then
      build_mac_app "$goarch" "$BIN/$goos-$goarch"
    else
      GOOS="$goos" GOARCH="$goarch" go build -trimpath -tags "$tags" -ldflags "-s -w -X main.version=$VERSION" -o "$BIN/$goos-$goarch/$exe" .
    fi
  done
  go run ./tools/package -version "$VERSION" -flavor "$flavor" -bin "$BIN" -out "$OUT" -license LICENSE
  rm -rf "$BIN"
done
rm -f "$OUT/.sdpp.icns"
echo "Release files in $OUT"