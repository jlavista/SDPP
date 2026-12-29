# Cross-compiles SDPP for Windows, macOS and Linux (amd64 + arm64) and packages the downloads:
#   sdpp-desktop-*  the app + command-line tool (default build)
#   sdpp-cli-*      the command-line-only tool (go build -tags cli; smaller, no app window)
#
#   ./build.ps1 [-Version 0.7.0-preview.10] [-Out dist]
#
# Pure Go (CGO_ENABLED=0), so it runs on any OS with Go 1.27+ and needs no C toolchain. The macOS
# desktop builds made here open the app in a browser window; release builds come from build.sh on a
# Mac (see .github/workflows/sdpp-desktop.yml), which adds the WebKit window and SDPP Desktop.app.
param(
    [string]$Version = "0.7.0-preview.10",
    [string]$Out = (Join-Path $PSScriptRoot "dist")
)
$ErrorActionPreference = "Stop"
Push-Location $PSScriptRoot
try {
    $Out = [System.IO.Path]::GetFullPath($Out)
    $env:CGO_ENABLED = "0"
    go vet ./...
    if ($LASTEXITCODE) { throw "go vet failed" }
    go vet -tags cli .
    if ($LASTEXITCODE) { throw "go vet -tags cli failed" }
    go test ./...
    if ($LASTEXITCODE) { throw "go test failed" }
    go test -tags cli .
    if ($LASTEXITCODE) { throw "go test -tags cli failed" }

    $targets = @("windows/amd64", "windows/arm64", "darwin/arm64", "darwin/amd64", "linux/amd64", "linux/arm64")
    foreach ($flavor in @("desktop", "cli")) {
        $bin = Join-Path $Out ".build-$flavor"
        if (Test-Path $bin) { Remove-Item -Recurse -Force $bin }
        New-Item -ItemType Directory -Force $bin | Out-Null
        $tags = if ($flavor -eq "cli") { "cli" } else { "" }
        foreach ($t in $targets) {
            $goos, $goarch = $t.Split("/")
            $exe = if ($goos -eq "windows") { "sdpp.exe" } else { "sdpp" }
            Write-Host "building $flavor $t"
            $env:GOOS = $goos; $env:GOARCH = $goarch
            go build -trimpath -tags "$tags" -ldflags "-s -w -X main.version=$Version" -o (Join-Path $bin "$goos-$goarch/$exe") .
            if ($LASTEXITCODE) { throw "build failed for $flavor $t" }
        }
        Remove-Item Env:GOOS, Env:GOARCH
        go run ./tools/package -version $Version -flavor $flavor -bin $bin -out $Out -license LICENSE
        if ($LASTEXITCODE) { throw "packaging failed for $flavor" }
        Remove-Item -Recurse -Force $bin
    }
    Write-Host "Release files in $Out"
}
finally {
    Remove-Item Env:GOOS, Env:GOARCH -ErrorAction SilentlyContinue
    Pop-Location
}
