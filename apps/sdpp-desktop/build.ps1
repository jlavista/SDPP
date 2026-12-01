# Cross-compiles SDPP Desktop for Windows, macOS and Linux (amd64 + arm64) and packages the downloads.
#
#   ./build.ps1 [-Version 0.1.0] [-Out dist]
#
# Pure Go (CGO_ENABLED=0), so it runs on any OS with Go 1.22+ and needs no C toolchain.
param(
    [string]$Version = "0.1.0",
    [string]$Out = (Join-Path $PSScriptRoot "dist")
)
$ErrorActionPreference = "Stop"
Push-Location $PSScriptRoot
try {
    $Out = [System.IO.Path]::GetFullPath($Out)
    $bin = Join-Path $Out ".build"
    if (Test-Path $bin) { Remove-Item -Recurse -Force $bin }
    New-Item -ItemType Directory -Force $bin | Out-Null

    $env:CGO_ENABLED = "0"
    go vet ./...
    if ($LASTEXITCODE) { throw "go vet failed" }
    go test ./...
    if ($LASTEXITCODE) { throw "go test failed" }

    $targets = @("windows/amd64", "windows/arm64", "darwin/arm64", "darwin/amd64", "linux/amd64", "linux/arm64")
    foreach ($t in $targets) {
        $goos, $goarch = $t.Split("/")
        $exe = if ($goos -eq "windows") { "sdpp.exe" } else { "sdpp" }
        Write-Host "building $t"
        $env:GOOS = $goos; $env:GOARCH = $goarch
        go build -trimpath -ldflags "-s -w -X main.version=$Version" -o (Join-Path $bin "$goos-$goarch/$exe") .
        if ($LASTEXITCODE) { throw "build failed for $t" }
    }
    Remove-Item Env:GOOS, Env:GOARCH

    go run ./tools/package -version $Version -bin $bin -out $Out -license LICENSE
    if ($LASTEXITCODE) { throw "packaging failed" }
    Remove-Item -Recurse -Force $bin
    Write-Host "Release files in $Out"
}
finally {
    Remove-Item Env:GOOS, Env:GOARCH -ErrorAction SilentlyContinue
    Pop-Location
}
