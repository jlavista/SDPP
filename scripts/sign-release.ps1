# Signs the site's own release files with the live sdpp.net key. Run once per release, on your machine:
#
#   powershell -File scripts\sign-release.ps1 [-Sdpp C:\path\to\sdpp.exe] [-PassphraseEnv NAME]
#
# It prompts for the key passphrase twice (one signature each) unless -PassphraseEnv names an environment variable
# that holds it. It timestamps both signatures, then verifies the results against live DNS and HTTPS. Outputs go to
# releases\, which the build copies to /downloads/ and /examples/ unchanged.
param(
  [string]$Key = "$HOME\sdpp-keys\pq1.pem",
  [string]$Domain = 'sdpp.net',
  [string]$Selector = 'pq1',
  [string]$Sdpp = 'sdpp',
  [string]$PassphraseEnv,
  [switch]$Downloads
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
if (-not (Test-Path $Key)) { throw "Signing key not found: $Key" }
if (-not (Get-Command $Sdpp -ErrorAction SilentlyContinue)) { throw "sdpp command not found: $Sdpp" }

$version = (Select-String -Path (Join-Path $root 'python\pyproject.toml') -Pattern '^version = "(.+)"').Matches[0].Groups[1].Value
$out = Join-Path $root 'releases'
New-Item -ItemType Directory -Force $out | Out-Null
$pass = if ($PassphraseEnv) { @('--passphrase-env', $PassphraseEnv) } else { @() }

function Assert-VerifiedAndTimestamped([string]$Label, [string[]]$VerifyArgs) {
  $json = & $Sdpp verify @VerifyArgs --expected-domain $Domain --json
  if ($LASTEXITCODE -ne 0) { throw "$Label did not verify against live $Domain" }
  $report = $json | ConvertFrom-Json
  $trusted = @($report.records | Where-Object { $_.time_evidence -and $_.time_evidence.status -eq 'trusted' })
  if ($trusted.Count -ne $report.records.Count -or $report.records.Count -eq 0) {
    throw "$Label does not have a trusted RFC 3161 timestamp"
  }
}

# Sign the exact staged bytes after npm run build. Rebuilding invalidates these signatures.
if ($Downloads) {
  $dir = Join-Path $root 'dist\downloads'
  $manifest = Join-Path $dir 'SHA256SUMS.txt'
  $archives = @(Get-ChildItem -LiteralPath $dir -File | Where-Object { $_.Name -match '\.(tar|tar\.gz|zip|tgz|crate|nupkg|jar)$' })
  if (!$archives.Count -or !(Test-Path $manifest)) { throw 'Build the complete downloads first' }
  $lines = Get-Content -LiteralPath $manifest
  foreach ($file in $archives) {
    $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($lines -cnotcontains "$hash  $($file.Name)") { throw "Archive differs from manifest: $($file.Name)" }
  }
  foreach ($file in @($archives) + @(Get-Item $manifest)) {
    $path = $file.FullName
    if (!(Test-Path -LiteralPath "$path.sdpp")) {
      & $Sdpp sign $path --domain $Domain --selector $Selector --key $Key @pass
      if ($LASTEXITCODE -ne 0) { throw "Signing $path failed" }
    }
    Assert-VerifiedAndTimestamped $path @($path, '--sidecar', "$path.sdpp")
  }
  return
}

# 1. Versioned Python CLI source archive with a detached signature. Never overwritten once published.
$tar = Join-Path $out "sdpp-python-$version.tar"
if (Test-Path $tar) { throw "$tar already exists; bump the version in python\pyproject.toml for a new release" }
tar -cf $tar --exclude=__pycache__ --exclude=*.pyc -C (Join-Path $root 'python') pyproject.toml LICENSE sdpp
& $Sdpp sign $tar --domain $Domain --selector $Selector --key $Key @pass
if ($LASTEXITCODE -ne 0) { throw "signing $tar failed" }

# 2. A PNG that carries its signature inside it.
$png = Join-Path $out 'sample-signed.png'
if (Test-Path $png) { Remove-Item $png }
& $Sdpp sign (Join-Path $root 'examples\sample.png') --embed --domain $Domain --selector $Selector --key $Key --out $png @pass
if ($LASTEXITCODE -ne 0) { throw "signing $png failed" }

# Both must verify against the live domain and carry a trusted RFC 3161 timestamp before release.
Assert-VerifiedAndTimestamped $tar @($tar, '--sidecar', "$tar.sdpp")
Assert-VerifiedAndTimestamped $png @($png)
Write-Host "Signed, timestamped and verified: $tar(.sdpp) and $png"
