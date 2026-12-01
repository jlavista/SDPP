# Signs the site's own release files with the live sdpp.net key. Run once per release, on your machine:
#
#   powershell -File scripts\sign-release.ps1
#
# It prompts for the key passphrase twice (one signature each), then verifies both results against live
# DNS and HTTPS. Outputs go to releases\, which the build copies to /downloads/ and /examples/ unchanged.
param(
  [string]$Key = "$HOME\sdpp-keys\demo1.pem",
  [string]$Domain = 'sdpp.net',
  [string]$Selector = 'demo1',
  [string]$Venv = "$HOME\sdpp-venv"
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$python = Join-Path $Venv 'Scripts\python.exe'
$sdpp = Join-Path $Venv 'Scripts\sdpp.exe'
if (-not (Test-Path $Key)) { throw "Signing key not found: $Key" }
if (-not (Test-Path $python)) { throw "Python environment not found: $Venv" }

& $python -m pip install --quiet --upgrade (Join-Path $root 'python')
$version = (Select-String -Path (Join-Path $root 'python\pyproject.toml') -Pattern '^version = "(.+)"').Matches[0].Groups[1].Value
$out = Join-Path $root 'releases'
New-Item -ItemType Directory -Force $out | Out-Null

# 1. Versioned CLI source archive with a detached signature. Never overwritten once published.
$tar = Join-Path $out "sdpp-cli-$version.tar"
if (Test-Path $tar) { throw "$tar already exists; bump the version in python\pyproject.toml for a new release" }
tar -cf $tar -C (Join-Path $root 'python') pyproject.toml LICENSE sdpp/__init__.py sdpp/cli.py sdpp/core.py sdpp/doh.py sdpp/embed.py sdpp/pdf.py sdpp/timestamps.py
& $sdpp sign $tar --domain $Domain --selector $Selector --key $Key --out "$tar.sdpp"

# 2. A PNG that carries its signature inside it.
$png = Join-Path $out 'sample-signed.png'
if (Test-Path $png) { Remove-Item $png }
& $sdpp sign (Join-Path $root 'examples\sample.png') --embed --domain $Domain --selector $Selector --key $Key --out $png

# Both must verify against the live domain before they are published.
foreach ($file in $tar, $png) {
  & $sdpp verify $file
  if ($LASTEXITCODE -ne 0) { throw "$file did not verify against live $Domain DNS and HTTPS" }
}
Write-Host "Signed and verified: $tar(.sdpp) and $png"
