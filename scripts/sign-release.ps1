# Signs the site's own release files with the live sdpp.net key. Use the current Go CLI.
# For the staged site run after npm run build: .\scripts\sign-release.ps1 -Downloads
# To create a versioned Python snapshot and sample image:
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
  if ($report.verified -ne $true -or $trusted.Count -ne $report.records.Count -or $report.records.Count -eq 0) {
    throw "$Label does not have a trusted RFC 3161 timestamp"
  }
}

# Sign the exact staged bytes after npm run build. Rebuilding invalidates these signatures.
if ($Downloads) {
  $dir = Join-Path $root 'dist\downloads'
  $manifest = Join-Path $dir 'SHA256SUMS.txt'
  $page = Join-Path $root 'dist\downloads.html'
  $html = Get-Content -Raw -LiteralPath $page -Encoding UTF8
  $files = @(Get-ChildItem -LiteralPath $dir -File | Where-Object { $_.Name -ne 'SHA256SUMS.txt' -and $_.Extension -ne '.sdpp' })
  if (!$files.Count -or !(Test-Path $manifest)) { throw 'Build the complete downloads first' }
  foreach ($doc in Get-ChildItem (Join-Path $root 'dist') -Filter '*.html' -File) {
    foreach ($link in [regex]::Matches((Get-Content -Raw -LiteralPath $doc.FullName -Encoding UTF8), 'href="(?:\./|/)downloads/([^"#?]+)')) {
      if (!(Test-Path -LiteralPath (Join-Path $dir $link.Groups[1].Value) -PathType Leaf)) {
        throw "Missing download in $($doc.Name): $($link.Groups[1].Value)"
      }
    }
  }
  foreach ($pin in '0.5.0', '0.5.1', '0.5.2') {
    if (!(Test-Path -LiteralPath (Join-Path $dir "sdpp-cli-$pin-linux-amd64.tar.gz") -PathType Leaf)) {
      throw "Preserve the exact $pin Linux CLI archive used by existing pinned workflows"
    }
  }
  $lines = @(Get-Content -LiteralPath $manifest)
  foreach ($line in $lines) {
    if ($line -cnotmatch '^([0-9a-f]{64})  ([a-zA-Z0-9._-]+)$') { throw "Bad checksum line: $line" }
    $digest, $name = $Matches[1], $Matches[2]
    $hash = (Get-FileHash -LiteralPath (Join-Path $dir $name) -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($hash -cne $digest) { throw "Download differs from manifest: $name" }
  }
  foreach ($file in $files) {
    if (!($lines -cmatch "  $([regex]::Escape($file.Name))$")) { throw "Download missing from manifest: $($file.Name)" }
  }
  foreach ($file in @($files) + @(Get-Item $manifest)) {
    $path = $file.FullName
    if (!(Test-Path -LiteralPath "$path.sdpp")) {
      & $Sdpp sign $path --domain $Domain --selector $Selector --key $Key @pass
      if ($LASTEXITCODE -ne 0) { throw "Signing $path failed" }
    }
    Assert-VerifiedAndTimestamped $path @($path, '--sidecar', "$path.sdpp")
  }
  $notice = 'This build has no verified release manifest. Do not install unverified files.'
  $signed = 'Verify the <a href="./downloads/SHA256SUMS.txt.sdpp">manifest signature</a> with an independently obtained verifier and require <code>sdpp.net</code>. Use the signature link beside each download to check the file directly.'
  if (!$html.Contains($notice) -and !$html.Contains($signed)) { throw 'Missing download signature notice' }
  if ($html.Contains($notice)) {
    $html = [regex]::Replace($html, '<a href="(?:\./|/)downloads/([a-zA-Z0-9._-]+)"[^>]*>.*?</a>', {
      param($link)
      $name = $link.Groups[1].Value
      if ($name.EndsWith('.sdpp') -or $name -in 'SHA256SUMS.txt', 'sdpp-python-0.2.0.tar') { return $link.Value }
      if (!(Test-Path -LiteralPath (Join-Path $dir "$name.sdpp") -PathType Leaf)) { throw "Missing signature for $name" }
      return $link.Value + ' <a href="./downloads/' + $name + '.sdpp" aria-label="Detached signature for ' + $name + '" download>signature</a>'
    })
    [IO.File]::WriteAllText($page, $html.Replace($notice, $signed), [Text.UTF8Encoding]::new($false))
  }
  return
}

# 1. Versioned Python CLI source archive with a detached signature. Never overwritten once published.
$tar = Join-Path $out "sdpp-python-$version.tar"
if (Test-Path $tar) { throw "$tar already exists; bump the version in python\pyproject.toml for a new release" }
tar -cf $tar --exclude=__pycache__ --exclude=*.pyc -C (Join-Path $root 'python') pyproject.toml LICENSE sdpp
if ($LASTEXITCODE -ne 0) { throw "Creating $tar failed" }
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
