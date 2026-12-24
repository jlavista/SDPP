# Signs the site's own release files with the live sdpp.net key. Use the current Go CLI.
# For the staged site run after npm run build: .\scripts\sign-release.ps1 -Site
# Use -Downloads for just the download files and their checksum list.
# To create a versioned Python snapshot and sample image:
#
#   powershell -File scripts\sign-release.ps1 [-Sdpp C:\path\to\sdpp.exe] [-PassphraseEnv NAME]
#
# It prompts for the key passphrase twice (one signature each) unless -PassphraseEnv names an environment variable
# that holds it. With a witness-aware CLI, signing includes the public locators saved for this domain and selector.
# It timestamps both signatures, then verifies the results against live DNS. Outputs go to
# releases\, which the build copies to /downloads/ and /examples/ unchanged.
# The key file names its domain and selector (SDPP-Domain, SDPP-Selector). Every new signature must also match the
# release identity below, which is fixed here rather than taken from the key file.
param(
  [string]$Key = "$HOME\sdpp-keys\pq1.pem",
  [string]$Sdpp = 'sdpp',
  [string]$PassphraseEnv,
  [switch]$Downloads,
  [switch]$Site
)
$ErrorActionPreference = 'Stop'
$Domain = 'sdpp.net'
$Selector = 'pq1'
$Algorithm = 'mldsa87'
$Fingerprint = 't9kt2pa9nphQostmw+04Ov6poXYYlvz0ze2pmSlKy50whzg7rzLG1dPmGQQz7743SLgzrMB31kVyKCidgjfB7Q=='
$root = Split-Path $PSScriptRoot -Parent
if (-not (Test-Path $Key)) { throw "Signing key not found: $Key" }
if (-not (Get-Command $Sdpp -ErrorAction SilentlyContinue)) { throw "sdpp command not found: $Sdpp" }

$version = (Select-String -Path (Join-Path $root 'python\pyproject.toml') -Pattern '^version = "(.+)"').Matches[0].Groups[1].Value
$out = Join-Path $root 'releases'
New-Item -ItemType Directory -Force $out | Out-Null
$pass = if ($PassphraseEnv) { @('--passphrase-env', $PassphraseEnv) } else { @() }

function Assert-VerifiedAndTimestamped([string]$Label, [string[]]$VerifyArgs, [switch]$RevokedExample) {
  $json = & $Sdpp verify @VerifyArgs --expected-domain $Domain --json
  $code = $LASTEXITCODE
  $report = $json | ConvertFrom-Json
  if ($RevokedExample) {
    $record = $report.records[0]
    if ($code -ne 1 -or $report.verified -ne $false -or $report.records.Count -ne 1 -or
        $record.status -cne 'Revoked' -or $record.domain -cne $Domain -or $record.selector -cne 'revoked-pq') {
      throw "Expected exactly the revoked demonstration signature on $Label"
    }
  } elseif ($code -ne 0 -or $report.verified -ne $true) {
    throw "$Label did not verify against live $Domain"
  }
  $trusted = @($report.records | Where-Object { $_.time_evidence -and $_.time_evidence.status -eq 'trusted' })
  if ($trusted.Count -ne $report.records.Count -or $report.records.Count -eq 0) {
    throw "$Label does not have a trusted RFC 3161 timestamp"
  }
}

function Assert-ReleaseIdentity([string]$Label, [string[]]$InspectArgs) {
  $report = & $Sdpp inspect @InspectArgs --json | ConvertFrom-Json
  if ($LASTEXITCODE -ne 0 -or @($report.records).Count -eq 0) { throw "Cannot inspect $Label" }
  foreach ($r in $report.records) {
    if (!$r.valid -or $r.domain -cne $Domain -or $r.selector -cne $Selector -or $r.algorithm -cne $Algorithm -or
        $r.record -cnotmatch '(?:^|; )p=([A-Za-z0-9+/]+={0,2})(?:;|$)' -or
        [Convert]::ToBase64String([Security.Cryptography.SHA512]::HashData([Convert]::FromBase64String($Matches[1]))) -cne $Fingerprint) {
      throw "$Label is not signed by $Selector._sdpp.$Domain with the pinned $Algorithm key"
    }
  }
}

function Get-SitePaths {
  $paths = @(Get-ChildItem -LiteralPath $dist -Recurse -Force | ForEach-Object {
    if ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Unexpected link in release: $($_.FullName)" }
    if (!$_.PSIsContainer) {
      $name = [IO.Path]::GetRelativePath($dist, $_.FullName).Replace([IO.Path]::DirectorySeparatorChar, '/')
      if ($name -match '[\\\x00-\x1f]|\.sdpp\.sdpp$') { throw "Invalid release path: $name" }
      $name
    }
  })
  [Array]::Sort($paths, [StringComparer]::Ordinal)
  $paths
}

function New-SiteSignature([string]$Name, [switch]$Embed) {
  $path = Join-Path $dist $Name
  $source = "https://$Domain/" + (($Name.Split('/') | ForEach-Object { [Uri]::EscapeDataString($_) }) -join '/')
  $options = @('--key', $Key, '--source', $source, '--json') + $pass
  if ($Embed) {
    $temp = "$path.$([Guid]::NewGuid().ToString('N')).html"
    try {
      $json = & $Sdpp sign $path --embed --out $temp @options
      if ($LASTEXITCODE -ne 0) { throw "Signing $Name failed" }
      $result = $json | ConvertFrom-Json
      if ($result.mode -ne 'embedded' -or $result.format -ne 'html') { throw "HTML embedding failed: $Name" }
      Assert-ReleaseIdentity $Name @($temp)
      Assert-VerifiedAndTimestamped $Name @($temp)
      [IO.File]::Move($temp, $path, $true)
    } finally {
      if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp }
    }
  } else {
    & $Sdpp sign $path --out "$path.sdpp" @options | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Signing $Name failed" }
    Assert-ReleaseIdentity $Name @($path, '--sidecar', "$path.sdpp")
    Assert-VerifiedAndTimestamped $Name @($path, '--sidecar', "$path.sdpp")
  }
}

if ($Downloads -or $Site) {
  $dist = Join-Path $root 'dist'
  $inventory = 'SITE-SHA512SUMS.txt'
  if ((Test-Path -LiteralPath (Join-Path $dist $inventory)) -or (Test-Path -LiteralPath (Join-Path $dist "$inventory.sdpp"))) {
    throw 'Start with a freshly built site, without a previous site inventory.'
  }
  if ($Site) {
    $paths = @(Get-SitePaths)
    if ($paths -notcontains 'index.html') { throw 'Missing index.html' }
    if ($paths -match '\.html?\.sdpp$') { throw 'HTML requires an embedded signature, not a sidecar.' }
  }

  # Sign the exact staged bytes after npm run build. Rebuilding invalidates these signatures.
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
      & $Sdpp sign $path --key $Key @pass
      if ($LASTEXITCODE -ne 0) { throw "Signing $path failed" }
      Assert-ReleaseIdentity $path @($path, '--sidecar', "$path.sdpp")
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
    $html = $html.Replace($notice, $signed)
  }
  if ($Site) {
    $guide = @'
</p>
        <p><strong>Verify the whole site.</strong> Download the <a href="./SITE-SHA512SUMS.txt" download>site inventory (SHA-512)</a> and its <a href="./SITE-SHA512SUMS.txt.sdpp" download>SDPP signature</a>. Run <code>sdpp verify SITE-SHA512SUMS.txt --expected-domain sdpp.net</code> before comparing files with the listed hashes.</p>
        <p>Every HTML page carries its own signature. Download the original response, not a browser's rewritten copy. Other assets have a separate <code>.sdpp</code> file. The signed examples keep their original signatures, including the deliberately revoked example. A page signature does not cover the resources it loads.
'@
    $html = $html.Replace($signed, $signed + $guide.TrimEnd())
  }
  [IO.File]::WriteAllText($page, $html, [Text.UTF8Encoding]::new($false))
  if (!$Site) { return }

  foreach ($name in $paths) {
    if ($name -cmatch '^downloads/[^/]+$' -or $name.EndsWith('.sdpp')) { continue }
    $path = Join-Path $dist $name
    if ($name -ceq 'examples/revoked.txt') {
      Assert-VerifiedAndTimestamped $name @($path, '--sidecar', "$path.sdpp") -RevokedExample
    } elseif (Test-Path -LiteralPath "$path.sdpp") {
      Assert-VerifiedAndTimestamped $name @($path, '--sidecar', "$path.sdpp")
    } elseif ($name -eq 'examples/sample-signed.png' -or $name -like 'examples/documents/*' -or
              ($name -like 'drafts/*.html' -and [IO.File]::ReadAllText($path).StartsWith('<!--SDPP-HTML1:', [StringComparison]::Ordinal))) {
      # Keep previously published, signed draft revisions byte-for-byte.
      Assert-VerifiedAndTimestamped $name @($path)
    } else {
      New-SiteSignature $name -Embed:($name -match '\.html?$')
    }
  }

  # Hash final bytes, including every signature except the inventory's own sidecar.
  $entries = foreach ($name in Get-SitePaths) {
    $digest = (Get-FileHash -LiteralPath (Join-Path $dist $name) -Algorithm SHA512).Hash.ToLowerInvariant()
    "$digest  $name"
  }
  [IO.File]::WriteAllText((Join-Path $dist $inventory), ($entries -join "`n") + "`n", [Text.UTF8Encoding]::new($false))
  New-SiteSignature $inventory
  Write-Host "Signed and verified the site inventory ($($entries.Count) files)."
  return
}

# 1. Versioned Python CLI source archive with a detached signature. Never overwritten once published.
$tar = Join-Path $out "sdpp-python-$version.tar"
if (Test-Path $tar) { throw "$tar already exists; bump the version in python\pyproject.toml for a new release" }
tar -cf $tar --exclude=__pycache__ --exclude=*.pyc -C (Join-Path $root 'python') pyproject.toml LICENSE sdpp
if ($LASTEXITCODE -ne 0) { throw "Creating $tar failed" }
& $Sdpp sign $tar --key $Key @pass
if ($LASTEXITCODE -ne 0) { throw "signing $tar failed" }
Assert-ReleaseIdentity $tar @($tar, '--sidecar', "$tar.sdpp")

# 2. A PNG that carries its signature inside it.
$png = Join-Path $out 'sample-signed.png'
if (Test-Path $png) { Remove-Item $png }
& $Sdpp sign (Join-Path $root 'examples\sample.png') --embed --key $Key --out $png @pass
if ($LASTEXITCODE -ne 0) { throw "signing $png failed" }
Assert-ReleaseIdentity $png @($png)

# Both must verify against the live domain and carry a trusted RFC 3161 timestamp before release.
Assert-VerifiedAndTimestamped $tar @($tar, '--sidecar', "$tar.sdpp")
Assert-VerifiedAndTimestamped $png @($png)
Write-Host "Signed, timestamped and verified: $tar(.sdpp) and $png"
