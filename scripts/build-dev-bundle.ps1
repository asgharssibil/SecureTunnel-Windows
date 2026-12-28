# CI build candidate only. No installation, privilege elevation or global policy.
$ErrorActionPreference = 'Stop'
$root = (Get-Location).Path
$env:ST_TRACE_HANDSHAKE='1'
go test -count=1 -v -run '^TestTraceTrust$' ./cmd/stprofiles
if ($LASTEXITCODE) {throw 'Cannot validate current trace chain with bundled roots'}
Remove-Item Env:ST_TRACE_HANDSHAKE
$out = Join-Path $root 'bundle-dev'
if (Test-Path $out) { throw 'Refusing to overwrite development bundle' }
New-Item -ItemType Directory -Path $out | Out-Null
dotnet publish desktop/SecureTunnel.Desktop.csproj -c Release -r win-x64 --self-contained true -o $out
if ($LASTEXITCODE -ne 0) { throw 'Desktop publish failed' }
go build -mod=readonly -trimpath -ldflags ("-H=windowsgui -X main.relayWFPSHA="+(Get-FileHash .\SecureTunnel.Wfp.dll).Hash.ToLowerInvariant()+" -X main.gatewaySHA="+(Get-FileHash .\sing-box.exe).Hash.ToLowerInvariant()) -o (Join-Path $out 'SecureTunnel.Profiles.exe') ./cmd/stprofiles
if ($LASTEXITCODE -ne 0) { throw 'Profiles helper build failed' }
$pinned = [ordered]@{
  previewProfiles=(Join-Path $out 'SecureTunnel.Profiles.exe')
  previewWFP='SecureTunnel.Wfp.dll'
  previewAWG='SecureTunnel.AWG.exe'
  previewTunnel='tunnel.dll'
  previewWintun='wintun.dll'
  previewSing='sing-box.exe'
  previewWG=(Join-Path $env:ProgramFiles 'WireGuard\wireguard.exe')
}
$flags = ($pinned.GetEnumerator() | ForEach-Object {
  '-X main.'+$_.Key+'='+(Get-FileHash -LiteralPath $_.Value -Algorithm SHA256).Hash.ToLowerInvariant()
}) -join ' '
go build -mod=readonly -trimpath -ldflags $flags -o (Join-Path $out 'SecureTunnel.Service.exe') ./cmd/stservice
if ($LASTEXITCODE -ne 0) { throw 'Service build failed' }
$runtimeFiles = @('SecureTunnel.AWG.exe','tunnel.dll','wintun.dll','sing-box.exe','SecureTunnel.Wfp.dll','wireguard-amd64-1.1.1.msi')
foreach ($f in $runtimeFiles) {
  $src = Join-Path $root $f
  if (!(Test-Path $src -PathType Leaf)) { throw "Required CI component absent: $f" }
  Copy-Item $src $out
}
Copy-Item .\sing-box.exe (Join-Path $out 'SecureTunnel.Relay.exe')
# The official WireGuard MSI is retained as received; do not copy installed
# program files out of Program Files or silently substitute another driver.
if ((Get-AuthenticodeSignature (Join-Path $out 'wireguard-amd64-1.1.1.msi')).Status -ne 'Valid') { throw 'WireGuard package signature invalid' }
if ((Get-AuthenticodeSignature (Join-Path $out 'wintun.dll')).Status -ne 'Valid') { throw 'Wintun signature invalid' }
# Preserve upstream copyright and license text from the exact sources used.
$notice = Join-Path $out 'ThirdParty'
New-Item -ItemType Directory -Path $notice | Out-Null
# The pinned AWG Windows repository publishes its full MIT terms in
# README.md, not a standalone LICENSE. Retain that exact original document.
$awgSource = Join-Path $root 'upstream-amnezia'
$awgRevision = git -C $awgSource rev-parse HEAD
if ($LASTEXITCODE -ne 0 -or $awgRevision -ne 'e90531d15802cb976773f3b63443bc281f738ca3') { throw 'AWG license source revision mismatch' }
$awgReadme = Join-Path $awgSource 'README.md'
$licenseText = Get-Content -LiteralPath $awgReadme -Raw
foreach ($required in @('## License','MIT-licensed','Copyright (C) 2018-2021 WireGuard LLC.','Permission is hereby granted, free of charge','The above copyright notice and this permission notice','THE SOFTWARE IS PROVIDED "AS IS"')) {
  if (!$licenseText.Contains($required)) { throw 'Pinned AWG README license text missing or changed' }
}
$awgNotice = Join-Path $notice 'amnezia-windows'
New-Item -ItemType Directory -Path $awgNotice | Out-Null
Copy-Item -LiteralPath $awgReadme -Destination (Join-Path $awgNotice 'README.md')
Write-Output 'Verified pinned AmneziaWG Windows MIT license in README.md'
foreach ($item in @(@('patched-awg-core','amnezia-go'),@('upstream-switch-sing-box','sing-box'))) {
  $dir = Join-Path $root $item[0]
  $target = Join-Path $notice $item[1]
  New-Item -ItemType Directory -Path $target | Out-Null
  $licenses = @(Get-ChildItem -LiteralPath $dir -File | Where-Object { $_.Name -match '^(LICENSE|COPYING|NOTICE|COPYRIGHT)(\.|$)' })
  if ($licenses.Count -eq 0) { throw "Missing upstream license: $($item[0])" }
  foreach ($lic in $licenses) { Copy-Item -LiteralPath $lic.FullName -Destination $target }
}
# Additional notices present in the pinned sing-box tree.
foreach ($rel in @('common/ja3/LICENSE','common/windivert/assets/LICENSE.txt')) {
  $src = Join-Path (Join-Path $root 'upstream-switch-sing-box') $rel
  if (!(Test-Path -LiteralPath $src -PathType Leaf)) { throw "Missing pinned sing-box notice: $rel" }
  $dst = Join-Path (Join-Path $notice 'sing-box') $rel
  New-Item -ItemType Directory -Force -Path (Split-Path -Parent $dst) | Out-Null
  Copy-Item -LiteralPath $src -Destination $dst
}
Copy-Item scripts/patch-awg-core.py (Join-Path $notice 'patch-awg-core.py')
# Distribution/license review and corresponding-source availability are
# still required before shipping. This is a restricted CI artifact.
Copy-Item installer/DEVELOPMENT_README.txt (Join-Path $out 'README.txt')
# Unverified VM helper scripts (user-initiated, run elevated by the user; not run by CI or the service).
Copy-Item -Recurse -LiteralPath tools/vm-isolation -Destination (Join-Path $out 'tools/vm-isolation')
$commit = git rev-parse HEAD
if ($LASTEXITCODE -ne 0) { throw 'Cannot determine source revision' }
$files = @(Get-ChildItem -LiteralPath $out -Recurse -File | Sort-Object FullName | ForEach-Object {
  [ordered]@{
    path = [IO.Path]::GetRelativePath($out,$_.FullName).Replace('\','/')
    size = $_.Length
    sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
  }
})
[ordered]@{
  schema = 1
  channel = 'development'
  sourceCommit = $commit
  arch = 'x64'
  installable = $false
  globalProtectionQualified = $false
  files = $files
} | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $out 'manifest.json') -Encoding utf8
$zip = Join-Path $root 'SecureTunnel-Windows-x64-development.zip'
Compress-Archive -Path (Join-Path $out '*') -DestinationPath $zip -CompressionLevel Optimal
if (!(Test-Path $zip -PathType Leaf)) { throw 'Bundle absent' }

# Verify the actual archive against the manifest before publishing the artifact.
$verify = Join-Path $root ('bundle-verify-' + [Guid]::NewGuid().ToString('N'))
try {
  Expand-Archive -LiteralPath $zip -DestinationPath $verify
  $manifest = Get-Content -LiteralPath (Join-Path $verify 'manifest.json') -Raw | ConvertFrom-Json
  if ($manifest.sourceCommit -ne $commit -or $manifest.installable -ne $false -or $manifest.globalProtectionQualified -ne $false) { throw 'Unexpected bundle metadata' }
  $actual = @(Get-ChildItem -LiteralPath $verify -Recurse -File)
  if ($actual.Count -ne ($manifest.files.Count + 1)) { throw 'Archive file count mismatch' }
  foreach ($entry in $manifest.files) {
    $file = Join-Path $verify $entry.path
    if (!(Test-Path -LiteralPath $file -PathType Leaf)) { throw "Archive missing: $($entry.path)" }
    if ((Get-Item -LiteralPath $file).Length -ne $entry.size) { throw "Archive size mismatch: $($entry.path)" }
    if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $entry.sha256) { throw "Archive hash mismatch: $($entry.path)" }
  }
  Write-Output 'Archive contents verified against development manifest'
} finally {
  if (Test-Path -LiteralPath $verify) { Remove-Item -LiteralPath $verify -Recurse -Force }
}

(Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant() | Set-Content -LiteralPath ($zip+'.sha256') -Encoding ascii
Write-Output 'Development bundle built; no installer, global kill switch or production VPN qualification claimed.'
