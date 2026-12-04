# CI build candidate only. No installation, privilege elevation or global policy.
$ErrorActionPreference = 'Stop'
$root = (Get-Location).Path
$out = Join-Path $root 'bundle-dev'
if (Test-Path $out) { throw 'Refusing to overwrite development bundle' }
New-Item -ItemType Directory -Path $out | Out-Null
dotnet publish desktop/SecureTunnel.Desktop.csproj -c Release -r win-x64 --self-contained true -o $out
if ($LASTEXITCODE -ne 0) { throw 'Desktop publish failed' }
go build -mod=readonly -trimpath -o (Join-Path $out 'SecureTunnel.Service.exe') ./cmd/stservice
if ($LASTEXITCODE -ne 0) { throw 'Service build failed' }
go build -mod=readonly -trimpath -ldflags '-H=windowsgui' -o (Join-Path $out 'SecureTunnel.Profiles.exe') ./cmd/stprofiles
if ($LASTEXITCODE -ne 0) { throw 'Profiles helper build failed' }
$runtimeFiles = @('SecureTunnel.AWG.exe','tunnel.dll','wintun.dll','sing-box.exe','SecureTunnel.Wfp.dll','wireguard-amd64-1.1.1.msi')
foreach ($f in $runtimeFiles) {
  $src = Join-Path $root $f
  if (!(Test-Path $src -PathType Leaf)) { throw "Required CI component absent: $f" }
  Copy-Item $src $out
}
# The official WireGuard MSI is retained as received; do not copy installed
# program files out of Program Files or silently substitute another driver.
if ((Get-AuthenticodeSignature (Join-Path $out 'wireguard-amd64-1.1.1.msi')).Status -ne 'Valid') { throw 'WireGuard package signature invalid' }
if ((Get-AuthenticodeSignature (Join-Path $out 'wintun.dll')).Status -ne 'Valid') { throw 'Wintun signature invalid' }
# Preserve upstream copyright and license text from the exact sources used.
$notice = Join-Path $out 'ThirdParty'
New-Item -ItemType Directory -Path $notice | Out-Null
foreach ($item in @(@('upstream-amnezia','amnezia-windows'),@('patched-awg-core','amnezia-go'),@('upstream-switch-sing-box','sing-box'))) {
  $dir = Join-Path $root $item[0]
  $target = Join-Path $notice $item[1]
  New-Item -ItemType Directory -Path $target | Out-Null
  $licenses = @(Get-ChildItem -LiteralPath $dir -File | Where-Object { $_.Name -match '^(LICENSE|COPYING|NOTICE|COPYRIGHT)(\.|$)' })
  if ($licenses.Count -eq 0) { throw "Missing upstream license: $($item[0])" }
  foreach ($lic in $licenses) { Copy-Item $lic.FullName $target }
}
Copy-Item scripts/patch-awg-core.py (Join-Path $notice 'patch-awg-core.py')
# Distribution/license review and corresponding-source availability are
# still required before shipping. This is a restricted CI artifact.
Copy-Item installer/DEVELOPMENT_README.txt (Join-Path $out 'README.txt')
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
(Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant() | Set-Content -LiteralPath ($zip+'.sha256') -Encoding ascii
Write-Output 'Development bundle built; no installer, global kill switch or production VPN qualification claimed.'
