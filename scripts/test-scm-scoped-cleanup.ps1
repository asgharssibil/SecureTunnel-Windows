# Ephemeral CI only: scoped service WFP recovery. No global firewall or VPN.
$ErrorActionPreference = 'Stop'
$name = 'SecureTunnelWindows'
if (Get-Service -Name $name -ErrorAction SilentlyContinue) { throw 'Reserved service already exists' }
$bootstrap = (Resolve-Path .\SecureTunnel.Service.exe).Path
$base = Join-Path $env:RUNNER_TEMP ('st-cleanup-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $base | Out-Null
$bin = Join-Path $base 'bin'
$plans = Join-Path $base 'plans'
$journal = Join-Path $base 'journal'
$created = $false
$clean = $false
function Invoke-ServiceExe([string[]]$Arguments,[int]$Expected=0) {
  & $exe @Arguments
  if ($LASTEXITCODE -ne $Expected) { throw "Unexpected administrative command result: $LASTEXITCODE expected $Expected" }
}
try {
  foreach ($root in @($bin,$plans,$journal)) {
    & $bootstrap --init-provision-root $root
    if ($LASTEXITCODE -ne 0) { throw 'Protected root initialization failed' }
  }
  Copy-Item -LiteralPath $bootstrap -Destination $bin
  Copy-Item -LiteralPath (Resolve-Path .\SecureTunnel.Wfp.dll).Path -Destination $bin
  $exe = Join-Path $bin 'SecureTunnel.Service.exe'
  $dll = Join-Path $bin 'SecureTunnel.Wfp.dll'
  $sha = (Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash
  $sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
  # The resolver is never contacted. SCM startup installs block-only scope.
  $binary = ('"{0}" {1} --provision-only "{2}" 192.0.2.53 --scoped-dot "{3}" "{4}" {5} 192.0.2.40:853 resolver.example.test 192.0.2.41' -f $exe,$sid,$plans,$journal,$dll,$sha)
  New-Service -Name $name -BinaryPathName $binary -DisplayName 'SecureTunnel CI scoped recovery' -StartupType Manual | Out-Null
  $created = $true
  Start-Service -Name $name
  $s = Get-Service -Name $name
  try { $s.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running,[TimeSpan]::FromSeconds(20)) } finally { $s.Dispose() }
  $file = Join-Path $journal 'wfp-policy-v2.dpapi'
  if (!(Test-Path -LiteralPath $file)) { throw 'No journal created' }
  $before = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
  $argsList = @('--remove-scoped-policy',$journal,$dll,$sha)
  Invoke-ServiceExe -Arguments $argsList -Expected 2
  Stop-Service -Name $name
  $s = Get-Service -Name $name
  try { $s.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped,[TimeSpan]::FromSeconds(20)) } finally { $s.Dispose() }
  Invoke-ServiceExe -Arguments $argsList -Expected 2
  & sc.exe delete $name | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'Service unregistration failed' }
  $created = $false
  # SCM deletion may complete asynchronously while handles are closed.
  $deadline = [DateTime]::UtcNow.AddSeconds(15)
  do {
    $s = Get-Service -Name $name -ErrorAction SilentlyContinue
    if (!$s) { break }
    $s.Dispose()
    Start-Sleep -Milliseconds 200
  } while ([DateTime]::UtcNow -lt $deadline)
  Invoke-ServiceExe -Arguments $argsList
  Invoke-ServiceExe -Arguments $argsList
  if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $before) { throw 'Journal modified by cleanup' }
  $clean = $true
  Write-Output 'SCM scoped WFP cleanup: running/stopped registration rejected, exact removal and independent absence verified, journal preserved: PASS'
} finally {
  if ($created) {
    Stop-Service -Name $name -ErrorAction SilentlyContinue
    & sc.exe delete $name | Out-Null
  }
  if ($clean) { Remove-Item -LiteralPath $base -Recurse -Force }
  else { Write-Warning 'Recovery fixture retained because cleanup is not confirmed' }
}
