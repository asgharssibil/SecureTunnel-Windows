# Ephemeral CI only: actual SCM service + unprivileged helper, no network.
param([switch]$WithSplit)
$ErrorActionPreference = 'Stop'
$name = 'SecureTunnelWindows'
if (Get-Service -Name $name -ErrorAction SilentlyContinue) { throw 'Reserved service already exists' }
$exe = (Resolve-Path .\SecureTunnel.Service.exe).Path
$helper = (Resolve-Path .\SecureTunnel.Profiles.exe).Path
$sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$base = Join-Path $env:RUNNER_TEMP ('st-scm-provision-' + [guid]::NewGuid().ToString('N'))
$root = Join-Path $base 'service'
$userRoot = Join-Path $base 'user'
$policyRoot = Join-Path $base 'split'
New-Item -ItemType Directory -Path $base,$userRoot -ErrorAction Stop | Out-Null
$created = $false
function Invoke-Helper([string]$operation,[string]$inputData = '',[string]$id = '') {
  $info = [System.Diagnostics.ProcessStartInfo]::new($helper)
  $info.UseShellExecute = $false
  $info.CreateNoWindow = $true
  $info.RedirectStandardInput = $true
  $info.RedirectStandardOutput = $true
  $info.RedirectStandardError = $true
  $info.StandardInputEncoding = [System.Text.UTF8Encoding]::new($false)
  $info.Environment['LOCALAPPDATA'] = $userRoot
  $info.ArgumentList.Add($operation)
  if ($id) { $info.ArgumentList.Add($id) }
  $p = [System.Diagnostics.Process]::Start($info)
  try {
    $outTask = $p.StandardOutput.ReadToEndAsync()
    $errTask = $p.StandardError.ReadToEndAsync()
    if ($inputData) { $p.StandardInput.Write($inputData) }
    $p.StandardInput.Close()
    if (!$p.WaitForExit(20000)) { $p.Kill($true); throw 'Profile helper timeout' }
    if ($p.ExitCode -ne 0) { throw 'Profile helper failed' }
    $reply = $outTask.GetAwaiter().GetResult() | ConvertFrom-Json
    $null = $errTask.GetAwaiter().GetResult()
    return $reply
  } finally { $p.Dispose() }
}
function Start-Fixture {
  Start-Service -Name $name
  $s = Get-Service -Name $name
  try { $s.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running,[TimeSpan]::FromSeconds(15)) } finally { $s.Dispose() }
}
function Stop-Fixture {
  Stop-Service -Name $name
  $s = Get-Service -Name $name
  try { $s.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped,[TimeSpan]::FromSeconds(20)) } finally { $s.Dispose() }
}
try {
  & $exe --init-provision-root $root
  if ($LASTEXITCODE -ne 0) { throw 'Protected root initialization failed' }
  $raw = 'trojan://synthetic-ci@192.0.2.10:443?sni=vpn.example.test'
  $r = Invoke-Helper 'import' $raw
  if ($r.error -or $r.added -ne 1) { throw 'Import failed' }
  $id = $r.profiles[0].id
  $binary = ('"{0}" {1} --provision-only "{2}" 192.0.2.53' -f $exe,$sid,$root)
  if ($WithSplit) {
    & $exe --init-provision-root $policyRoot
    if ($LASTEXITCODE -ne 0) { throw 'Split root initialization failed' }
    & $exe --init-split-policy $policyRoot $id BypassSelected $helper
    if ($LASTEXITCODE -ne 0) { throw 'Split policy initialization failed' }
    $binary += (' --split-policy "{0}"' -f $policyRoot)
  }
  New-Service -Name $name -BinaryPathName $binary -DisplayName 'SecureTunnel CI provision-only service' -StartupType Manual | Out-Null
  $created = $true
  Start-Fixture
  $r = Invoke-Helper 'provision' '' $id
  if ($r.error) { throw 'SCM-authenticated provision failed' }
  $file = Join-Path $root ($id + '.dpapi')
  if (!(Test-Path -LiteralPath $file)) { throw 'Service record missing' }
  $before = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
  $r = Invoke-Helper 'provision' '' $id
  if ($r.error -or (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $before) { throw 'Idempotent provision failed' }
  $r = Invoke-Helper 'import' 'trojan://synthetic-ci@vpn.example.test:443'
  if ($r.error -or $r.added -ne 1) { throw 'Hostname import failed' }
  $hostId = @($r.profiles | Where-Object { $_.id -ne $id })[0].id
  $r = Invoke-Helper 'provision' '' $hostId
  if ($r.error -ne 'PROVISION_UNAVAILABLE' -or (Test-Path -LiteralPath (Join-Path $root ($hostId + '.dpapi')))) { throw 'Unguarded hostname was provisioned' }
  Stop-Fixture
  Start-Fixture
  $r = Invoke-Helper 'provision' '' $id
  if ($r.error -or (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $before) { throw 'Restart persistence failed' }
  Stop-Fixture
  Write-Output "Actual SCM provision-only service (split=$WithSplit): PID-verified helper, durable record, idempotency, hostname rejection, restart: PASS"
} finally {
  if ($created) {
    Stop-Service -Name $name -ErrorAction SilentlyContinue
    & sc.exe delete $name | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'CI service cleanup failed' }
  }
  Remove-Item -LiteralPath $base -Recurse -Force
}
