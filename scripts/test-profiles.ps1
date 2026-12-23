# Exercise the same unprivileged helper used by WPF without exposing secrets in args.
$ErrorActionPreference = 'Stop'
$exe = (Resolve-Path .\desktop\bin\Release\net10.0-windows\SecureTunnel.Profiles.exe).Path
$base = Join-Path $env:RUNNER_TEMP ('st-profile-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $base | Out-Null
function Invoke-Helper([string]$operation,[string]$inputData = '',[string]$id = '') {
  $info = [System.Diagnostics.ProcessStartInfo]::new($exe)
  $info.UseShellExecute = $false
  $info.CreateNoWindow = $true
  $info.RedirectStandardInput = $true
  $info.RedirectStandardOutput = $true
  $info.RedirectStandardError = $true
  $info.StandardInputEncoding = [System.Text.UTF8Encoding]::new($false)
  $info.Environment['LOCALAPPDATA'] = $base
  $info.ArgumentList.Add($operation)
  if ($id) { $info.ArgumentList.Add($id) }
  $p = [System.Diagnostics.Process]::Start($info)
  try {
    $outTask = $p.StandardOutput.ReadToEndAsync()
    $errTask = $p.StandardError.ReadToEndAsync()
    if ($inputData) { $p.StandardInput.Write($inputData) }
    $p.StandardInput.Close()
    if (!$p.WaitForExit(15000)) { $p.Kill($true); throw 'Profile helper timeout' }
    if ($p.ExitCode -ne 0) { throw 'Profile helper failed' }
    $reply = $outTask.GetAwaiter().GetResult() | ConvertFrom-Json
    $null = $errTask.GetAwaiter().GetResult()
    if ($reply.error) { throw 'Profile helper rejected operation' }
    return $reply
  } finally { $p.Dispose() }
}
try {
  $raw = 'vless://synthetic-ci@vpn.example.test:443?security=tls'
  $r = Invoke-Helper 'import' $raw
  if ($r.added -ne 1 -or @($r.profiles).Count -ne 1) { throw 'Import failed' }
  $id = $r.profiles[0].id
  $r = Invoke-Helper 'import' $raw
  if ($r.added -ne 0) { throw 'Deduplication failed' }
  $r = Invoke-Helper 'list'
  if ($r.profiles[0].id -ne $id) { throw 'Persistence failed' }
  $r = Invoke-Helper 'delete' '' $id
  if ($r.profiles) { throw 'Delete failed' }
  Write-Output 'Profile helper stdin import, deduplication, persistence and deletion: PASS'
} finally { Remove-Item -LiteralPath $base -Recurse -Force }

if ($env:GITHUB_ACTIONS -eq 'true' -and $env:RUNNER_ENVIRONMENT -eq 'github-hosted') {
  & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -File ./scripts/test-agent-vm.ps1
  if ($LASTEXITCODE -ne 0) { throw 'Hyper-V Agent smoke test failed' }
}
