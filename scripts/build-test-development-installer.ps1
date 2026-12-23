# Windows CI only. Actual preview setup and uninstall; no tunnel or WFP.
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramFiles 'SecureTunnel Development'
$serviceName = 'SecureTunnelWindows'
if ((Test-Path -LiteralPath $root) -or (Get-Service -Name $serviceName -ErrorAction SilentlyContinue)) { throw 'Existing installation or service' }
$compiler = Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe'
if (!(Test-Path -LiteralPath $compiler -PathType Leaf)) { throw 'Inno Setup 6 compiler not present on Windows build runner' }
& $compiler '/Qp' 'installer\securetunnel-development.iss'
if ($LASTEXITCODE -ne 0) { throw 'Inno Setup compilation failed' }
$setup = (Resolve-Path .\installer-output\SecureTunnel-Windows-x64-DEVELOPMENT-Setup.exe).Path
$p = Start-Process -FilePath $setup -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/SP-') -PassThru -Wait
if ($p.ExitCode -ne 0) { throw "Preview install failed: $($p.ExitCode)" }
try {
  foreach ($n in @('SecureTunnel.Desktop.exe','SecureTunnel.Service.exe','SecureTunnel.Profiles.exe','manifest.json','unins000.exe','tools\vm-isolation\New-AgentVM.ps1','tools\vm-isolation\Manage-AgentNetwork.ps1')) {
    if (!(Test-Path -LiteralPath (Join-Path $root $n) -PathType Leaf)) { throw "Installed file absent: $n" }
  }
  & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -File ./scripts/test-vm-preview.ps1 -Root $root
  if ($LASTEXITCODE) { throw 'Installed VM helper regression failed' }
  $s = Get-Service -Name $serviceName
  try { $s.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running,[TimeSpan]::FromSeconds(15)) } finally { $s.Dispose() }
  $pipe = [System.IO.Pipes.NamedPipeClientStream]::new('.','SecureTunnel.Windows.Control.v1',[System.IO.Pipes.PipeDirection]::InOut,[System.IO.Pipes.PipeOptions]::Asynchronous,[System.Security.Principal.TokenImpersonationLevel]::Identification)
  try {
    $pipe.Connect(5000)
    $req = [System.Text.Encoding]::UTF8.GetBytes('{"version":1,"operation":"status"}' + [char]10)
    $pipe.Write($req,0,$req.Length)
    $reader = [System.IO.StreamReader]::new($pipe,[System.Text.Encoding]::UTF8)
    $task = $reader.ReadLineAsync()
    if (!$task.Wait(5000)) { throw 'Installed SCM status timeout' }
    $reply = $task.Result | ConvertFrom-Json
    if ($reply.state -ne 'Disconnected' -or $reply.canConnect -ne $false -or $reply.protection -ne 'Not implemented') { throw 'Preview advertised a qualified connection' }
  } finally { $pipe.Dispose() }
  # A second setup must refuse overwrite before modifying the service.
  $before = (Get-FileHash -LiteralPath (Join-Path $root 'SecureTunnel.Service.exe') -Algorithm SHA256).Hash
  $again = Start-Process -FilePath $setup -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/SP-') -PassThru -Wait
  if ($again.ExitCode -eq 0) { throw 'Preview unexpectedly accepted in-place overwrite' }
  if ((Get-FileHash -LiteralPath (Join-Path $root 'SecureTunnel.Service.exe') -Algorithm SHA256).Hash -ne $before) { throw 'Existing service file changed' }
  Write-Output 'Preview EXE installed actual SCM status service and refused overwrite: PASS'
} finally {
  $uninstaller = Join-Path $root 'unins000.exe'
  if (!(Test-Path -LiteralPath $uninstaller)) { throw 'Uninstaller absent' }
  $p = Start-Process -FilePath $uninstaller -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART') -PassThru -Wait
  if ($p.ExitCode -ne 0) { throw "Preview uninstall failed: $($p.ExitCode)" }
}
if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) { throw 'Installed service registration survived uninstall' }
if (Test-Path -LiteralPath (Join-Path $root 'SecureTunnel.Service.exe')) { throw 'Installed executable survived uninstall' }
(Get-FileHash -LiteralPath $setup -Algorithm SHA256).Hash.ToLowerInvariant() | Set-Content -LiteralPath ($setup+'.sha256') -Encoding ascii
Write-Output 'Preview EXE uninstall and checksum: PASS'
./scripts/test-installed-preview.ps1 -Root $root -Setup $setup
