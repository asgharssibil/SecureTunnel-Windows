# Windows CI only. Actual preview setup and uninstall; no tunnel or WFP.
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramFiles 'SecureTunnel Development'
$serviceName = 'SecureTunnelWindows'
if ((Test-Path -LiteralPath $root) -or (Get-Service -Name $serviceName -ErrorAction SilentlyContinue)) { throw 'Existing installation or service' }
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Hosted build required' }
$bootstrap = Join-Path $env:RUNNER_TEMP 'inno7-x64.exe'
$toolRoot = Join-Path $env:RUNNER_TEMP 'STInno7'
Invoke-WebRequest -UseBasicParsing -Uri 'https://github.com/jrsoftware/issrc/releases/download/is-7_1_1/innosetup-7.1.1-x64.exe' -OutFile $bootstrap
if ((Get-FileHash $bootstrap).Hash -ne '8a5a6711c3766a6e5fb74f280ba0e3551e719ce94538d901fdbd1f8f9920b3f0') { throw 'Inno compiler SHA256 mismatch' }
$auth = Get-AuthenticodeSignature $bootstrap
if ($auth.Status -ne 'Valid' -or $auth.SignerCertificate.Subject -notmatch 'Pyrsys B\.V\.') { throw 'Inno publisher check failed' }
$installed = Start-Process $bootstrap -ArgumentList ('/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP- /DIR="'+$toolRoot+'"') -Wait -PassThru
$compiler = Join-Path $toolRoot 'ISCC.exe'
if ($installed.ExitCode -or !(Test-Path -LiteralPath $compiler -PathType Leaf)) { throw 'Compiler installation failed' }
& $compiler '/Qp' 'installer\securetunnel-development.iss'
if ($LASTEXITCODE -ne 0) { throw 'Inno Setup compilation failed' }
$setup = (Resolve-Path .\installer-output\SecureTunnel-Windows-x64-DEVELOPMENT-Setup.exe).Path
$bytes = [IO.File]::ReadAllBytes($setup)
$pe = [BitConverter]::ToInt32($bytes,60)
if ([BitConverter]::ToUInt32($bytes,$pe) -ne 0x4550 -or [BitConverter]::ToUInt16($bytes,$pe+4) -ne 0x8664) { throw 'Expected an AMD64 PE installer' }
$bytes = $null
Write-Output ("PASS AMD64 native installer SHA256 "+(Get-FileHash $setup).Hash+" signature="+(Get-AuthenticodeSignature $setup).Status)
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
