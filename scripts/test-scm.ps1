# Ephemeral Windows CI only. Never overwrite an existing installed service.
$ErrorActionPreference = 'Stop'
$name = 'SecureTunnelWindows'
if (Get-Service -Name $name -ErrorAction SilentlyContinue) { throw 'Reserved service already exists' }
$exe = (Resolve-Path .\SecureTunnel.Service.exe).Path
$sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$binary = ('"{0}" {1}' -f $exe,$sid)
$created = $false
try {
  New-Service -Name $name -BinaryPathName $binary -DisplayName 'SecureTunnel CI status service' -StartupType Manual | Out-Null
  $created = $true
  Start-Service -Name $name
  $service = Get-Service -Name $name
  $service.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running,[TimeSpan]::FromSeconds(15))
  $pipe = [System.IO.Pipes.NamedPipeClientStream]::new('.','SecureTunnel.Windows.Control.v1',[System.IO.Pipes.PipeDirection]::InOut,[System.IO.Pipes.PipeOptions]::Asynchronous)
  try {
    $pipe.Connect(5000)
    $request = [System.Text.Encoding]::UTF8.GetBytes('{"version":1,"operation":"status"}' + [char]10)
    $pipe.Write($request,0,$request.Length)
    $reader = [System.IO.StreamReader]::new($pipe,[System.Text.Encoding]::UTF8)
    $task = $reader.ReadLineAsync()
    if (!$task.Wait(5000)) { throw 'Service response timeout' }
    $reply = $task.Result | ConvertFrom-Json
    if ($reply.version -ne 1 -or $reply.state -ne 'Disconnected' -or $reply.canConnect -ne $false) { throw 'Unexpected service state' }
    Write-Output 'Actual SCM service startup and local IPC status: PASS'
  } finally { $pipe.Dispose() }
  Stop-Service -Name $name
  (Get-Service -Name $name).WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped,[TimeSpan]::FromSeconds(15))
  Write-Output 'Actual SCM service stop: PASS'
} finally {
  if ($created) {
    Stop-Service -Name $name -ErrorAction SilentlyContinue
    & sc.exe delete $name | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'CI service cleanup failed' }
  }
}
