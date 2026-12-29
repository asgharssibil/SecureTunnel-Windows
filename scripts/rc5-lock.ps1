# Only invoked from the WinNAT lab after copying and installing the pinned
# EXE in a disposable Windows 11 guest. Never touch the runner uplink.
if(!$direct -or $role -ne 'Lab' -or !$session -or !$ownedNat){throw 'Expected isolated Windows lab'}
function Get-LockStatus {
    Invoke-Command -Session $session -ScriptBlock {
        $p=[IO.Pipes.NamedPipeClientStream]::new('.','SecureTunnel.Windows.Control.v1',[IO.Pipes.PipeDirection]::InOut,[IO.Pipes.PipeOptions]::Asynchronous,[Security.Principal.TokenImpersonationLevel]::Identification)
        try{
            $p.Connect(6000)
            $data=[Text.Encoding]::UTF8.GetBytes('{"version":1,"operation":"status"}'+[char]10)
            $p.Write($data,0,$data.Length)
            $r=[IO.StreamReader]::new($p)
            $task=$r.ReadLineAsync()
            if(!$task.Wait(6000)){throw 'No service response'}
            $task.Result | ConvertFrom-Json
        }finally{$p.Dispose()}
    }
}
function Set-LockUI([string]$mode) {
    Invoke-Command -Session $session -ArgumentList $mode -ScriptBlock {
        param($mode)
        if((Get-CimInstance Win32_ComputerSystem).Model -ne 'Virtual Machine' -or !(Get-NetIPAddress -AddressFamily IPv4|Where-Object {$_.IPAddress -in '10.243.18.2','10.243.18.3'})){throw 'Wrong target'}
        $path=Join-Path $env:ProgramFiles 'SecureTunnel Development'
        $env:RUNNER_ENVIRONMENT='github-hosted'
        $env:ST_DISPOSABLE_GUEST='1'
        & "$path\GuestWindow.exe" test unused unused $mode
        if($LASTEXITCODE){throw 'Host toggle failed'}
    }
}
function Check-Blocked([string]$phase) {
    $reply=Get-LockStatus
    Write-Output "EVIDENCE $phase state=$($reply.state) hostLock=$($reply.globalGuard) error=$($reply.errorCode)"
    if(!$reply.globalGuard -or $reply.state -ne 'Guarded'){throw 'Expected active block'}
    Observe $phase $false 1
    $u=Invoke-Command -Session $session -ScriptBlock $udpWitness
    if($u -match '^\d{1,3}(\.\d{1,3}){3}$'){throw 'UDP online while blocked'}
    Write-Output "PASS $phase no successful UDP STUN"
}
$first=Get-LockStatus
if($first.globalGuard -or $first.state -ne 'Disconnected'){throw 'Lock not off by default'}
Write-Output 'PASS Windows Kill Switch off by default with public internet available'
if($env:ST_LAB_MODE -notin 'link','boot'){
Set-LockUI LockOn
Check-Blocked 'before first connect'
Invoke-Command -Session $session -ScriptBlock {
    $svc=Get-CimInstance Win32_Service -Filter "Name='SecureTunnelWindows'"
    if(!$svc.ProcessId -or $svc.PathName -notmatch 'SecureTunnel.Service.exe'){throw 'Unexpected service'}
    Stop-Process -Id $svc.ProcessId -Force
    Start-Sleep 3
}
Observe 'service crashed' $false 1
Invoke-Command -Session $session -ScriptBlock {Start-Service SecureTunnelWindows}
Check-Blocked 'service restart'
$oldBoot=Invoke-Command -Session $session -ScriptBlock {(Get-CimInstance Win32_OperatingSystem).LastBootUpTime}
Invoke-Command -Session $session -ScriptBlock {shutdown.exe /r /t 4 /f}
Remove-PSSession $session
$session=$null
Start-Sleep 38
Open-Guest
$boot=Invoke-Command -Session $session -ScriptBlock {
    (Get-Service SecureTunnelWindows).WaitForStatus('Running',[timespan]::FromSeconds(60))
    $global:dir=Join-Path $env:ProgramFiles 'SecureTunnel Development'
    (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
}
if(!$boot -or $boot -le $oldBoot){throw 'Reboot not established'}
Check-Blocked 'Windows 11 restarted'
Set-LockUI LockOff
$off=Get-LockStatus
$normal=Invoke-Command -Session $session -ScriptBlock $probeBlock
if($off.globalGuard -or !$normal.V4 -or $normal.V4 -ne $before.V4){throw 'Unable to restore normal access'}
Write-Output 'PASS Windows lock off with original public IP restored'
Set-LockUI LockOn
Check-Blocked 'lock re-enabled'
}
