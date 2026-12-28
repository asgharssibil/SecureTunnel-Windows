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
