#Requires -RunAsAdministrator
[CmdletBinding()]
param(
 [Parameter(Mandatory)][ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9 ._-]{0,62}$')][string]$VMName,
 [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{32}$')][string]$ProfileId,
 [Parameter(Mandatory)][ValidatePattern('^STVM[a-f0-9]{32}$')][string]$Channel
)
$ErrorActionPreference='Stop'
$root=Split-Path (Split-Path $PSScriptRoot)
$pipe=[IO.Pipes.NamedPipeClientStream]::new('.',$Channel,[IO.Pipes.PipeDirection]::InOut,[IO.Pipes.PipeOptions]::Asynchronous,[Security.Principal.TokenImpersonationLevel]::Identification)
$owner=[guid]::NewGuid().ToString('N')
$dir='C:\Program Files\SecureTunnel Guest'
$shared=[hashtable]::Synchronized(@{
    Name=$VMName;Root=$root;Owner=$owner;Dir=$dir
    Operations=(Join-Path $PSScriptRoot 'Guest-Operations.ps1')
    Archive=(Join-Path ([IO.Path]::GetTempPath()) ($owner+'.zip'))
    RemoteZip=($dir+'\'+$owner+'.zip')
    Error='failed';Dirty=$false;Uploading=$false
})
$gateway=$null;$writer=$null;$space=$null;$cancel=$null
$phase='pipe';$monitor=$false;$retiring=$false;$failed=$false
$clock=[Diagnostics.Stopwatch]::StartNew()
$deadline=0
$gatewayErrors=@{
    10='pipe';11='vault';12='profile';13='bootstrap';14='resolve';15='config';16='random'
    17='listener';18='policy';19='binary';20='engine';21='engine';22='pipe';23='engine'
    24='health';25='timeout';26='busy';27='wfp';28='wfp';29='interface';30='lease'
    31='certificate';32='transport';33='http';34='body';35='exit'
}
function Set-GatewayFailure {
    $script:phase='gateway'
    $shared.Error='engine'
    if($gateway.HasExited -and $gatewayErrors.ContainsKey($gateway.ExitCode)){$shared.Error=$gatewayErrors[$gateway.ExitCode]}
}
function Assert-Live {
    if(!$retiring){
        if($cancel.IsCompleted){$shared.Error='cancelled';throw 'Cancelled'}
        if($gateway -and $gateway.HasExited){Set-GatewayFailure;throw 'Gateway stopped'}
    }
    if($clock.ElapsedMilliseconds -ge $deadline){$shared.Error='timeout';throw 'Stage timeout'}
}
function Start-Stage([string]$Name,[int]$Seconds){
    $script:phase=$Name
    $shared.Error='failed'
    $script:deadline=$clock.ElapsedMilliseconds+1000*$Seconds
    if(!$monitor -and !$retiring){$script:deadline=[math]::Min([long]420000,[long]$deadline)}
    Assert-Live
    if(!$retiring){$writer.WriteLine("STAGE $Name $Seconds")}
}
function New-WorkSpace {
    $script:space=[RunspaceFactory]::CreateRunspace()
    $space.Open()
    $space.SessionStateProxy.SetVariable('shared',$shared)
}
# PowerShell Direct and file copies are synchronous and can get stuck.
# Poll on a separate thread from the runspace. Never close the only
# control channel or wait on Stop() before revoking the relay.
function Invoke-Bounded([scriptblock]$Action) {
    $op=[PowerShell]::Create()
    $op.Runspace=$space
    $null=$op.AddScript('$ErrorActionPreference="Stop";'+$Action.ToString()+[Environment]::NewLine+"'complete'",$false)
    $pending=$null
    try{
        Assert-Live
        $pending=$op.BeginInvoke()
        while(!$pending.AsyncWaitHandle.WaitOne(120)){Assert-Live}
        Assert-Live
        $result=$op.EndInvoke($pending)
        if(!$result.Count -or $result[-1] -ne 'complete'){throw 'Step did not complete'}
    }finally{
        if($pending -and !$pending.IsCompleted){
            $script:abandoned=$op
            $script:space=$null
            $script:abandonedStop=$op.BeginStop($null,$null)
        }else{$op.Dispose()}
    }
}
function Start-Gateway {
    Start-Stage gateway 52
    $p=[Diagnostics.ProcessStartInfo]::new()
    $p.FileName=Join-Path $root 'SecureTunnel.Profiles.exe'
    $p.Arguments="vm-gateway $ProfileId"
    $p.WorkingDirectory=$root
    $p.UseShellExecute=$false;$p.CreateNoWindow=$true
    $p.RedirectStandardInput=$true;$p.RedirectStandardOutput=$true
    $script:gateway=[Diagnostics.Process]::Start($p)
    $ready=$gateway.StandardOutput.ReadLineAsync()
    while(!$ready.IsCompleted){Assert-Live;Start-Sleep -Milliseconds 100}
    if($ready.Result -cnotmatch '^([0-9a-f]{64}) ([0-9.]{7,15})$'){
        $null=$gateway.WaitForExit(500)
        Set-GatewayFailure
        throw 'Endpoint not verified'
    }
    $shared.Key=$Matches[1];$script:ip=$Matches[2]
    Assert-Live
}
function Confirm-Exit {
    $shared.Probe=$null
    if($monitor){
        Start-Stage guest-probe 16
        Invoke-Bounded { Test-GuestExit 1 }
    }else{
        Start-Stage guest-probe 38
        Invoke-Bounded { Test-GuestExit 3 }
    }
    $shared.Error='probe'
    $result=$shared.Probe
    if($result -ceq 'timeout'){$shared.Error='timeout';throw 'Probe timeout'}
    if($result -isnot [string] -or $result -cnotmatch '\A(ok|adapter|route|roots) (ok|skip|timeout|certificate|transport|http|body) (ok|skip|failed|timeout)(?: ([0-9.]{7,15}))?\z'){
        throw 'Invalid probe response'
    }
    $route=$Matches[1];$https=$Matches[2];$dns=$Matches[3];$observed=$Matches[4]
    $writer.WriteLine("RESULT $route $https $dns")
    if($route -ne 'ok'){$shared.Error=$route;throw 'Guest route unavailable'}
    if($https -ne 'ok'){$shared.Error='https-'+$https;throw 'Guest HTTPS failed'}
    if($dns -ne 'ok'){$shared.Error='dns-'+$dns;throw 'Guest DNS failed'}
    if(!$observed -or $observed -cne $ip){$shared.Error='mismatch';throw 'Exit mismatch'}
    Assert-Live
}
function Stop-Relay {
    if(!$gateway){return}
    try{
        if(!$gateway.HasExited){
            try{$gateway.StandardInput.BaseStream.Close()}catch{}
            if(!$gateway.WaitForExit(3000)){$gateway.Kill()}
            if(!$gateway.WaitForExit(2000)){throw 'Gateway retirement unconfirmed'}
        }
    }finally{$gateway.Dispose()}
}
try {
    $pipe.Connect(8000)
    $writer=[IO.StreamWriter]::new($pipe,[Text.UTF8Encoding]::new($false));$writer.AutoFlush=$true
    $reader=[IO.StreamReader]::new($pipe)
    $cancel=$reader.ReadLineAsync()
    $clock.Restart()
    Start-Stage preflight 45
    $gate=[Threading.Mutex]::new($false,'Global\SecureTunnel-GuestConnect-v1')
    try{$owned=$gate.WaitOne(0)}catch [Threading.AbandonedMutexException]{$owned=$true}
    if(!$owned){$shared.Error='busy';throw 'Another guest connection is active'}
    New-WorkSpace
    Invoke-Bounded {
        . $shared.Operations
        $shared.Error='vm'
        $shared.Id=(Get-VM -Name $shared.Name).Id
        $shared.Uplinks=Read-Uplinks
        Test-Guard -Upgrade
    }
    Start-Stage direct 30
    Invoke-Bounded {
        $shared.Error='credentials'
        $credPath=Join-Path $env:LOCALAPPDATA ("SecureTunnelWindows\guest-"+$shared.Id+".dpapi")
        $secure=ConvertTo-SecureString (Get-Content $credPath -Raw).Trim()
        $shared.Cred=[pscredential]::new('agent',$secure)
        $shared.Error='session'
        $session=New-PSSession -VMId $shared.Id -Credential $shared.Cred
        $shared.Error='recovery'
        Clear-GuestRun $session $true
    }
    Start-Stage transfer 120
    Invoke-Bounded {Copy-GuestEngine}
    $writer.WriteLine("FILES "+$shared.Note)
    Start-Gateway
    Start-Stage policy 40
    Invoke-Bounded {Test-Guard}
    Start-Stage tunnel 30
    Invoke-Bounded {Start-GuestTunnel}
    Start-Stage adapter 22
    Invoke-Bounded {Wait-GuestAdapter}
    Confirm-Exit
    Start-Stage final 40
    Invoke-Bounded {Test-Guard;Invoke-Command -Session $session -ScriptBlock {if(!$global:stWorker -or $global:stWorker.HasExited){throw 'Engine ended'}}}
    Assert-Live
    $monitor=$true
    $writer.WriteLine("VERIFIED $ip")
    $n=0
    while(!$cancel.IsCompleted){
        Start-Sleep -Milliseconds 1000
        if($cancel.IsCompleted){break}
        if($gateway.HasExited){Set-GatewayFailure;throw 'Gateway lost'}
        $n++
        if($n%6 -eq 0){
            Start-Stage monitor 25
            Invoke-Bounded {
                Test-Guard
                $shared.Error='engine'
                Invoke-Command -Session $session -ScriptBlock {if(!$global:stWorker -or $global:stWorker.HasExited){throw 'Guest offline'}}
            }
        }
        if($n%18 -eq 0){Confirm-Exit}
        if(!$cancel.IsCompleted -and !$gateway.HasExited){$writer.WriteLine("VERIFIED $ip")}
    }
}catch{
    if(!$cancel -or !$cancel.IsCompleted){
        $failed=$true
        try{if($writer){$writer.WriteLine("OFFLINE $phase "+$shared.Error)}}catch{}
    }
}finally{
    $retiring=$true
    $clean=$true
    try{Stop-Relay}catch{$clean=$false}
    if($abandoned){
        # A remote write that has just been stopped must not race cleanup.
        try{$null=$abandonedStop.AsyncWaitHandle.WaitOne(1500)}catch{}
    }
    $shared.Key=$null
    if($space -or $shared.Dirty -or $shared.Uploading){
        try{
            Start-Stage cleanup 20
            if(!$space){
                New-WorkSpace
                Invoke-Bounded {. $shared.Operations}
            }
            Invoke-Bounded {Remove-GuestChanges}
        }catch{$clean=$false}
    }
    if($space){$null=$space.CloseAsync()}
    if(Test-Path -LiteralPath $shared.Archive){
        try{Remove-Item -LiteralPath $shared.Archive -Force}catch{$clean=$false}
    }
    if($owned){$gate.ReleaseMutex()}
    if($gate){$gate.Dispose()}
    $pipe.Dispose()
}
if(!$clean){exit 2}
if($failed){exit 1}
exit 0
