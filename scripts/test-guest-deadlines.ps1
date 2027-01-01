# In-memory supervisor checks. Never open a VM or start a real engine.
$ErrorActionPreference='Stop'
$root=Join-Path $PSScriptRoot '../tools/vm-isolation'
$src=Get-Content -Raw (Join-Path $root 'Connect-Guest.ps1')
$begin=$src.IndexOf('$gatewayErrors=@{')
$end=$src.IndexOf('try {'+[char]10+'    $pipe.Connect')
if($end -lt 0){$end=$src.IndexOf('try {'+[char]13+[char]10+'    $pipe.Connect')}
if($begin -lt 1 -or $end -lt $begin){throw 'Controller source not found'}
. ([scriptblock]::Create($src.Substring($begin,$end-$begin)))
$shared=[hashtable]::Synchronized(@{Operations=(Join-Path $root 'Guest-Operations.ps1')})
$writer=[IO.StringWriter]::new()
$cancel=[Threading.Tasks.TaskCompletionSource[bool]]::new().Task
$clock=[Diagnostics.Stopwatch]::StartNew()
$monitor=$false;$retiring=$false;$gateway=$null
Start-Stage preflight 10
New-WorkSpace
Invoke-Bounded {. $shared.Operations; $fromSession=42}
Invoke-Bounded {
    if($fromSession -ne 42 -or !(Get-Command Copy-GuestEngine -ErrorAction Stop)){throw 'Lost persistent runspace'}
    $shared.Note='test'
}
if($shared.Note -ne 'test'){throw 'Runspace did not persist'}
$got=$false
try{Invoke-Bounded {throw 'Expected error'}}catch{$got=$true}
if(!$got){throw 'Exception was not observed'}
Write-Output 'PASS persistent runspace, shared state and exception propagation'
# Test a stalled operation rather than waiting for its own timeout.
Start-Stage direct 1
$timer=[Diagnostics.Stopwatch]::StartNew()
$got=$false
try{Invoke-Bounded {Start-Sleep -Seconds 30}}catch{$got=$true}
if(!$got -or $shared.Error -ne 'timeout' -or $timer.Elapsed.TotalSeconds -gt 4 -or $space){throw 'No hard stop'}
Write-Output 'PASS stalled operation interrupted by deadline'
New-WorkSpace
Start-Stage transfer 20
$cancel=[Threading.Tasks.Task]::FromResult($true)
$got=$false
try{Invoke-Bounded {$shared.Note='unsafe'}}catch{$got=$true}
if(!$got -or $shared.Error -ne 'cancelled' -or $shared.Note -eq 'unsafe'){throw 'Cancellation did not gate transfer'}
$cancel=[Threading.Tasks.TaskCompletionSource[bool]]::new().Task
$ip='192.0.2.1'
Invoke-Bounded {function Test-GuestExit { $shared.Probe=$shared.Sample }}
foreach($case in @('ok ok failed','route skip skip','ok timeout ok','ok ok ok 192.0.2.2','guest-private-data')){
    $shared.Sample=$case
    $got=$false
    try{Confirm-Exit}catch{$got=$true}
    if(!$got){throw 'False verification'}
}
$shared.Sample='ok ok ok 192.0.2.1'
Confirm-Exit
if($writer.ToString() -match '192\.0|guest-private-data'){throw 'Unsanitized diagnostic'}
$space.Dispose()
Write-Output 'PASS cancellation, independent DNS, route, HTTPS, mismatch, invalid data and redaction'

# Reproduce the cleanup race when Hyper-V pauses our disposable guest.
# No VM commands in this scope can access a real machine.
& {
    . (Join-Path $root 'Guest-Operations.ps1')
    $shared=[hashtable]::Synchronized(@{Dirty=$true;Uploading=$true;Id=[guid]::NewGuid()})
    $session=[pscustomobject]@{State='Opened';Availability='Available';Old=$true}
    $counts=@{State=0;Open=0;Clear=0;Close=0}
    function Get-VM($Id) {
        $counts.State++
        if($counts.State -eq 1){return @{State='Paused'}}
        return @{State='Running'}
    }
    function New-PSSession($VMId,$Credential) {
        $counts.Open++
        return [pscustomobject]@{State='Opened';Availability='Available';Old=$false}
    }
    function Remove-PSSession($InputObject,$ErrorAction) {$counts.Close++}
    function Clear-GuestRun($Connection,$Recover) {
        $counts.Clear++
        if($Connection.Old -or $Recover -or $counts.Clear -eq 1){throw 'Stale session'}
    }
    Remove-GuestChanges
    if($shared.Dirty -or $shared.Uploading -or $counts.Open -ne 2 -or $counts.Clear -ne 2 -or $counts.Close -ne 3){throw 'Guest cleanup retry failed'}
    Write-Output 'PASS cleanup after paused guest and lost PowerShell Direct session'
}

# Keep the WPF aggregate, stage limits and helper on the same budget.
$sum=0
foreach($name in 'preflight','direct','transfer','gateway','policy','tunnel','adapter','guest-probe','final'){
    $limits=[regex]::Matches($src,"Start-Stage $name ([0-9]+)")
    if(!$limits.Count){throw 'Missing startup budget'}
    $sum+=($limits|ForEach-Object {[int]$_.Groups[1].Value}|Measure-Object -Maximum).Maximum
}
$ui=Get-Content -Raw (Join-Path $PSScriptRoot '../desktop/Guest.cs')
if($sum -gt 420 -or !$src.Contains('[long]420000') -or !$src.Contains('Start-Stage gateway 52') -or
   !$ui.Contains('clock.Elapsed+TimeSpan.FromSeconds(425)') -or !$ui.Contains('TimeSpan.FromSeconds(budget+5)')){
    throw 'Inconsistent connection deadlines'
}
Write-Output 'PASS all connection stages fit the UI and helper deadlines'

# Simulate delayed pipe completion in the disposable Windows CI job only.
if($env:RUNNER_ENVIRONMENT -eq 'github-hosted' -and $env:RUNNER_OS -eq 'Windows'){
    & (Join-Path $PSScriptRoot 'test-guest-probe-streams.ps1')
}
