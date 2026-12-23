# Runs only on the disposable Windows build machine. Uses benchmark /32
# routes. No default route, DNS server, persistent keepalive or public peer.
param([string]$Root,[string]$Setup)
$ErrorActionPreference='Stop'
function Call-Control([string]$Op,[string]$Id=''){
    $pipe=[IO.Pipes.NamedPipeClientStream]::new('.','SecureTunnel.Windows.Control.v1',[IO.Pipes.PipeDirection]::InOut,[IO.Pipes.PipeOptions]::Asynchronous,[Security.Principal.TokenImpersonationLevel]::Identification)
    try{
        $pipe.Connect(5000)
        $body=@{version=1;operation=$Op}
        if ($Id) { $body.profileId=$Id }
        $bytes=[Text.Encoding]::UTF8.GetBytes(($body|ConvertTo-Json -Compress)+[char]10)
        $pipe.Write($bytes,0,$bytes.Length)
        $reader=[IO.StreamReader]::new($pipe,[Text.Encoding]::UTF8)
        $job=$reader.ReadLineAsync()
        if (!$job.Wait(5000)) {throw 'Control timeout'}
        return ($job.Result|ConvertFrom-Json)
    }finally{$pipe.Dispose()}
}
function Wait-State([string]$State){
    $limit=(Get-Date).AddSeconds(65)
    do{
        Start-Sleep -Milliseconds 400
        $result=Call-Control status
        if (!$result.busy -and $result.state -eq $State) {return $result}
        if (!$result.busy -and $result.errorCode) {throw "Transition to $State failed, $($result.state) $($result.errorCode)"}
    }while ((Get-Date) -lt $limit)
    throw "Timeout waiting for $State, last state $($result.state) $($result.errorCode)"
}
function Add-Fixture([string]$Protocol,[string]$Id,[string]$Suffix){
    $extra=if ($Protocol -eq 'AmneziaWG') {"Jc = 3`nJmin = 50`nJmax = 100`n"}else{''}
    $a=[Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
    $b=[Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
    $config="[Interface]`nPrivateKey = $a`nAddress = 198.18.$Suffix.1/32`n${extra}[Peer]`nPublicKey = $b`nAllowedIPs = 198.18.$Suffix.2/32`nEndpoint = 192.0.2.1:51820`n"
    $pipe=[IO.Pipes.NamedPipeClientStream]::new('.','SecureTunnel.Windows.Provision.v1',[IO.Pipes.PipeDirection]::InOut,[IO.Pipes.PipeOptions]::Asynchronous,[Security.Principal.TokenImpersonationLevel]::Identification)
    try{
        $pipe.Connect(5000)
        $body=@{version=1;profileId=$Id;protocol=$Protocol;original=$config}
        $bytes=[Text.Encoding]::UTF8.GetBytes(($body|ConvertTo-Json -Compress))
        $pipe.Write([BitConverter]::GetBytes([int]$bytes.Length),0,4)
        $pipe.Write($bytes,0,$bytes.Length)
        $reader=[IO.StreamReader]::new($pipe,[Text.Encoding]::UTF8)
        $job=$reader.ReadLineAsync()
        if (!$job.Wait(10000)) {throw 'Provision timeout'}
        $reply=$job.Result|ConvertFrom-Json
        if ($reply.errorCode -or $reply.version -ne 1) {throw "Fixture rejected $Protocol $($reply.errorCode)"}
    }finally{$pipe.Dispose()}
}
$log=Join-Path $env:TEMP 'st-native-install.log'
$p=Start-Process $Setup -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/SP-','/TASKS=native',('/LOG="'+$log+'"')) -Wait -PassThru
if ($p.ExitCode -ne 0) {
    Get-Content $log -Tail 25
    throw "Native preview setup failed $($p.ExitCode)"
}
try{
    $r=Call-Control status
    if (!$r.routePreview -or $r.canConnect -or $r.state -ne 'Disconnected' -or $r.protection -ne 'Unverified') {throw 'Unexpected installed capabilities'}
    Write-Output 'PASS optional native SCM preview installed, no global protection advertised'
    $id=[guid]::NewGuid().ToString('N')
    if ((Call-Control connect $id).errorCode -ne 'PROFILE_UNAVAILABLE') {throw 'Unknown profile accepted'}
    Add-Fixture 'WireGuard' $id '1'
    if (!(Call-Control connect $id).busy) {throw 'Connect was not accepted'}
    $r=Wait-State Connected
    if ($r.engine -ne 'WireGuard') {throw 'WireGuard worker missing'}
    Write-Output 'PASS installed WireGuard benchmark route'
    $id=[guid]::NewGuid().ToString('N')
    Add-Fixture 'AmneziaWG' $id '2'
    if (!(Call-Control switch $id).busy) {throw 'Switch was not accepted'}
    $r=Wait-State Connected
    if ($r.engine -ne 'AmneziaWG') {throw 'AWG worker missing'}
    Write-Output 'PASS installed switch to AmneziaWG benchmark route'
    # Stop-Service can re-open an SCM record after the monitor deleted
    # it. Inject an actual worker crash with an already verified handle.
    if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Worker-loss fixture requires a disposable hosted runner' }
    $workerService=Get-CimInstance Win32_Service -Filter "Name='SecureTunnelAWG'"
    if (!$workerService -or $workerService.State -ne 'Running' -or !$workerService.ProcessId) { throw 'Live AWG worker required' }
    $worker=[Diagnostics.Process]::GetProcessById($workerService.ProcessId)
    try{
        $null=$worker.Handle
        if ($worker.MainModule.FileName -ne (Join-Path $Root 'SecureTunnel.AWG.exe')) { throw 'Worker image mismatch' }
        $worker.Kill()
        if (!$worker.WaitForExit(10000)) { throw 'Worker exit not confirmed' }
    }finally{ $worker.Dispose() }
    $r=Wait-State Guarded
    if ($r.errorCode -notin 'ENGINE_LOST','DATA_PATH_LOST','GUARD_POLICY_LOST') {throw "Unexplained transition $($r.errorCode)"}
    for ($i=0; $i -lt 20 -and (Get-Service -Name SecureTunnelAWG -ErrorAction SilentlyContinue); $i++) {Start-Sleep -Milliseconds 250}
    if (Get-Service -Name SecureTunnelAWG -ErrorAction SilentlyContinue) {throw 'Failed worker service was not retired'}
    Write-Output "PASS stopped AWG worker, SCM service entered executable-scoped guard ($($r.errorCode))"
    if (!(Call-Control disconnect).busy) {throw 'Disconnect was not accepted'}
    $null=Wait-State Disconnected
    if (@(Get-ChildItem (Join-Path $Root WorkerSessions) -Force).Count) {throw 'Staging not empty'}
    Write-Output 'PASS manual release, worker staging empty'
    $app=Start-Process -FilePath (Join-Path $Root 'SecureTunnel.Desktop.exe') -PassThru
    try {
        $limit=(Get-Date).AddSeconds(40)
        do {
            Start-Sleep -Milliseconds 500
            $app.Refresh()
            if ($app.HasExited) { throw "Desktop exited during startup ($($app.ExitCode))" }
            # A zero IntPtr is still a non-null object in PowerShell. A
            # transient splash window may also appear before MainWindow.
            $hwnd=$app.MainWindowHandle.ToInt64()
            $ready=$hwnd -ne 0 -and $app.MainWindowTitle -like 'SecureTunnel*' -and $app.Responding
        } while (!$ready -and (Get-Date) -lt $limit)
        if (!$ready) { throw "Desktop readiness timeout, handle $hwnd, title '$($app.MainWindowTitle)', responding $($app.Responding)" }
        Write-Output "PASS installed desktop window opened and responded ($($app.MainWindowTitle))"
        if (!$app.CloseMainWindow() -or !$app.WaitForExit(15000) -or $app.ExitCode -ne 0) { throw 'Desktop did not close normally' }
    } finally { if (!$app.HasExited) { $app.Kill() }; $app.Dispose() }

}finally{
    $p=Start-Process (Join-Path $Root 'unins000.exe') -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART') -Wait -PassThru
    if ($p.ExitCode -ne 0) {throw 'Native uninstall failed'}
}
for ($retry=0; $retry -lt 20 -and (Test-Path -LiteralPath $Root); $retry++) {Start-Sleep -Milliseconds 250}
if ((Get-Service SecureTunnelWindows -ErrorAction SilentlyContinue) -or (Test-Path $Root)) {throw 'Native preview files or service left behind'}
Write-Output 'PASS native preview uninstall and removal of exact scoped policy'
