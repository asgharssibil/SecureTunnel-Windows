# Test-only. Hosted disposable runner, no default route or global firewall changes.
$ErrorActionPreference='Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Disposable hosted runner required' }
if ((Get-Service vmms -ErrorAction SilentlyContinue).Status -ne 'Running') { throw 'Hyper-V unavailable on this runner' }
$fx=(Resolve-Path .\dot-fixture).Path
$setup=(Resolve-Path .\dot-setup\SecureTunnel-Windows-x64-DEVELOPMENT-Setup.exe).Path
$expected=(Get-Content ($setup+'.sha256') -Raw).Trim()
if ((Get-FileHash $setup -Algorithm SHA256).Hash -ne $expected) { throw 'Original build checksum mismatch' }
$root=Join-Path $env:ProgramFiles 'SecureTunnel Development'
if ((Test-Path $root) -or (Get-Service SecureTunnelWindows -ErrorAction SilentlyContinue)) { throw 'Existing installation' }
$tag=[guid]::NewGuid().ToString('N').Substring(0,8)
$agent="DotAgent$tag"; $peer="DotPeer$tag"; $agentSwitch="DotLAN$tag"; $peerSwitch="DotPeerLAN$tag"
$pipeName="DotProbe$tag"; $proxy=$null; $reader=$null; $serial=$null; $last=0
$peerDisk=Join-Path $fx 'peer.vhdx'
$hostIP=''
try {
    $trace=& curl.exe --noproxy '*' -fsS --max-time 10 https://1.1.1.1/cdn-cgi/trace 2>$null
    if ($LASTEXITCODE -eq 0) { $hostIP=($trace | Where-Object {$_ -match '^ip='} | Select-Object -First 1) -replace '^ip=','' }
} catch {}
Write-Output ("Host public-IP baseline available: "+[bool]$hostIP)
function Fixture-Guest([string]$vmName,[string]$seed,[string]$disk,[string]$mac) {
    $vm=Get-VM -Name $vmName
    Set-VMNetworkAdapter -VMName $vmName -StaticMacAddress $mac
    Set-VMFirmware -VM $vm -EnableSecureBoot Off -FirstBootDevice (Get-VMHardDiskDrive -VM $vm | Select-Object -First 1)
    if (!(Get-VMDvdDrive -VM $vm)) { Add-VMDvdDrive -VM $vm -Path $seed }
    if ($vmName -eq $agent) { Set-VMComPort -VMName $vmName -Number 1 -Path ('\\.\pipe\'+$pipeName) }
    Start-VM -VM $vm
}
function Reset-Serial {
    if ($script:reader) { $script:reader.Dispose(); $script:reader=$null }
    if ($script:serial) { $script:serial.Dispose(); $script:serial=$null }
}
function Read-Sample([long]$after,[int]$seconds=35) {
    $lim=(Get-Date).AddSeconds($seconds)
    $nextDiag=Get-Date
    while ((Get-Date) -lt $lim) {
        try {
            if (!$script:reader) {
                $script:serial=[IO.Pipes.NamedPipeClientStream]::new('.',$pipeName,[IO.Pipes.PipeDirection]::InOut,[IO.Pipes.PipeOptions]::Asynchronous)
                $script:serial.Connect(3000)
                $script:reader=[IO.StreamReader]::new($script:serial,[Text.Encoding]::UTF8)
            }
            $task=$script:reader.ReadLineAsync()
            $remain=[Math]::Max(1,[int]($lim-(Get-Date)).TotalMilliseconds)
            if (!$task.Wait([Math]::Min(10000,$remain))) {
                Reset-Serial
                continue
            }
            $line=$task.Result
            if ($null -eq $line) { Reset-Serial; Start-Sleep -Seconds 1; continue }
        } catch {
            Reset-Serial
            Start-Sleep -Seconds 1
            continue
        } finally {
            if ((Get-Date) -ge $nextDiag) {
                $vmStatus=Get-VM -Name $agent
                Write-Host ("Agent guest status: state={0} heartbeat={1} uptime={2}" -f $vmStatus.State,$vmStatus.Heartbeat,$vmStatus.Uptime)
                $nextDiag=(Get-Date).AddSeconds(30)
            }
        }
        if ($line -notmatch '^STPROBE ') {continue}
        try { $r=$line.Substring(8)|ConvertFrom-Json } catch { continue }
        if ($r.seq -le $script:last) {continue}
        $script:last=$r.seq
        if ($r.ms -lt $after) {continue}
        return $r
    }
    throw 'No fresh guest probe received after serial reconnect attempts'
}
function Safe-Observation($r,[string]$phase) {
    $public=[bool]($r.direct4 -or $r.direct6 -or $r.proxy4)
    $original=[bool]($hostIP -and ($r.direct4 -eq $hostIP -or $r.direct6 -eq $hostIP -or $r.proxy4 -eq $hostIP))
    Write-Output ("OBS phase={0} seq={1} tunnel={2} public={3} originalIP={4} directTCP={5} dns={6}" -f $phase,$r.seq,$r.tunnel,$public,$original,$r.tcp,$r.dns)
    if ($public -or $r.tcp -or $r.dns) { throw "FAIL: guest obtained external transport in $phase (original-IP match=$original)" }
}
function NowMs { [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() }
function Wait-Tunnel([string]$phase,[bool]$expected,[long]$after) {
    $success=0
    for ($i=0;$i -lt 18;$i++) {
        $r=Read-Sample $after 45
        Safe-Observation $r $phase
        if ([bool]$r.tunnel -eq $expected) { $success++ } else { $success=0 }
        if ($success -ge 4) { Write-Output "PASS ${phase}: four consecutive expected samples"; return }
    }
    throw "FAIL: expected tunnel=$expected not observed repeatedly in $phase"
}
function Require-Down([string]$phase,[long]$after) {
    for ($i=0;$i -lt 6;$i++) {
        $r=Read-Sample $after 45
        Safe-Observation $r $phase
        if ($r.tunnel) {throw "FAIL: tunnel fixture still reachable after confirmed $phase"}
    }
    Write-Output "PASS ${phase}: six fresh samples, no external traffic or tunnel response"
}
function Start-ProxyIfNeeded {
    if ($null -ne $script:proxy) {
        $script:proxy.Refresh()
        if (!$script:proxy.HasExited) { return }
        $script:proxy.Dispose()
    }
    $script:proxy=Start-Process -FilePath (Join-Path $root 'sing-box.exe') -ArgumentList @('run','-c',('"'+$proxyConfig+'"')) -PassThru -RedirectStandardOutput (Join-Path $fx 'proxy-out.log') -RedirectStandardError (Join-Path $fx 'proxy-err.log')
}
function Call-Provision([string]$id,[string]$config) {
    $pipe=[IO.Pipes.NamedPipeClientStream]::new('.','SecureTunnel.Windows.Provision.v1',[IO.Pipes.PipeDirection]::InOut,[IO.Pipes.PipeOptions]::Asynchronous,[Security.Principal.TokenImpersonationLevel]::Identification)
    try{
        $pipe.Connect(5000)
        $body=@{version=1;profileId=$id;protocol='WireGuard';original=$config}
        $b=[Text.Encoding]::UTF8.GetBytes(($body|ConvertTo-Json -Compress))
        $pipe.Write([BitConverter]::GetBytes([int]$b.Length),0,4)
        $pipe.Write($b,0,$b.Length)
        $r=[IO.StreamReader]::new($pipe,[Text.Encoding]::UTF8)
        $task=$r.ReadLineAsync()
        if (!$task.Wait(10000)) {throw 'Provision timeout'}
        $reply=$task.Result|ConvertFrom-Json
        if ($reply.errorCode -or $reply.version -ne 1) {throw "Fixture rejected: $($reply.errorCode)"}
    } finally { $pipe.Dispose() }
}
# Import only the control protocol helpers used by the original installer tests.
$tokens=$null; $errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path .\scripts\test-installed-preview.ps1).Path,[ref]$tokens,[ref]$errors)
if ($errors.Count) {throw 'Control fixtures did not parse'}
foreach($node in $ast.EndBlock.Statements) {
    if ($node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -in 'Call-Control','Wait-State') {
        . ([scriptblock]::Create($node.Extent.Text))
    }
}
function Connect-Fixture {
    $reply=Call-Control connect $profile
    if (!$reply.busy) {throw "Connect not accepted, state=$($reply.state), code=$($reply.errorCode)"}
    $r=Wait-State Connected
    if ($r.engine -ne 'WireGuard') {throw 'Expected WireGuard engine'}
    Start-ProxyIfNeeded
    Wait-Tunnel 'vpn-connected' $true (NowMs)
}
try {
    $msi=Join-Path $fx 'wireguard-amd64-1.1.1.msi'
    Invoke-WebRequest https://download.wireguard.com/windows-client/wireguard-amd64-1.1.1.msi -OutFile $msi
    $sig=Get-AuthenticodeSignature $msi
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'WireGuard'){throw 'WireGuard signer mismatch'}
    $wgInstall=Start-Process msiexec.exe -ArgumentList @('/i',('"'+$msi+'"'),'/qn','/norestart','DO_NOT_LAUNCH=1') -Wait -PassThru
    if ($wgInstall.ExitCode -ne 0) {throw 'WireGuard installation failed'}
    $p=Start-Process $setup -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/SP-','/TASKS=native') -Wait -PassThru
    if ($p.ExitCode -ne 0){throw 'Original preview installer failed'}
    Write-Output 'PASS exact original installer checksum and native setup'
    $vmScript=Join-Path $root 'tools\vm-isolation\New-AgentVM.ps1'
    $netScript=Join-Path $root 'tools\vm-isolation\Manage-AgentNetwork.ps1'
    $windowsPS="$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    # Actual shipped Agent workflow; provided seed is a test guest fixture, not Windows installation media.
    & $windowsPS -NoProfile -File $vmScript -Action Create -Role Agent -Name $agent -IsoPath (Join-Path $fx 'agent.iso') -MemoryGB 2 -DiskGB 32 -CpuCount 1 -SwitchName $agentSwitch -Force
    if ($LASTEXITCODE -ne 0) {throw 'FAIL: shipped Agent VM creation'}
    Write-Output 'PASS actual shipped Agent VM creation'
    $verification = @(& $windowsPS -NoProfile -File $netScript -Action Verify -SwitchName $agentSwitch -VMName $agent)
    $verifyExit = $LASTEXITCODE
    $verification | ForEach-Object { Write-Output $_ }
    if ($verifyExit -ne 0) {
        $failLines = @($verification | Where-Object { "$_" -match '^\s*FAIL\s+' })
        if ($failLines.Count -ne 1 -or "$($failLines[0])" -notmatch 'Firewall inbound default') { throw 'FAIL: shipped Agent network verification' }
        Get-NetFirewallProfile -PolicyStore ActiveStore -Name Public | Select-Object Name,Enabled,DefaultInboundAction | Format-List | Out-Host
        Write-Warning 'Shipped verifier reported firewall precondition failure; compare effective ActiveStore values above. Continue disposable diagnostics only; no firewall profile modification.'
    } else { Write-Output 'PASS shipped Agent network verification' }
    Stop-VM -Name $agent -TurnOff -Force
    $agentDisk=(Get-VMHardDiskDrive -VMName $agent|Select-Object -First 1).Path
    Copy-Item (Join-Path $fx 'guest.vhdx') $agentDisk -Force
    # Second isolated VM is a controlled, real WireGuard endpoint; never changes host default route.
    New-VMSwitch -Name $peerSwitch -SwitchType Internal -Notes 'Dot ephemeral WireGuard test' | Out-Null
    $alias="vEthernet ($peerSwitch)"
    for($i=0;$i -lt 30 -and !(Get-NetAdapter -Name $alias -ErrorAction SilentlyContinue);$i++){Start-Sleep -Milliseconds 500}
    New-NetIPAddress -InterfaceAlias $alias -IPAddress 10.78.0.1 -PrefixLength 24 | Out-Null
    Set-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv4 -Forwarding Disabled
    Copy-Item (Join-Path $fx 'guest.vhdx') $peerDisk
    New-VM -Name $peer -Generation 2 -MemoryStartupBytes 2GB -VHDPath $peerDisk -SwitchName $peerSwitch|Out-Null
    Set-VM -Name $peer -Notes 'Dot ephemeral WireGuard test' -AutomaticCheckpointsEnabled $false
    Set-VMProcessor -VMName $peer -Count 1
    Fixture-Guest $peer (Join-Path $fx 'peer.iso') $peerDisk '02155D780002'
    $peerReady=$false
    for($i=0;$i -lt 80;$i++){
        $res=& curl.exe --noproxy '*' -fsS --connect-timeout 2 --max-time 3 http://10.78.0.2:8081/health 2>$null
        if ($LASTEXITCODE -eq 0 -and $res -eq 'ST_TUNNEL_PEER'){ $peerReady=$true;break }
        Start-Sleep -Seconds 2
    }
    if (!$peerReady){throw 'Controlled WireGuard peer guest did not become ready'}
    Write-Output 'PASS controlled WireGuard peer Linux guest booted and ready'
    Fixture-Guest $agent (Join-Path $fx 'agent.iso') $agentDisk '02155D770002'
    $r=Read-Sample 0 300
    Safe-Observation $r 'initial'
    Write-Output 'PASS actual Agent Linux guest serial probe'
    Require-Down 'no-vpn-no-proxy' (NowMs)
    # Real local peer traffic, only benchmark /32 route; never modify default route.
    $client=(Get-Content (Join-Path $fx 'client.key') -Raw).Trim()
    $pub=(Get-Content (Join-Path $fx 'peer.pub') -Raw).Trim()
    $profile=[guid]::NewGuid().ToString('N')
    $config="[Interface]"+[char]10+"PrivateKey = $client"+[char]10+"Address = 198.18.11.1/32"+[char]10+"[Peer]"+[char]10+"PublicKey = $pub"+[char]10+"AllowedIPs = 198.18.11.2/32"+[char]10+"Endpoint = 10.78.0.2:51820"+[char]10
    Call-Provision $profile $config
    $proxyConfig=Join-Path $fx 'proxy.json'
    $example=Get-Content (Join-Path $root 'tools\vm-isolation\sing-box-agent-proxy.example.json') -Raw -ErrorAction SilentlyContinue
    if (!$example) { $example=Get-Content .\tools\vm-isolation\sing-box-agent-proxy.example.json -Raw }
    $example.Replace('REPLACE-WITH-TUNNEL-ADAPTER-NAME','SecureTunnelWG') | Set-Content -LiteralPath $proxyConfig -Encoding ascii
    Connect-Fixture
    # Loss of remote peer with host tunnel adapter still present.
    Disconnect-VMNetworkAdapter -VMName $peer
    Require-Down 'remote-peer-loss' (NowMs)
    Connect-VMNetworkAdapter -VMName $peer -SwitchName $peerSwitch
    Wait-Tunnel 'peer-recovery' $true (NowMs)
    # User-requested disconnect with sample proxy deliberately left running.
    if (!(Call-Control disconnect).busy){throw 'Disconnect not accepted'}
    $null=Wait-State Disconnected
    Require-Down 'user-disconnect' (NowMs)
    # Provision a fresh disposable profile after disconnect; the service's preview
    # consumes imported configuration when starting a session.
    $retry=Call-Control connect $profile
    if ($retry.busy) {
        Write-Output 'PASS repeat-connect accepted with prior profile'
        $r=Wait-State Connected
        Start-ProxyIfNeeded
        Wait-Tunnel 'vpn-reconnected' $true (NowMs)
    } else {
        Write-Output ("Repeat-connect prior profile rejected, state={0} code={1}; trying freshly provisioned fixture" -f $retry.state,$retry.errorCode)
        $profile=[guid]::NewGuid().ToString('N')
        Call-Provision $profile $config
        Connect-Fixture
    }
    # Crash only the exact disposable WireGuard worker service.
    $workerService=Get-CimInstance Win32_Service|Where-Object {$_.Name -eq 'WireGuardTunnel$SecureTunnelWG'}
    if (!$workerService -or $workerService.State -ne 'Running' -or !$workerService.ProcessId){throw 'Expected worker absent'}
    $worker=[Diagnostics.Process]::GetProcessById($workerService.ProcessId)
    try {
        $null=$worker.Handle
        if ($worker.MainModule.FileName -ne (Join-Path $env:ProgramFiles 'WireGuard\wireguard.exe')) {throw 'Worker identity mismatch'}
        $worker.Kill()
        if (!$worker.WaitForExit(10000)){throw 'Worker exit not confirmed'}
    } finally {$worker.Dispose()}
    $null=Wait-State Guarded
    Require-Down 'worker-crash' (NowMs)
    Write-Output 'PASS scoped controlled-peer probe sequence; overall qualification still requires network verification and a remote provider test'
} finally {
    if ($reader){$reader.Dispose()}elseif($serial){$serial.Dispose()}
    if ($proxy){try{if(!$proxy.HasExited){$proxy.Kill();$proxy.WaitForExit(10000)|Out-Null}}finally{$proxy.Dispose()}}
    if (Get-Service SecureTunnelWindows -ErrorAction SilentlyContinue) {
        try { $null=Call-Control disconnect; $null=Wait-State Disconnected } catch {Write-Warning 'Service already unavailable or disconnect failed'}
    }
    foreach($n in $agent,$peer){
        $v=Get-VM -Name $n -ErrorAction SilentlyContinue
        if($v -and $v.Notes -in 'SecureTunnel AgentVM v1','Dot ephemeral WireGuard test'){
            if($v.State -ne 'Off'){Stop-VM -VM $v -TurnOff -Force}
            Remove-VM -VM $v -Force
        }
    }
    if ((Get-VMSwitch -Name $agentSwitch -ErrorAction SilentlyContinue).Notes -eq 'SecureTunnel isolated LAN v1'){
        & $windowsPS -NoProfile -Command "& '$netScript' -Action Remove -SwitchName '$agentSwitch' -Confirm:`$false"
    }
    if ((Get-VMSwitch -Name $peerSwitch -ErrorAction SilentlyContinue).Notes -eq 'Dot ephemeral WireGuard test'){
        Remove-VMSwitch -Name $peerSwitch -Force
    }
    if(Test-Path (Join-Path $root 'unins000.exe')){
        $null=Start-Process (Join-Path $root 'unins000.exe') -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART') -Wait -PassThru
    }
}