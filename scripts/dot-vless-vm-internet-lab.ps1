param([ValidateSet('Key','Test','Cleanup')][string]$Phase='Test')
$ErrorActionPreference='Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Disposable hosted runner required' }
$kd=Join-Path $env:RUNNER_TEMP "dot-vless-$env:GITHUB_RUN_ID-$env:GITHUB_RUN_ATTEMPT"
$priv=Join-Path $kd 'private.xml'
$pub=Join-Path $kd 'public.pem'
if ($Phase -eq 'Key') {
    New-Item -ItemType Directory -Path $kd | Out-Null
    $rsa=[Security.Cryptography.RSA]::Create();$rsa.KeySize=4096
    try {
        [IO.File]::WriteAllText($priv,$rsa.ToXmlString($true))
        [IO.File]::WriteAllText($pub,$rsa.ExportSubjectPublicKeyInfoPem())
    } finally {$rsa.Dispose()}
    Write-Output 'PASS ephemeral public key generated; private key retained only in temporary runner'
    exit 0
}
if ($Phase -eq 'Cleanup') {
    if (Test-Path -LiteralPath $kd) {Remove-Item -LiteralPath $kd -Recurse -Force}
    Write-Output 'PASS runner temporary key directory removed'
    exit 0
}
function Receive-Config {
    $token=$env:DOT_READ_TOKEN
    Remove-Item Env:DOT_READ_TOKEN -ErrorAction SilentlyContinue
    if (!$token) {throw 'Read token missing'}
    $url="https://api.github.com/repos/$env:GITHUB_REPOSITORY/contents/scripts/dot-vless-envelope-$env:GITHUB_RUN_ID-$env:GITHUB_RUN_ATTEMPT.txt?ref=dot%2Fvless-internet-lab-20261224"
    $payload=$null
    $lim=(Get-Date).AddMinutes(16)
    Write-Host 'Waiting for one-time encrypted envelope; no credential is printed'
    try {
        do {
            try {
                $item=Invoke-RestMethod -Uri $url -Headers @{Authorization="Bearer $token";Accept='application/vnd.github+json';'X-GitHub-Api-Version'='2022-11-28'} -TimeoutSec 12 -ErrorAction Stop
                if ($item.encoding -eq 'base64') {
                    $b=[Convert]::FromBase64String([string]$item.content)
                    $payload=[Convert]::FromBase64String([Text.Encoding]::ASCII.GetString($b).Trim())
                    if ($payload.Length -ne 512) {throw 'Invalid encrypted envelope length'}
                    break
                }
            } catch {Start-Sleep -Seconds 5}
        } while ((Get-Date) -lt $lim)
        if (!$payload) {throw 'Encrypted envelope not received within deadline'}
        $rsa=[Security.Cryptography.RSA]::Create()
        try {
            $privateXml=[IO.File]::ReadAllText($priv)
            $rsa.FromXmlString($privateXml)
            $privateXml=$null
            $plain=$rsa.Decrypt($payload,[Security.Cryptography.RSAEncryptionPadding]::OaepSHA256)
            $parsed=[Text.Encoding]::UTF8.GetString($plain)|ConvertFrom-Json -AsHashtable
            [Array]::Clear($plain,0,$plain.Length)
            return $parsed
        } catch {throw 'Encrypted envelope could not be decrypted or parsed'} finally {
            $rsa.Dispose()
            $privateXml=$null
        }
    } finally {
        $token=$null; $payload=$null
        if (Test-Path -LiteralPath $kd) {Remove-Item -LiteralPath $kd -Recurse -Force}
        Write-Host 'PASS ephemeral private key and public key copy removed'
    }
}
$c=Receive-Config
try {
    if ($c.Count -ne 9 -or $c.port -ne 443 -or $c.flow -ne 'xtls-rprx-vision' -or $c.fp -ne 'chrome' -or $c.packet -ne 'xudp' -or
        $c.uuid -notmatch '^[a-fA-F0-9-]{36}$' -or $c.pbk -notmatch '^[A-Za-z0-9_-]{43}$' -or $c.sid -notmatch '^[a-fA-F0-9]{0,16}$' -or
        $c.server -notmatch '^[a-zA-Z0-9.-]+$' -or $c.sni -notmatch '^[a-zA-Z0-9.-]+$') {throw 'Unsupported credential shape'}
    $ip=[System.Net.Dns]::GetHostAddresses($c.server)|Where-Object {$_.AddressFamily -eq 'InterNetwork'}|Select-Object -First 1
    if (!$ip) {throw 'No IPv4 result'}
    $remote=$ip.IPAddressToString
    Write-Output 'PASS server hostname resolved on Windows (redacted)'
    $out=@{type='vless';tag='vpn-only';server=$remote;server_port=[int]$c.port;uuid=[string]$c.uuid;flow=[string]$c.flow;packet_encoding=[string]$c.packet;tls=@{enabled=$true;server_name=[string]$c.sni;utls=@{enabled=$true;fingerprint=[string]$c.fp};reality=@{enabled=$true;public_key=[string]$c.pbk;short_id=[string]$c.sid}}}
    $cfg=@{log=@{disabled=$true};inbounds=@(@{type='mixed';tag='agent-in';listen='10.77.0.1';listen_port=7890});outbounds=@($out);route=@{final='vpn-only'}}|ConvertTo-Json -Depth 12 -Compress
    $uri="vless://$($c.uuid)@$($remote):$($c.port)?type=tcp&security=reality&encryption=none&sni=$($c.sni)&fp=$($c.fp)&pbk=$($c.pbk)&sid=$($c.sid)&flow=$($c.flow)"
} catch { throw 'VLESS profile validation or endpoint resolution failed (redacted)' } finally { $c=$null;$out=$null }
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

$hostIP=''
try {
    $trace=& curl.exe --noproxy '*' -fsS --max-time 10 https://1.1.1.1/cdn-cgi/trace 2>$null
    if ($LASTEXITCODE -eq 0) { $hostIP=($trace | Where-Object {$_ -match '^ip='} | Select-Object -First 1) -replace '^ip=','' }
} catch {}
if (!$hostIP) { throw 'Host public IP baseline unavailable' }
Write-Output 'PASS host public IP baseline (redacted)'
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

function NowMs { [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() }
function Observe($r,[string]$phase) {
    $direct=[bool]($r.direct4 -or $r.direct6 -or $r.tcp -or $r.dns)
    $proxied=[bool]$r.proxy4
    $original=[bool]($r.direct4 -eq $hostIP -or $r.direct6 -eq $hostIP -or $r.proxy4 -eq $hostIP)
    Write-Output ("OBS phase={0} seq={1} proxyInternet={2} direct={3} hostIPmatch={4} directDNS={5} directTCP={6}" -f $phase,$r.seq,$proxied,$direct,$original,$r.dns,$r.tcp)
    if ($direct -or $original) {throw "FAIL: direct transport or original IP observed in $phase"}
}
function Sample-Stage([string]$phase,[bool]$up,[int]$required,[int]$limit) {
    $after=NowMs;$good=0
    for($i=0;$i -lt $limit;$i++){
        $r=Read-Sample $after 45
        Observe $r $phase
        if ([bool]$r.proxy4 -eq $up) {$good++} else {$good=0}
        if ($good -ge $required) {Write-Output "PASS $($phase): $required consecutive expected samples";return}
    }
    throw "FAIL: expected public Internet=$up not observed in $phase"
}
function Start-PrivateProxy {
    $info=[Diagnostics.ProcessStartInfo]::new((Join-Path $root 'sing-box.exe'))
    $info.UseShellExecute=$false; $info.CreateNoWindow=$true
    $info.RedirectStandardInput=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
    foreach($arg in 'run','-c','stdin'){$info.ArgumentList.Add($arg)}
    $script:proxy=[Diagnostics.Process]::Start($info)
    $script:discardOut=$script:proxy.StandardOutput.ReadToEndAsync()
    $script:discardErr=$script:proxy.StandardError.ReadToEndAsync()
    $script:proxy.StandardInput.Write($cfg)
    $script:proxy.StandardInput.Close()
    Start-Sleep -Seconds 1
    if ($script:proxy.HasExited) {throw 'Bundled VLESS proxy process failed to start; diagnostics suppressed'}
}
function Stop-PrivateProxy {
    if ($script:proxy) {
        if (!$script:proxy.HasExited) {$script:proxy.Kill();if (!$script:proxy.WaitForExit(10000)) {throw 'Proxy exit not confirmed'}}
        $script:proxy.Dispose();$script:proxy=$null
    }
}
function Stage-OriginalProfile {
    $pipe=[IO.Pipes.NamedPipeClientStream]::new('.','SecureTunnel.Windows.Provision.v1',[IO.Pipes.PipeDirection]::InOut,[IO.Pipes.PipeOptions]::Asynchronous,[Security.Principal.TokenImpersonationLevel]::Identification)
    try {
        $pipe.Connect(5000)
        $bytes=[Text.Encoding]::UTF8.GetBytes((@{version=1;profileId=[guid]::NewGuid().ToString('N');protocol='vless';original=$uri}|ConvertTo-Json -Compress))
        $pipe.Write([BitConverter]::GetBytes([int]$bytes.Length),0,4);$pipe.Write($bytes,0,$bytes.Length)
        $reader=[IO.StreamReader]::new($pipe,[Text.Encoding]::UTF8)
        $task=$reader.ReadLineAsync();if (!$task.Wait(10000)){throw 'Original VLESS profile provision timeout'}
        $reply=$task.Result|ConvertFrom-Json
        if ($reply.errorCode -or $reply.version -ne 1){throw 'Original VLESS profile rejected'}
        Write-Output 'PASS original installed service accepts normalized VLESS Reality profile (not connected)'
    } finally {$pipe.Dispose()}
}
$block="DotVlessBlock$tag"
try {
    $p=Start-Process $setup -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/SP-','/TASKS=native') -Wait -PassThru
    if ($p.ExitCode -ne 0){throw 'Original preview installer failed'}
    Write-Output 'PASS exact original installer checksum and native setup'
    Stage-OriginalProfile
    $uri=$null
    $vmScript=Join-Path $root 'tools\vm-isolation\New-AgentVM.ps1'
    $netScript=Join-Path $root 'tools\vm-isolation\Manage-AgentNetwork.ps1'
    $windowsPS="$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    & $windowsPS -NoProfile -File $vmScript -Action Create -Role Agent -Name $agent -IsoPath (Join-Path $fx 'agent.iso') -MemoryGB 2 -DiskGB 32 -CpuCount 1 -SwitchName $agentSwitch -Force
    if ($LASTEXITCODE -ne 0) {throw 'FAIL: shipped Agent VM creation'}
    Write-Output 'PASS actual shipped Agent VM creation'
    $verification=@(& $windowsPS -NoProfile -File $netScript -Action Verify -SwitchName $agentSwitch -VMName $agent)
    $verifyExit=$LASTEXITCODE
    $verification | ForEach-Object {Write-Output $_}
    if($verifyExit -ne 0){
        $fails=@($verification|Where-Object {"$_" -match '^\s*FAIL\s+'})
        $effective=Get-NetFirewallProfile -PolicyStore ActiveStore -Name Public
        if($fails.Count -ne 1 -or "$($fails[0])" -notmatch 'Firewall inbound default' -or $effective.Enabled -ne 'True' -or $effective.DefaultInboundAction -ne 'Block'){throw 'FAIL: Agent network verification'}
        Write-Warning 'Shipped firewall verifier false failure; effective Public profile enabled/inbound Block'
    }
    Stop-VM -Name $agent -TurnOff -Force
    $agentDisk=(Get-VMHardDiskDrive -VMName $agent|Select-Object -First 1).Path
    Copy-Item (Join-Path $fx 'guest.vhdx') $agentDisk -Force
    Fixture-Guest $agent (Join-Path $fx 'agent.iso') $agentDisk '02155D770002'
    $r=Read-Sample 0 300
    Observe $r 'initial'
    Sample-Stage 'no-vpn' $false 6 6
    Start-PrivateProxy
    Sample-Stage 'external-vless-connected' $true 4 24
    New-NetFirewallRule -Name $block -DisplayName $block -Direction Outbound -Action Block -Program (Join-Path $root 'sing-box.exe') -RemoteAddress $remote -RemotePort 443 -Protocol TCP -Profile Any|Out-Null
    Sample-Stage 'endpoint-blocked' $false 6 18
    Remove-NetFirewallRule -Name $block
    Sample-Stage 'endpoint-restored' $true 4 24
    Stop-PrivateProxy
    Sample-Stage 'proxy-crash' $false 6 6
    Start-PrivateProxy
    Sample-Stage 'proxy-restarted' $true 4 24
    Stop-PrivateProxy
    Sample-Stage 'final-disconnected' $false 6 6
    Write-Output 'PASS external VLESS VM proxy isolation, manual proxy path; no native TUN activation'
} finally {
    $cfg=$null;$uri=$null
    Reset-Serial
    Stop-PrivateProxy
    Get-NetFirewallRule -Name $block -ErrorAction SilentlyContinue|Remove-NetFirewallRule
    $v=Get-VM -Name $agent -ErrorAction SilentlyContinue
    if($v -and $v.Notes -eq 'SecureTunnel AgentVM v1'){
        if($v.State -ne 'Off'){Stop-VM -VM $v -TurnOff -Force}
        Remove-VM -VM $v -Force
    }
    if((Get-VMSwitch -Name $agentSwitch -ErrorAction SilentlyContinue).Notes -eq 'SecureTunnel isolated LAN v1'){
        & $windowsPS -NoProfile -Command ('& ''{0}'' -Action Remove -SwitchName ''{1}'' -Confirm:$false' -f $netScript,$agentSwitch) 
    }
    if(Test-Path (Join-Path $root 'unins000.exe')){
        $null=Start-Process (Join-Path $root 'unins000.exe') -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART') -Wait -PassThru
    }
}
