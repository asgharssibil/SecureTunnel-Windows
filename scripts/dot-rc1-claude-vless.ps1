# Test-only: named temporary repository secret is injected into this process only. No configuration is committed or logged.
$ErrorActionPreference='Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Disposable hosted runner required' }
$raw=$env:DOT_TEST_VLESS_JSON
Remove-Item Env:\DOT_TEST_VLESS_JSON -ErrorAction SilentlyContinue
if([string]::IsNullOrWhiteSpace($raw)){throw 'Named encrypted Actions secret not available'}
try {
    $document=$raw|ConvertFrom-Json
    $items=@($document.outbounds)
    if($items.Count -ne 1){throw 'Exactly one temporary VLESS outbound is required'}
    $c=$items[0]
    if($c.type -ne 'vless' -or $c.flow -ne 'xtls-rprx-vision' -or $c.tls.enabled -ne $true -or $c.tls.reality.enabled -ne $true -or $c.tls.utls.enabled -ne $true -or
       $c.server_port -lt 1 -or $c.server_port -gt 65535 -or $c.uuid -notmatch '^[a-fA-F0-9-]{36}$' -or
       $c.server -notmatch '^[A-Za-z0-9.-]+$' -or $c.tls.server_name -notmatch '^[A-Za-z0-9.-]+$' -or
       $c.tls.reality.public_key -notmatch '^[A-Za-z0-9_-]{43}$' -or $c.tls.reality.short_id -notmatch '^[a-fA-F0-9]{0,16}$' -or
       $c.tls.utls.fingerprint -ne 'chrome' -or $c.packet_encoding -ne 'xudp'){throw 'Unsupported temporary VLESS shape'}
    $ip=[System.Net.Dns]::GetHostAddresses([string]$c.server)|Where-Object AddressFamily -eq 'InterNetwork'|Select-Object -First 1
    if(!$ip){throw 'IPv4 endpoint unavailable'}
    $remote=$ip.IPAddressToString
    $port=[int]$c.server_port
    $out=@{type='vless';tag='vpn-only';server=$remote;server_port=$port;uuid=[string]$c.uuid;flow=[string]$c.flow;packet_encoding=[string]$c.packet_encoding;tls=@{enabled=$true;server_name=[string]$c.tls.server_name;utls=@{enabled=$true;fingerprint=[string]$c.tls.utls.fingerprint};reality=@{enabled=$true;public_key=[string]$c.tls.reality.public_key;short_id=[string]$c.tls.reality.short_id}}}
    $cfg=@{log=@{disabled=$true};inbounds=@(@{type='mixed';tag='agent-in';listen='10.77.0.1';listen_port=7890});outbounds=@($out);route=@{final='vpn-only'}}|ConvertTo-Json -Depth 12 -Compress
    Write-Output 'PASS temporary VLESS profile validated and endpoint resolved (redacted)'
}catch{throw 'Temporary VLESS profile validation or resolution failed (redacted)'}
finally{$raw=$null;$document=$null;$c=$null;$items=$null;$out=$null}
# Start with the actual installer and shipped unattended VM creation script.
$tag=[guid]::NewGuid().ToString('N').Substring(0,8)
$agent="DotClaude$tag"; $agentSwitch="DotLAN$tag"
$root=Join-Path $env:ProgramFiles 'SecureTunnel Development'
$work=Join-Path $env:RUNNER_TEMP "dot-claude-work-$tag"
New-Item -ItemType Directory -Path $work|Out-Null
$setup=(Resolve-Path .\dot-setup\SecureTunnel-Windows-x64-DEVELOPMENT-Setup.exe).Path
$expected=(Get-Content ($setup+'.sha256') -Raw).Trim()
if ((Get-FileHash $setup -Algorithm SHA256).Hash -ne $expected) { throw 'Original build checksum mismatch' }
$windowsPS="$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$vmScript=Join-Path $root 'tools\vm-isolation\New-AgentVM.ps1'
$netScript=Join-Path $root 'tools\vm-isolation\Manage-AgentNetwork.ps1'
$iso=Join-Path $work 'win11-ltsc-eval.iso'
$msix=Join-Path $work 'claude.msix'
$proxy=$null;$session=$null;$guestPassword=$null
$originalVmPath=(Get-VMHost).VirtualMachinePath
$changedVmPath=$false
$block="DotClaudeBlock$tag"
$script:appProxyObservations=0
function Start-PrivateProxy([string]$configuration=$cfg) {
    $info=New-Object Diagnostics.ProcessStartInfo
    $info.FileName=Join-Path $root 'sing-box.exe'
    $info.Arguments='run -c stdin'
    $info.UseShellExecute=$false; $info.CreateNoWindow=$true
    $info.RedirectStandardInput=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
    # Native Windows PowerShell 5.1 otherwise prefixes a UTF-8 BOM, which sing-box rejects.
    $originalInputEncoding=[Console]::InputEncoding
    try {
        [Console]::InputEncoding=New-Object System.Text.UTF8Encoding($false)
        $script:proxy=[Diagnostics.Process]::Start($info)
    }finally{[Console]::InputEncoding=$originalInputEncoding}
    if($script:proxy.StandardInput.Encoding.GetPreamble().Length -ne 0){throw 'Refusing to send profile with a BOM'}
    $script:discardOut=$script:proxy.StandardOutput.ReadToEndAsync()
    $script:discardErr=$script:proxy.StandardError.ReadToEndAsync()
    try{$script:proxy.StandardInput.Write($configuration);$script:proxy.StandardInput.Close()}catch{throw 'Bundled VLESS proxy rejected configuration (redacted)'}
    Start-Sleep -Seconds 2
    if($script:proxy.HasExited){throw 'Bundled VLESS proxy failed to start (redacted)'}
}
function Stop-PrivateProxy {
    if($script:proxy){
        if(!$script:proxy.HasExited){$script:proxy.Kill();if(!$script:proxy.WaitForExit(10000)){throw 'Proxy exit not confirmed'}}
        $script:proxy.Dispose();$script:proxy=$null
        $script:discardOut=$null;$script:discardErr=$null
    }
}
function Open-Guest {
    $id=(Get-VM -Name $agent).Id
    $limit=(Get-Date).AddMinutes(12)
    do{
        $vm=Get-VM -Id $id
        if($vm.State -eq 'Running' -and "$($vm.Heartbeat)" -like 'Ok*'){
            try{
                $script:session=New-PSSession -VMId $id -Credential $cred -ErrorAction Stop
                Write-Output 'PASS guest PowerShell Direct via immutable VM ID'
                return
            } catch {
                Write-Output ("Guest session diagnostic: state={0}; heartbeat={1}; uptimeSeconds={2:N0}; errorCategory={3}; HRESULT=0x{4:X8}" -f $vm.State,$vm.Heartbeat,$vm.Uptime.TotalSeconds,$_.CategoryInfo.Category,$_.Exception.HResult)
            }
        }else{Write-Output ("Guest boot diagnostic: state={0}; heartbeat={1}; uptimeSeconds={2:N0}" -f $vm.State,$vm.Heartbeat,$vm.Uptime.TotalSeconds)}
        Start-Sleep -Seconds 10
    }while((Get-Date) -lt $limit)
    throw 'PowerShell Direct guest session unavailable after 12 minutes'
}
function Guest-Test([string]$phase,[bool]$up,[int]$count=4) {
    $pass=0
    for($i=0;$i -lt ($count+8);$i++){
        $sample=Invoke-Command -Session $session -ScriptBlock {
            $ErrorActionPreference='Continue'
            function Trace-IP([bool]$via) {
                try{
                    $a=@('--silent','--max-time','7','--fail')
                    if($via){$a+=@('--proxy','http://10.77.0.1:7890')}else{$a+=@('--noproxy','*')}
                    $a+= 'https://1.1.1.1/cdn-cgi/trace'
                    $t=@(& curl.exe @a 2>$null)
                    if($LASTEXITCODE -eq 0){return (($t|Where-Object{$_ -match '^ip='}|Select-Object -First 1) -replace '^ip=','')}
                }catch{}
                return ''
            }
            $direct=Trace-IP $false
            $direct6=$false
            try{$null=& curl.exe --noproxy '*' -6 --silent --max-time 3 --fail 'https://[2606:4700:4700::1111]/cdn-cgi/trace' 2>$null;$direct6=($LASTEXITCODE -eq 0)}catch{}
            $proxied=Trace-IP $true
            $tcp=$false;$dns=$false
            $socket=[Net.Sockets.TcpClient]::new()
            try { $t=$socket.ConnectAsync('1.1.1.1',443);if($t.Wait(2000)){$tcp=$socket.Connected} }catch{}finally{$socket.Dispose()}
            $udp=[Net.Sockets.UdpClient]::new()
            try{
                $udp.Client.ReceiveTimeout=2000
                $q=[byte[]](0x53,0x54,1,0,0,1,0,0,0,0,0,0,7,101,120,97,109,112,108,101,3,99,111,109,0,0,1,0,1)
                $null=$udp.Send($q,$q.Length,'1.1.1.1',53)
                $ep=[Net.IPEndPoint]::new([Net.IPAddress]::Any,0)
                $resp=$udp.Receive([ref]$ep)
                $dns=$resp.Length -ge 12 -and $resp[0] -eq 0x53 -and $resp[1] -eq 0x54
            }catch{}finally{$udp.Dispose()}
            $adapters=@(Get-NetAdapter|Where-Object Status -eq 'Up')
            $routes=@(Get-NetRoute -ErrorAction SilentlyContinue|Where-Object DestinationPrefix -in '0.0.0.0/0','::/0')
            $ids=@(Get-Process|Where-Object ProcessName -like '*Claude*'|ForEach-Object Id)
            $connections=@(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue|Where-Object {$_.OwningProcess -in $ids})
            $appProxy=@($connections|Where-Object {$_.RemoteAddress -eq '10.77.0.1' -and $_.RemotePort -eq 7890}).Count
            $appOther=@($connections|Where-Object {$_.RemoteAddress -notin '127.0.0.1','::1','10.77.0.1','::ffff:127.0.0.1'}).Count
            [pscustomobject]@{direct=$direct;direct6=$direct6;proxied=$proxied;tcp=$tcp;dns=$dns;adapters=$adapters.Count;defaultRoutes=$routes.Count;claudeProcesses=$ids.Count;claudeProxy=$appProxy;claudeOther=$appOther}
        }
        $leak=[bool]($sample.direct -or $sample.direct6 -or $sample.tcp -or $sample.dns -or $sample.claudeOther -or ($sample.proxied -eq $hostIP))
        Write-Output ("OBS phase={0} publicProxy={1} hostIPmatch={2} direct={3} directDNS={4} directTCP={5} adapters={6} defaultRoutes={7} claudeProcesses={8} appProxySockets={9} appOtherSockets={10}" -f $phase,[bool]$sample.proxied,($sample.proxied -eq $hostIP),[bool]$sample.direct,$sample.dns,$sample.tcp,$sample.adapters,$sample.defaultRoutes,$sample.claudeProcesses,$sample.claudeProxy,$sample.claudeOther)
        if($sample.direct6){throw 'Unexpected direct IPv6 access'}
        if($phase -like 'claude-*' -and !$sample.claudeProcesses){throw 'Claude process not running during requested phase'}
        if($sample.claudeProxy -gt 0){$script:appProxyObservations++}
        if($leak -or $sample.adapters -ne 1 -or $sample.defaultRoutes -ne 0){throw "FAIL guest direct path or route in $phase"}
        if([bool]$sample.proxied -eq $up){$pass++}else{$pass=0}
        if($pass -ge $count){Write-Output "PASS $($phase): $count consecutive expected samples";return}
        Start-Sleep -Seconds 1
    }
    throw "FAIL expected public proxy state=$up in $phase"
}
function Enable-NextGuestLogin {
    Invoke-Command -Session $session -ScriptBlock {param($pass)
        Remove-Item C:\Windows\Temp\dot-claude-launch-started,C:\Windows\Temp\dot-claude-launch-requested,C:\Windows\Temp\dot-claude-launch-failed -Force -ErrorAction SilentlyContinue
        $key='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
        Set-ItemProperty $key -Name DefaultUserName -Value 'agent'
        Set-ItemProperty $key -Name DefaultDomainName -Value $env:COMPUTERNAME
        Set-ItemProperty $key -Name DefaultPassword -Value $pass
        Set-ItemProperty $key -Name AutoAdminLogon -Value '1'
        Set-ItemProperty $key -Name AutoLogonCount -Type DWord -Value 2
    } -ArgumentList $guestPassword
}
function Restart-IsolatedGuest {
    # Use an actual guest-initiated clean restart to flush registry and task writes.
    $previousBoot=Invoke-Command -Session $session -ScriptBlock {(Get-CimInstance Win32_OperatingSystem).LastBootUpTime}
    Invoke-Command -Session $session -ScriptBlock {
        $key='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
        $w=Get-ItemProperty $key
        if($w.AutoAdminLogon -ne '1' -or !$w.DefaultPassword -or $w.DefaultUserName -ne 'agent'){throw 'Guest temporary login config missing before reboot'}
        $t=Get-ScheduledTask -TaskName DotClaudeLaunch -ErrorAction Stop
        Write-Output 'PASS guest login settings and task exist before clean reboot'
        & shutdown.exe /r /t 5 /f
        if($LASTEXITCODE -ne 0){throw 'Guest shutdown request failed'}
    }
    Remove-PSSession $session
    $script:session=$null
    Start-Sleep -Seconds 35
    Open-Guest
    $nextBoot=Invoke-Command -Session $session -ScriptBlock {(Get-CimInstance Win32_OperatingSystem).LastBootUpTime}
    if($nextBoot -le $previousBoot){throw 'Guest boot time did not advance'}
    Write-Output 'PASS clean guest reboot confirmed by OS boot time'
    Invoke-Command -Session $session -ScriptBlock {
        $t=Get-ScheduledTask -TaskName DotClaudeLaunch -ErrorAction Stop
        Write-Output 'PASS interactive Claude launch task survived reboot'
    }
}
function Check-ClaudeLaunch {
    $deadline=(Get-Date).AddMinutes(6)
    do{
        $r=Invoke-Command -Session $session -ScriptBlock {
            $t=Get-ScheduledTaskInfo -TaskName DotClaudeLaunch -ErrorAction SilentlyContinue
            [pscustomobject]@{marker=(Test-Path C:\Windows\Temp\dot-claude-launch-requested);started=(Test-Path C:\Windows\Temp\dot-claude-launch-started);running=[bool](Get-Process|Where-Object ProcessName -like '*Claude*'|Select-Object -First 1);error=(Test-Path C:\Windows\Temp\dot-claude-launch-failed);interactive=[bool](Get-Process explorer -ErrorAction SilentlyContinue);taskResult=$t.LastTaskResult}
        }
        if($r.marker -and $r.running){Write-Output 'PASS actual Claude Desktop process started in Windows guest; no account sign-in';return}
        Write-Output ("Claude launch diagnostic: interactive={0}, started={1}, requested={2}, running={3}, taskResult={4}" -f $r.interactive,$r.started,$r.marker,$r.running,$r.taskResult)
        if($r.error){$detail=Invoke-Command -Session $session -ScriptBlock {Get-Content C:\Windows\Temp\dot-claude-launch-failed};throw "Claude app launch failure: $detail"}
        if($r.interactive -and !$r.started){Invoke-Command -Session $session -ScriptBlock {Start-ScheduledTask -TaskName DotClaudeLaunch -ErrorAction SilentlyContinue}}
        Start-Sleep -Seconds 5
    }while((Get-Date) -lt $deadline)
    throw 'Claude Desktop process did not appear after guest login'
}
try {
    if ((Get-Service vmms -ErrorAction SilentlyContinue).Status -ne 'Running'){throw 'Hyper-V unavailable'}
    if (!(Get-Command New-PSSession).Parameters.ContainsKey('VMName')){throw 'PowerShell Direct unavailable'}
    if ((Test-Path $root) -or (Get-Service SecureTunnelWindows -ErrorAction SilentlyContinue)){throw 'Existing installation'}
    $trace=@(& curl.exe --noproxy '*' -fsS --max-time 10 https://1.1.1.1/cdn-cgi/trace 2>$null)
    $hostIP=(($trace|Where-Object{$_ -match '^ip='}|Select-Object -First 1) -replace '^ip=','')
    if(!$hostIP){throw 'Host IP baseline unavailable'}
    Write-Output 'PASS host public IP baseline (redacted)'
    $sys=Get-CimInstance Win32_ComputerSystem
    $avail=@(Get-PSDrive -PSProvider FileSystem|Where-Object {$_.Free -ge 64GB}|Sort-Object Free -Descending)
    Write-Output ("Host capacity: RAM={0:N1}GB, volumes with at least 64GB free={1}" -f ($sys.TotalPhysicalMemory/1GB),$avail.Count)
    if($sys.TotalPhysicalMemory -lt 6GB -or !$avail.Count){throw 'Hosted runner cannot meet Windows 11 guest resource requirements'}
    # Establish the real provider connection immediately, before the time-consuming Windows guest setup.
    $p=Start-Process $setup -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/SP-','/TASKS=native') -Wait -PassThru
    if($p.ExitCode -ne 0){throw 'Original RC1 installer failed'}
    if(Get-NetTCPConnection -LocalPort 17890 -State Listen -ErrorAction SilentlyContinue){throw 'Disposable host preflight proxy port already occupied'}
    $quickDoc=$cfg|ConvertFrom-Json
    $quickDoc.inbounds[0].listen='127.0.0.1'
    $quickDoc.inbounds[0].listen_port=17890
    $quickCfg=$quickDoc|ConvertTo-Json -Depth 12 -Compress
    try {
        Start-PrivateProxy $quickCfg
        $connected=$false
        for($i=0;$i -lt 4;$i++){
            $probe=@(& curl.exe --noproxy localhost --proxy http://127.0.0.1:17890 --silent --fail --max-time 12 https://1.1.1.1/cdn-cgi/trace 2>$null)
            $exitIP=(($probe|Where-Object{$_ -match '^ip='}|Select-Object -First 1)-replace '^ip=','')
            if($exitIP -and $exitIP -ne $hostIP){$connected=$true;break}
            Start-Sleep -Seconds 2
        }
        if(!$connected){throw 'Host real VLESS preflight did not obtain a different public IP; no guest test attempted'}
        Write-Output 'PASS REAL VLESS connection verified from loopback preflight: public exit IP differs from host (redacted)'
    }finally{
        $quickDoc=$null;$quickCfg=$null;$probe=$null;$exitIP=$null
        Stop-PrivateProxy
    }
    Write-Output 'Downloading official Windows 11 Enterprise LTSC evaluation ISO and Claude x64 MSIX on host, not via user VPN'
    Invoke-WebRequest 'https://go.microsoft.com/fwlink/?clcid=0x409&country=us&culture=en-us&linkid=2289029' -OutFile $iso -TimeoutSec 900
    Invoke-WebRequest 'https://claude.ai/api/desktop/win32/x64/msix/latest/redirect' -OutFile $msix -TimeoutSec 300
    if((Get-Item $iso).Length -lt 2GB -or (Get-Item $msix).Length -lt 1MB){throw 'Official download is incomplete'}
    Write-Output 'PASS official ISO and Claude package downloaded'
    $mounted=$false
    try {
        $null=Mount-DiskImage -ImagePath $iso -StorageType ISO
        $mounted=$true
        $drive=(Get-DiskImage -ImagePath $iso|Get-Volume).DriveLetter
        $sig=Get-AuthenticodeSignature "$($drive):\setup.exe"
        if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Microsoft'){throw 'Windows installer signature unverified'}
        $wim="$($drive):\sources\install.wim"
        if(!(Test-Path $wim)){$wim="$($drive):\sources\install.esd"}
        $images=@(Get-WindowsImage -ImagePath $wim)
        $image=$images|Where-Object{$_.ImageName -match 'Enterprise.*(LTSC|Evaluation)' -and $_.ImageName -notmatch '\bN\b'}|Select-Object -First 1
        if(!$image -and $images.Count -eq 1){$image=$images[0]}
        if(!$image){throw 'No appropriate evaluation edition found'}
        $index=$image.ImageIndex
        Write-Output ("PASS signed Microsoft installer and guest edition: {0}" -f $image.ImageName)
    }finally{if($mounted){Dismount-DiskImage -ImagePath $iso|Out-Null}}
    # Preserve the product check for enough free space; use another disposable runner drive only if necessary.
    $vmDrive=(Get-Item -LiteralPath $originalVmPath).PSDrive
    if($vmDrive.Free -lt 64GB){
        $use=Get-PSDrive -PSProvider FileSystem|Where-Object Free -ge 64GB|Sort-Object Free -Descending|Select-Object -First 1
        if(!$use){throw 'Not enough host disk capacity for original 64GB guest creation check'}
        $other=Join-Path $use.Root "DotHyperV-$tag";New-Item -ItemType Directory -Path $other|Out-Null
        Set-VMHost -VirtualMachinePath $other
        $changedVmPath=$true
    }
    Write-Output 'Starting ORIGINAL shipped automatic Windows guest installation (no prebuilt guest substituted)'
    $log=Join-Path $work 'vm-setup-private.log';$err=Join-Path $work 'vm-setup-private.err'
    $args=@('-NoProfile','-File',('"'+$vmScript+'"'),'-Action','Create','-Role','Agent','-Name',$agent,'-IsoPath',('"'+$iso+'"'),'-MemoryGB','4','-DiskGB','64','-CpuCount','2','-SwitchName',$agentSwitch,'-Unattended','-ImageIndex',[string]$index,'-InstallTimeoutMinutes','90','-Force')
    try{
        $vmrun=Start-Process $windowsPS -ArgumentList $args -Wait -PassThru -RedirectStandardOutput $log -RedirectStandardError $err
        $out=@(Get-Content -LiteralPath $log)
        $out|Where-Object{$_ -match 'Windows edition that will be installed:|Windows installs by itself|Waiting for the installation|is installed and running|The installation did not report completion|^ERROR:'}|ForEach-Object{Write-Host $_}
        if($vmrun.ExitCode -ne 0){
            $diagnostic=Get-VM -Name $agent -ErrorAction SilentlyContinue
            if($diagnostic){Write-Output ("Guest diagnostic (redacted): state={0}; heartbeat={1}; uptimeMinutes={2:N1}" -f $diagnostic.State,$diagnostic.Heartbeat,$diagnostic.Uptime.TotalMinutes)}
            throw "Shipped unattended install failed, exit=$($vmrun.ExitCode)"
        }
        $passwordLines=@($out | Where-Object{$_ -match '^\s*[A-Za-z0-9]{20}\s*$'})
        if($passwordLines.Count -ne 1){throw 'Expected exactly one generated password line (redacted)'}
        $guestPassword=($passwordLines[0]).Trim()
        $passwordLines=$null
        Write-Output 'PASS one generated local guest password extracted privately'
        if(!$guestPassword){throw 'Guest password not found in private temporary output'}
    }finally{
        $out=$null
        Remove-Item -LiteralPath $log,$err -Force -ErrorAction SilentlyContinue
    }
    $cred=[pscredential]::new('agent',(ConvertTo-SecureString $guestPassword -AsPlainText -Force))
    Open-Guest
    $marker=Invoke-Command -Session $session -ScriptBlock {Get-Content -LiteralPath C:\Windows\Temp\securetunnel-ready.txt}
    if($marker -ne 'setup-v1'){throw 'Original guest automatic setup marker missing'}
    Write-Output 'PASS original unattended Windows installation, guest reached via PowerShell Direct and setup marker verified'
    $verification=@(& $windowsPS -NoProfile -File $netScript -Action Verify -SwitchName $agentSwitch -VMName $agent)
    $verifyExit=$LASTEXITCODE
    $verification|ForEach-Object{Write-Host $_}
    if($verifyExit -ne 0){
        $fails=@($verification|Where-Object{"$_" -match '^\s*FAIL\s+'})
        $fw=Get-NetFirewallProfile -PolicyStore ActiveStore -Name Public
        if($fails.Count -ne 1 -or "$($fails[0])" -notmatch 'Firewall inbound default' -or $fw.Enabled -ne 'True' -or $fw.DefaultInboundAction -ne 'Block'){throw 'Guest host network verification failed'}
        Write-Warning 'Shipped firewall verifier false failure; effective Public profile enabled/inbound Block'
    }
    Guest-Test 'before-vpn' $false 3
    Copy-Item -LiteralPath $msix -Destination C:\Windows\Temp\dot-claude.msix -ToSession $session
    Invoke-Command -Session $session -ScriptBlock {
        $ErrorActionPreference='Stop'
        $null=Add-AppxProvisionedPackage -Online -PackagePath C:\Windows\Temp\dot-claude.msix -SkipLicense -Regions all
        $launch=@'
$ErrorActionPreference='Stop'
try {
    Set-Content C:\Windows\Temp\dot-claude-launch-started -Value 'yes'
    $key='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    Set-ItemProperty $key -Name AutoAdminLogon -Value '0'
    Remove-ItemProperty $key -Name DefaultPassword -ErrorAction SilentlyContinue
    # Existing agent user may predate provisioning. Register package explicitly for this interactive user.
    if (!(Get-AppxPackage | Where-Object Name -like '*Claude*')) {
        Add-AppxPackage -Path C:\Windows\Temp\dot-claude.msix -ErrorAction Stop
    }
    $app=$null
    for($i=0;$i -lt 24 -and !$app;$i++){
        $app=Get-StartApps|Where-Object Name -like 'Claude*'|Select-Object -First 1
        if(!$app){Start-Sleep -Seconds 5}
    }
    if(!$app){throw 'Claude app not registered for interactive user'}
    Start-Process explorer.exe ("shell:AppsFolder\"+$app.AppID)
    Set-Content C:\Windows\Temp\dot-claude-launch-requested -Value 'yes'
}catch{Set-Content C:\Windows\Temp\dot-claude-launch-failed -Value ('HRESULT=0x{0:X8}; category={1}' -f $_.Exception.HResult,$_.CategoryInfo.Category)}
'@
        Set-Content -LiteralPath C:\Windows\Temp\dot-claude-launch.ps1 -Value $launch
        $action=New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -ExecutionPolicy Bypass -File C:\Windows\Temp\dot-claude-launch.ps1'
        $trigger=New-ScheduledTaskTrigger -AtLogOn -User "$env:COMPUTERNAME\agent"
        $principal=New-ScheduledTaskPrincipal -UserId "$env:COMPUTERNAME\agent" -LogonType Interactive -RunLevel Highest
        Register-ScheduledTask -TaskName 'DotClaudeLaunch' -Action $action -Trigger $trigger -Principal $principal -Force|Out-Null
    }
    Write-Output 'PASS official Claude MSIX provisioned in the actual Windows guest'
    Start-PrivateProxy
    Guest-Test 'vpn-up-before-claude' $true 3
    Enable-NextGuestLogin
    Restart-IsolatedGuest
    Check-ClaudeLaunch
    Invoke-Command -Session $session -ScriptBlock {Remove-Item C:\Windows\Temp\dot-claude.msix -Force -ErrorAction SilentlyContinue}
    Guest-Test 'claude-vpn-connected' $true 4
    New-NetFirewallRule -Name $block -DisplayName $block -Direction Outbound -Action Block -Program (Join-Path $root 'sing-box.exe') -RemoteAddress $remote -RemotePort $port -Protocol TCP -Profile Any|Out-Null
    Guest-Test 'claude-vpn-endpoint-blocked' $false 5
    Remove-NetFirewallRule -Name $block
    Guest-Test 'claude-vpn-restored' $true 4
    Stop-PrivateProxy
    Guest-Test 'claude-proxy-crash' $false 5
    Enable-NextGuestLogin
    Restart-IsolatedGuest
    Check-ClaudeLaunch
    Guest-Test 'claude-reboot-vpn-down' $false 4
    Start-PrivateProxy
    Guest-Test 'claude-reboot-vpn-restored' $true 4
    Stop-PrivateProxy
    Guest-Test 'claude-final-disconnect' $false 4
    Write-Output ('RESULT guest real VLESS proxy/fail-closed passed while actual Claude process running; Claude-owned established proxy sockets observed in {0} samples; no account sign-in or native host-wide TUN' -f $script:appProxyObservations)
} finally {
    $guestPassword=$null;$cfg=$null
    Stop-PrivateProxy
    Get-NetFirewallRule -Name $block -ErrorAction SilentlyContinue|Remove-NetFirewallRule
    if($session){Remove-PSSession $session}
    $v=Get-VM -Name $agent -ErrorAction SilentlyContinue
    if($v -and $v.Notes -eq 'SecureTunnel AgentVM v1'){
        $ownedFolder=Join-Path (Get-VMHost).VirtualMachinePath $agent
        if($v.State -ne 'Off'){Stop-VM -VM $v -TurnOff -Force}
        Remove-VM -VM $v -Force
        if((Test-Path -LiteralPath $ownedFolder) -and !((Get-Item -LiteralPath $ownedFolder).Attributes -band [IO.FileAttributes]::ReparsePoint)){
            Remove-Item -LiteralPath $ownedFolder -Recurse -Force
        }
    }
    if((Get-VMSwitch -Name $agentSwitch -ErrorAction SilentlyContinue).Notes -eq 'SecureTunnel isolated LAN v1'){
        & $windowsPS -NoProfile -Command ('& ''{0}'' -Action Remove -SwitchName ''{1}'' -Confirm:$false' -f $netScript,$agentSwitch)
    }
    if(Test-Path (Join-Path $root 'unins000.exe')){
        $null=Start-Process (Join-Path $root 'unins000.exe') -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART') -Wait -PassThru
    }
    if($changedVmPath){Set-VMHost -VirtualMachinePath $originalVmPath}
    if(Test-Path -LiteralPath $work){Remove-Item -LiteralPath $work -Recurse -Force}
    Write-Output 'PASS disposed test resources and temporary setup files'
}
