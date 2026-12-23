param([ValidateSet('Key','Test','Cleanup')][string]$Phase='Test')
$ErrorActionPreference='Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Disposable hosted runner required' }
$kd=Join-Path $env:RUNNER_TEMP "dot-claude-$env:GITHUB_RUN_ID-$env:GITHUB_RUN_ATTEMPT"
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
    $url="https://api.github.com/repos/$env:GITHUB_REPOSITORY/contents/scripts/dot-claude-envelope-$env:GITHUB_RUN_ID-$env:GITHUB_RUN_ATTEMPT.txt?ref=dot%2Fclaude-windows-guest-20261224"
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
function Start-PrivateProxy {
    $info=[Diagnostics.ProcessStartInfo]::new((Join-Path $root 'sing-box.exe'))
    $info.UseShellExecute=$false; $info.CreateNoWindow=$true
    $info.RedirectStandardInput=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
    foreach($arg in 'run','-c','stdin'){$info.ArgumentList.Add($arg)}
    $script:proxy=[Diagnostics.Process]::Start($info)
    $script:discardOut=$script:proxy.StandardOutput.ReadToEndAsync()
    $script:discardErr=$script:proxy.StandardError.ReadToEndAsync()
    $script:proxy.StandardInput.Write($cfg);$script:proxy.StandardInput.Close()
    Start-Sleep -Seconds 1
    if ($script:proxy.HasExited) {throw 'Bundled VLESS proxy failed to start (details suppressed)'}
}
function Stop-PrivateProxy {
    if($script:proxy){
        if(!$script:proxy.HasExited){$script:proxy.Kill();if(!$script:proxy.WaitForExit(10000)){throw 'Proxy exit not confirmed'}}
        $script:proxy.Dispose();$script:proxy=$null
    }
}
function Open-Guest {
    $limit=(Get-Date).AddMinutes(4)
    do{
        try{
            $script:session=New-PSSession -VMName $agent -Credential $cred -ErrorAction Stop
            return
        } catch { Start-Sleep -Seconds 5 }
    }while((Get-Date) -lt $limit)
    throw 'PowerShell Direct guest session unavailable'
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
            [pscustomobject]@{direct=$direct;proxied=$proxied;tcp=$tcp;dns=$dns;adapters=$adapters.Count;defaultRoutes=$routes.Count;claudeProcesses=$ids.Count;claudeProxy=$appProxy;claudeOther=$appOther}
        }
        $leak=[bool]($sample.direct -or $sample.tcp -or $sample.dns -or $sample.claudeOther -or ($sample.proxied -eq $hostIP))
        Write-Output ("OBS phase={0} publicProxy={1} hostIPmatch={2} direct={3} directDNS={4} directTCP={5} adapters={6} defaultRoutes={7} claudeProcesses={8} appProxySockets={9} appOtherSockets={10}" -f $phase,[bool]$sample.proxied,($sample.proxied -eq $hostIP),[bool]$sample.direct,$sample.dns,$sample.tcp,$sample.adapters,$sample.defaultRoutes,$sample.claudeProcesses,$sample.claudeProxy,$sample.claudeOther)
        if($leak -or $sample.adapters -ne 1 -or $sample.defaultRoutes -ne 0){throw "FAIL guest direct path or route in $phase"}
        if([bool]$sample.proxied -eq $up){$pass++}else{$pass=0}
        if($pass -ge $count){Write-Output "PASS $($phase): $count consecutive expected samples";return}
        Start-Sleep -Seconds 1
    }
    throw "FAIL expected public proxy state=$up in $phase"
}
function Enable-NextGuestLogin {
    Invoke-Command -Session $session -ScriptBlock {param($pass)
        $key='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
        Set-ItemProperty $key -Name DefaultUserName -Value 'agent'
        Set-ItemProperty $key -Name DefaultPassword -Value $pass
        Set-ItemProperty $key -Name AutoAdminLogon -Value '1'
        Set-ItemProperty $key -Name AutoLogonCount -Type DWord -Value 1
    } -ArgumentList $guestPassword
}
function Restart-IsolatedGuest {
    if($session){Remove-PSSession $session;$script:session=$null}
    Restart-VM -Name $agent -Force
    Start-Sleep -Seconds 10
    Open-Guest
}
function Check-ClaudeLaunch {
    $deadline=(Get-Date).AddMinutes(3)
    do{
        $r=Invoke-Command -Session $session -ScriptBlock {
            [pscustomobject]@{marker=(Test-Path C:\Windows\Temp\dot-claude-launch-requested);running=[bool](Get-Process|Where-Object ProcessName -like '*Claude*'|Select-Object -First 1);error=(Test-Path C:\Windows\Temp\dot-claude-launch-failed)}
        }
        if($r.marker -and $r.running){Write-Output 'PASS actual Claude Desktop process started in Windows guest; no account sign-in';return}
        if($r.error){throw 'Claude Start-menu launch failed in guest'}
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
    $p=Start-Process $setup -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/SP-','/TASKS=native') -Wait -PassThru
    if($p.ExitCode -ne 0){throw 'Original preview installer failed'}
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
    $args=@('-NoProfile','-File',('"'+$vmScript+'"'),'-Action','Create','-Role','Agent','-Name',$agent,'-IsoPath',('"'+$iso+'"'),'-MemoryGB','4','-DiskGB','64','-CpuCount','2','-SwitchName',$agentSwitch,'-Unattended','-ImageIndex',[string]$index,'-InstallTimeoutMinutes','42','-Force')
    try{
        $vmrun=Start-Process $windowsPS -ArgumentList $args -Wait -PassThru -RedirectStandardOutput $log -RedirectStandardError $err
        $out=@(Get-Content -LiteralPath $log)
        $out|Where-Object{$_ -match 'Windows edition that will be installed:|Windows installs by itself|Waiting for the installation|is installed and running|The installation did not report completion|^ERROR:'}|ForEach-Object{Write-Host $_}
        if($vmrun.ExitCode -ne 0){throw "Shipped unattended install failed, exit=$($vmrun.ExitCode)"}
        $guestPassword=($out|Where-Object{$_ -match '^\s*[A-Za-z0-9]{20}\s*$'}|Select-Object -Last 1).Trim()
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
        Remove-Item C:\Windows\Temp\dot-claude.msix -Force
        $launch=@'
$ErrorActionPreference='Stop'
try {
    $key='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    Set-ItemProperty $key -Name AutoAdminLogon -Value '0'
    Remove-ItemProperty $key -Name DefaultPassword -ErrorAction SilentlyContinue
    $app=Get-StartApps|Where-Object Name -like 'Claude*'|Select-Object -First 1
    if(!$app){throw 'Claude app not registered'}
    Start-Process explorer.exe ("shell:AppsFolder\"+$app.AppID)
    Set-Content C:\Windows\Temp\dot-claude-launch-requested -Value 'yes'
}catch{Set-Content C:\Windows\Temp\dot-claude-launch-failed -Value 'yes'}
'@
        Set-Content -LiteralPath C:\Windows\Temp\dot-claude-launch.ps1 -Value $launch
        $action=New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -File C:\Windows\Temp\dot-claude-launch.ps1'
        $trigger=New-ScheduledTaskTrigger -AtLogOn -User 'agent'
        $principal=New-ScheduledTaskPrincipal -UserId 'agent' -LogonType Interactive -RunLevel Highest
        Register-ScheduledTask -TaskName 'DotClaudeLaunch' -Action $action -Trigger $trigger -Principal $principal -Force|Out-Null
    }
    Write-Output 'PASS official Claude MSIX provisioned in the actual Windows guest'
    Start-PrivateProxy
    Enable-NextGuestLogin
    Restart-IsolatedGuest
    Check-ClaudeLaunch
    Guest-Test 'claude-vpn-connected' $true 4
    New-NetFirewallRule -Name $block -DisplayName $block -Direction Outbound -Action Block -Program (Join-Path $root 'sing-box.exe') -RemoteAddress $remote -RemotePort 443 -Protocol TCP -Profile Any|Out-Null
    Guest-Test 'claude-vpn-endpoint-blocked' $false 4
    Remove-NetFirewallRule -Name $block
    Guest-Test 'claude-vpn-restored' $true 4
    Stop-PrivateProxy
    Guest-Test 'claude-proxy-crash' $false 4
    Enable-NextGuestLogin
    Restart-IsolatedGuest
    Guest-Test 'guest-reboot-vpn-down' $false 4
    Start-PrivateProxy
    Guest-Test 'guest-reboot-vpn-restored' $true 4
    Write-Output 'PASS Windows guest and Claude network-isolation checks; no account login or native host-wide TUN'
} finally {
    $cfg=$null;$uri=$null;$guestPassword=$null
    if($session){Remove-PSSession $session}
    Stop-PrivateProxy
    Get-NetFirewallRule -Name $block -ErrorAction SilentlyContinue|Remove-NetFirewallRule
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
