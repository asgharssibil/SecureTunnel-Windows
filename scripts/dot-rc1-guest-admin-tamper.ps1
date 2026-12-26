# Test-only, disposable guest administrator tamper resistance; no credentials or user applications.
$ErrorActionPreference='Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Disposable hosted runner required' }
# Start with the actual installer and shipped unattended VM creation script.
$tag=[guid]::NewGuid().ToString('N').Substring(0,8)
$agent="DotTamper$tag"; $agentSwitch="DotLAN$tag"
$root=Join-Path $env:ProgramFiles 'SecureTunnel Development'
$work=Join-Path $env:RUNNER_TEMP "dot-tamper-work-$tag"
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
function Guest-Test([string]$phase,[bool]$up,[int]$count=4,[bool]$tampered=$false) {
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
        if($leak -or $sample.adapters -ne 1 -or (!$tampered -and $sample.defaultRoutes -ne 0) -or ($tampered -and $sample.defaultRoutes -lt 1)){throw "FAIL guest direct path or route in $phase"}
        if([bool]$sample.proxied -eq $up){$pass++}else{$pass=0}
        if($pass -ge $count){Write-Output "PASS $($phase): $count consecutive expected samples";return}
        Start-Sleep -Seconds 1
    }
    throw "FAIL expected public proxy state=$up in $phase"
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
    # Use the exact original unmodified RC1 installer.
    $p=Start-Process $setup -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/SP-','/TASKS=native') -Wait -PassThru
    if($p.ExitCode -ne 0){throw 'Original RC1 installer failed'}
    Write-Output 'Downloading official Windows 11 Enterprise LTSC evaluation ISO on the host'
    Invoke-WebRequest 'https://go.microsoft.com/fwlink/?clcid=0x409&country=us&culture=en-us&linkid=2289029' -OutFile $iso -TimeoutSec 900
    if((Get-Item $iso).Length -lt 2GB){throw 'Official download is incomplete'}
    Write-Output 'PASS official ISO downloaded'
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
    # Deliberately change ONLY the disposable guest. The host ACL/switch remains untouched.
    Invoke-Command -Session $session -ScriptBlock {
        $ErrorActionPreference='Stop'
        $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
        $principal=New-Object Security.Principal.WindowsPrincipal($identity)
        if(!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Guest context not elevated'}
        $nic=Get-NetAdapter|Where-Object Status -eq 'Up'|Select-Object -First 1
        if(!$nic){throw 'No guest NIC'}
        Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled False
        Enable-NetAdapterBinding -Name $nic.Name -ComponentID ms_tcpip6 -Confirm:$false
        Start-Sleep -Seconds 2
        New-NetRoute -DestinationPrefix '0.0.0.0/0' -InterfaceIndex $nic.ifIndex -NextHop '10.77.0.1' -RouteMetric 1 | Out-Null
        New-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv6 -IPAddress 'fd12:3456:789a::2' -PrefixLength 64 | Out-Null
        New-NetRoute -DestinationPrefix '::/0' -InterfaceIndex $nic.ifIndex -NextHop 'fe80::1' -RouteMetric 1 | Out-Null
        Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses @('1.1.1.1','2606:4700:4700::1111')
        & netsh.exe winhttp reset proxy | Out-Null
        if($LASTEXITCODE -ne 0){throw 'WinHTTP reset failed'}
        Set-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -Name ProxyEnable -Value 0
        foreach($name in 'HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','NO_PROXY'){[Environment]::SetEnvironmentVariable($name,$null,'Machine')}
        if(@(Get-NetFirewallProfile|Where-Object Enabled -eq 'True').Count){throw 'Guest firewall not disabled'}
        if(!(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue) -or !(Get-NetRoute -DestinationPrefix '::/0' -ErrorAction SilentlyContinue)){throw 'Guest tampered default routes missing'}
        if(!(Get-NetAdapterBinding -Name $nic.Name -ComponentID ms_tcpip6).Enabled){throw 'IPv6 binding was not enabled'}
        Write-Output 'PASS elevated guest: disabled all guest firewall profiles; added IPv4 and IPv6 default routes; enabled IPv6; set public DNS; removed proxy configuration'
    }
    Guest-Test 'administrator-tampered' $false 6 $true
    # A host-local disposable listener proves the guest cannot reach non-proxy host services.
    $listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Parse('10.77.0.1'),17891)
    try{
       $listener.Start()
       $probe=[Net.Sockets.TcpClient]::new()
       try{$probe.Connect('10.77.0.1',17891);if(!$probe.Connected){throw 'Host-local control listener unavailable'}}finally{$probe.Dispose()}
       $guestReach=Invoke-Command -Session $session -ScriptBlock {
          $tcp=[Net.Sockets.TcpClient]::new()
          try{$t=$tcp.ConnectAsync('10.77.0.1',17891);if($t.Wait(2000)){$tcp.Connected}else{$false}}catch{$false}finally{$tcp.Dispose()}
       }
       if($guestReach){throw 'FAIL guest reached a nonproxy host service'}
       Write-Output 'PASS guest cannot reach nonproxy host listener; host-local positive control connected'
    }finally{$listener.Stop()}
    $fw=Get-NetFirewallProfile -PolicyStore ActiveStore -Name Public
    if($fw.Enabled -ne 'True' -or $fw.DefaultInboundAction -ne 'Block'){throw 'Host firewall changed unexpectedly'}
    $adapter=@(Get-VMNetworkAdapter -VMName $agent)
    if($adapter.Count -ne 1 -or $adapter[0].SwitchName -ne $agentSwitch){throw 'Host switch changed unexpectedly'}
    Write-Output 'PASS host firewall still enabled and VM still attached only to isolated switch'
    # Clean reboot; confirm persistent tampering remains, then recheck direct escape from guest.
    $previousBoot=Invoke-Command -Session $session -ScriptBlock {(Get-CimInstance Win32_OperatingSystem).LastBootUpTime}
    Invoke-Command -Session $session -ScriptBlock {shutdown.exe /r /t 5 /f; if($LASTEXITCODE -ne 0){throw 'Guest reboot request failed'}}
    Remove-PSSession $session; $session=$null
    Start-Sleep -Seconds 35
    Open-Guest
    $nextBoot=Invoke-Command -Session $session -ScriptBlock {(Get-CimInstance Win32_OperatingSystem).LastBootUpTime}
    if($nextBoot -le $previousBoot){throw 'Guest boot time not advanced'}
    $persisted=Invoke-Command -Session $session -ScriptBlock { ( @(Get-NetFirewallProfile|Where-Object Enabled -eq 'True').Count -eq 0 ) -and [bool](Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue) }
    if(!$persisted){throw 'Guest tamper state did not survive reboot; post-reboot tamper result not verified'}
    Write-Output 'PASS guest rebooted with firewall disabled and deliberate default route still present'
    Guest-Test 'administrator-tampered-after-reboot' $false 6 $true
    Write-Output 'RESULT administrator can alter guest settings, but no direct internet, DNS, IPv6 or alternate host service reachable in tested conditions'
} finally {
    $guestPassword=$null;$cred=$null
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
