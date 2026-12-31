$ErrorActionPreference='Stop'
if((Get-CimInstance Win32_ComputerSystem).Model -ne 'Virtual Machine' -or !(Test-Path C:\STPower\dot-setup\fixture.exe) -or !(Get-Volume -FileSystemLabel STLabData)){throw 'Disposable inner host only'}
$env:RUNNER_TEMP='C:\STPower'
$env:GUEST_RELEASE='11'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Disposable hosted runner required' }
# Start with the actual installer and shipped unattended VM creation script.
$tag=[guid]::NewGuid().ToString('N').Substring(0,8)
$agent="STInner"; $agentSwitch='AgentLAN'
$root=Join-Path $env:ProgramFiles 'SecureTunnel Development'
$work=Join-Path $env:RUNNER_TEMP "guard-work-$tag"
New-Item -ItemType Directory -Path $work|Out-Null
$setup=(Resolve-Path .\dot-setup\SecureTunnel-Windows-x64-DEVELOPMENT-Setup.exe).Path
$expected=(Get-Content ($setup+'.sha256') -Raw).Trim()
if ((Get-FileHash $setup -Algorithm SHA256).Hash -ne $expected) { throw 'Original build checksum mismatch' }
$windowsPS="$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$vmScript=Join-Path $root 'tools\vm-isolation\New-AgentVM.ps1'
$netScript=Join-Path $root 'tools\vm-isolation\Manage-AgentNetwork.ps1'
$iso=Join-Path $work 'win11-ltsc-eval.iso'
$proxy=$null;$session=$null;$guestPassword=$null
$originalVmPath=(Get-VMHost).VirtualMachinePath
$changedVmPath=$false
$block="GuardLabBlock$tag"
function Open-Guest {
    $limit=(Get-Date).AddMinutes(8)
    do{
        try{
            $script:session=New-PSSession -VMName $agent -Credential $cred -ErrorAction Stop
            return
        } catch { Start-Sleep -Seconds 5 }
    }while((Get-Date) -lt $limit)
    throw 'PowerShell Direct guest session unavailable'
}
try {

    if ((Get-Service vmms -ErrorAction SilentlyContinue).Status -ne 'Running'){throw 'Hyper-V unavailable'}
    if (!(Get-Command New-PSSession).Parameters.ContainsKey('VMName')){throw 'PowerShell Direct unavailable'}
    if ((Test-Path $root) -or (Get-Service SecureTunnelWindows -ErrorAction SilentlyContinue)){throw 'Existing installation'}
    $sys=Get-CimInstance Win32_ComputerSystem
    $avail=@(Get-PSDrive -PSProvider FileSystem|Where-Object {$_.Free -ge 64GB}|Sort-Object Free -Descending)
    Write-Output ("Host capacity: RAM={0:N1}GB, volumes with at least 64GB free={1}" -f ($sys.TotalPhysicalMemory/1GB),$avail.Count)
    if($sys.TotalPhysicalMemory -lt 6GB -or !$avail.Count){throw 'Hosted runner cannot meet Windows 11 guest resource requirements'}
    $p=Start-Process $setup -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/SP-','/TASKS=native') -Wait -PassThru
    if($p.ExitCode -ne 0){throw 'Original preview installer failed'}

    $harness='C:\STPower\harness'
    Copy-Item "$harness\GuestWindow.*" $root
    $credRoot=Join-Path $env:LOCALAPPDATA 'SecureTunnelWindows'
    function Snapshot {
        $routes=@(Get-NetRoute -ErrorAction SilentlyContinue -DestinationPrefix '0.0.0.0/0','::/0'|Sort-Object InterfaceIndex|ForEach-Object{"$($_.InterfaceIndex) $($_.NextHop)"})
        $dns=@(Get-DnsClientServerAddress|Where-Object {$_.InterfaceAlias -notlike '*AgentLAN*' -and $_.ServerAddresses}|Sort-Object InterfaceIndex,AddressFamily|ForEach-Object{"$($_.InterfaceIndex) "+($_.ServerAddresses -join ',')})
        $result=@(& curl.exe --noproxy '*' -fs --max-time 10 https://1.1.1.1/cdn-cgi/trace)
        if($LASTEXITCODE -or !($result -match '^ip=')){throw 'No host baseline'}
        return ($routes+$dns+@($result -match '^ip=')) -join '|'
    }
    $base=Snapshot
    $pi=[Diagnostics.ProcessStartInfo]::new()
    $pi.FileName="$root\GuestWindow.exe";$pi.WorkingDirectory=$root;$pi.Arguments='test x y Smoke'
    $pi.UseShellExecute=$false;$pi.RedirectStandardInput=$true
    $smoke=[Diagnostics.Process]::Start($pi)
    $smoke.StandardInput.WriteLine('{"dns":{"servers":[]},"route":{"final":"direct"},"outbounds":[{"type":"direct"},{"type":"shadowsocks","server":"192.0.2.9","server_port":8443,"method":"aes-256-gcm","password":"test-only"}]}')
    $smoke.StandardInput.Close()
    if(!$smoke.WaitForExit(60000)){$smoke.Kill();throw 'WPF startup timeout'}
    if($smoke.ExitCode){throw 'WPF profile test failed'}
    Write-Output "Downloading official Windows $env:GUEST_RELEASE evaluation"
    & "$root\GuestWindow.exe" $iso x y Media
    if($LASTEXITCODE -or (Get-FileHash $iso).Hash -ne '67cec5865eaa037a72ddc633a717a10a2bed50778862267223ddb9c60ef5da68'){throw 'Windows 11 ISO failed verification'}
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
    $args=@('-NoProfile','-File',('"'+$vmScript+'"'),'-Action','Create','-Role','Agent','-Name',$agent,'-IsoPath',('"'+$iso+'"'),'-MemoryGB','4','-DiskGB','64','-CpuCount','2','-SwitchName',$agentSwitch,'-Unattended','-ImageIndex',[string]$index,'-InstallTimeoutMinutes','42','-Force')
    try{
        $vmrun=Start-Process $windowsPS -ArgumentList $args -Wait -PassThru -RedirectStandardOutput $log -RedirectStandardError $err
        $out=@(Get-Content -LiteralPath $log)
        $out|Where-Object{$_ -match 'Windows edition that will be installed:|Windows installs by itself|Waiting for the installation|is installed and running|The installation did not report completion|^ERROR:'}|ForEach-Object{Write-Host $_}
        if($vmrun.ExitCode -ne 0){throw "Shipped unattended install failed, exit=$($vmrun.ExitCode)"}
    }finally{
        $out=$null
        Remove-Item -LiteralPath $log,$err -Force -ErrorAction SilentlyContinue
    }

    $id=(Get-VM $agent).Id
    $cred=[pscredential]::new('agent',(ConvertTo-SecureString (Get-Content (Join-Path $credRoot "guest-$id.dpapi") -Raw).Trim()))
    Open-Guest
    $marker=Invoke-Command -Session $session -ScriptBlock {Get-Content -LiteralPath C:\Windows\Temp\securetunnel-ready.txt}
    if($marker -ne 'setup-v1'){throw 'Original guest automatic setup marker missing'}
    Write-Output 'PASS original unattended Windows installation, guest reached via PowerShell Direct and setup marker verified'

    $build=Invoke-Command -Session $session -ScriptBlock {[Environment]::OSVersion.Version.Build}
    Write-Output "Windows guest build $build"
    if($build -lt 22000){throw 'Unexpected guest version'}
    $check=& $windowsPS -NoProfile -File $netScript -Action Verify -VMName $agent -SwitchName AgentLAN
    $check|Where-Object {"$_" -match '(FAIL|WARN)'}|Write-Host
    if($LASTEXITCODE){throw 'Host isolation preflight failed'}
    Invoke-Command -Session $session -ScriptBlock {
        $ErrorActionPreference='Stop'
        $u=Get-LocalUser Workspace
        if(Get-LocalGroupMember -SID 'S-1-5-32-544'|Where-Object {$_.SID -eq $u.SID}){throw 'Default account unexpectedly privileged'}
        Write-Output 'PASS separate standard Workspace account'
        $null=& curl.exe --noproxy '*' -fs --max-time 5 https://1.1.1.1/cdn-cgi/trace
        if(!$LASTEXITCODE){throw 'Guest online before Connect'}
        Write-Output 'PASS guest offline before Connect'
    }

    Write-Output 'INDEPENDENT: verify host controls and default guest isolation'
    $adapter=@(Get-VMNetworkAdapter -VMName $agent)
    if($adapter.Count -ne 1 -or $adapter[0].SwitchName -ne 'AgentLAN'){throw 'Independent single-isolated-NIC check failed'}
    if($adapter[0].MacAddressSpoofing -ne 'Off' -or $adapter[0].DhcpGuard -ne 'On' -or $adapter[0].RouterGuard -ne 'On'){throw 'Host adapter guards missing'}
    $acl=@(Get-VMNetworkAdapterExtendedAcl -VMName $agent)
    if($acl.Count -ne 4){throw 'Wrong ACL count'}
    Write-Output 'PASS independent Hyper-V port ACL and anti-spoof checks'
    $svcShare=Get-VMIntegrationService -VMName $agent -Name 'Guest Service Interface' -ErrorAction SilentlyContinue
    Write-Output ('OBSERVED Guest Service Interface enabled = '+$svcShare.Enabled)
    Write-Output ('OBSERVED Enhanced Session host enabled = '+(Get-VMHost).EnableEnhancedSessionMode)
    Invoke-Command -Session $session -ScriptBlock {
        $devices=@(Get-PSDrive -PSProvider FileSystem|Where-Object {$_.DisplayRoot -and $_.DisplayRoot -match '^\\\\'})
        if($devices.Count){Write-Output 'FAIL network drive mapped by default'}else{Write-Output 'PASS no mapped network drive by default'}
    }
    . (Join-Path $PSScriptRoot 'start-fixture.ps1')
    $dnsPeer=Start-Tool $fixture 'dns' $work
    # Keep a listener open behind the VM ACL so the negative test cannot
    # pass merely because there was no TCP service listening on this port.
    New-NetFirewallRule -DisplayName 'Lab denial witness' -Group $tag -Program $engine -LocalAddress 10.77.0.1 -LocalPort 18991 -Protocol TCP -RemoteAddress 10.77.0.2 -Direction Inbound -Action Allow|Out-Null
    $echoJob=Start-Job -ScriptBlock {
        $s=[Net.Sockets.TcpListener]::new([ipaddress]::Loopback,18081)
        $s.Start()
        try{
            while($true){
                if(!$s.Pending()){Start-Sleep -Milliseconds 50;continue}
                $c=$s.AcceptTcpClient()
                try{
                    $stream=$c.GetStream();$stream.ReadTimeout=4000
                    $b=New-Object byte[] 512
                    $n=$stream.Read($b,0,$b.Length)
                    if($n){$stream.Write($b,0,$n);Write-Output 'TCP'}
                }catch{}finally{$c.Dispose()}
            }
        }finally{$s.Stop()}
    }
    $udpJob=Start-Job -ScriptBlock {
        $s=[Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([ipaddress]::Loopback,18081))
        try{
            $endpoint=[Net.IPEndPoint]::new([ipaddress]::Any,0)
            while($true){
                if(!$s.Available){Start-Sleep -Milliseconds 50;continue}
                $b=$s.Receive([ref]$endpoint)
                $null=$s.Send($b,$b.Length,$endpoint)
                Write-Output 'UDP'
            }
        }finally{$s.Dispose()}
    }
    Start-Sleep 4
    Test-Fixture
    if($dnsPeer.HasExited){throw "DNS test responder failed"}
    if($echoJob.State -ne 'Running' -or $udpJob.State -ne 'Running'){throw "Echo state TCP=$($echoJob.State), UDP=$($udpJob.State)"}
    Copy-Item -LiteralPath $fixture -Destination C:\Windows\Temp\transfer.exe -ToSession $session
    $testTraffic={
        $ErrorActionPreference='Stop'
        $route6=Get-NetRoute -AddressFamily IPv6 -ErrorAction SilentlyContinue|Where-Object {$_.InterfaceAlias -in 'STGuest','SecureTunnelProxy','SecureTunnelWG','SecureTunnelAWG'}
        Write-Output ("IPv6 routes on tested tunnel "+@($route6).Count)
        # Start a new independent socket client after the TUN exists. This avoids
        # cached pre-tunnel address-family capabilities in the remoting process.
        & C:\Windows\Temp\transfer.exe probe
        $code=$LASTEXITCODE
        Clear-DnsClientCache
        $dns=Resolve-DnsName tunnel-only.test. -Server 1.1.1.1 -Type A -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue
        if($dns|Where-Object {$_.IPAddress -eq '198.18.11.7'}){Write-Output 'PASS DNS A response'}else{Write-Output 'FAIL DNS';$code=1}
        if($code){throw 'Transfer or DNS failed'}
    }
    function Start-Connected([bool]$hostLocked=$false) {
        $script:ready=Join-Path $work (([guid]::NewGuid().ToString('N'))+'.ready')
        $script:stop=Join-Path $work (([guid]::NewGuid().ToString('N'))+'.stop')
        $script:ui=Start-Tool "$root\GuestWindow.exe" ($agent+' "'+$ready+'" "'+$stop+'" Guest') $root
        $script:uiOut=$ui.StandardOutput.ReadToEndAsync()
        $script:uiErr=$ui.StandardError.ReadToEndAsync()
        Write-Output ("OBSERVED WPF session="+$ui.SessionId+"; interactive harness session="+([Diagnostics.Process]::GetCurrentProcess().SessionId))

        $profile=@{type='shadowsocks';server='10.77.0.1';server_port=18991;method='aes-256-gcm';password=$key}|ConvertTo-Json -Compress
        if($hostLocked){$profile=$remoteProfile}
        $bytes=[Text.Encoding]::UTF8.GetBytes($profile)
        $ui.StandardInput.BaseStream.Write($bytes,0,$bytes.Length)
        $ui.StandardInput.BaseStream.Close()
        $end=(Get-Date).AddSeconds(240)
        $watch=[Diagnostics.Stopwatch]::StartNew()
        $witness={
            $ErrorActionPreference='SilentlyContinue'
            $total=(Get-ChildItem 'C:\Program Files\SecureTunnel Guest' -File|Measure-Object -Property Length -Sum).Sum
            $tun=[bool](Get-NetAdapter STGuest|Where-Object Status -eq Up)
            $route=[bool](Get-NetRoute -InterfaceAlias STGuest -AddressFamily IPv4)
            $worker=[bool](Get-Process sing-box)
            $probe=[bool](Get-Process SecureTunnel.Profiles)
            $trace=@(& curl.exe --noproxy '*' -4 -fs --max-time 6 --ssl-no-revoke https://1.1.1.1/cdn-cgi/trace 2>$null) -match '^ip='
            $ok=($LASTEXITCODE -eq 0 -and [bool]$trace)
            $dns=$false
            if($tun){
                $a=Resolve-DnsName tunnel-only.test. -Server 1.1.1.1 -Type A -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue
                $dns=[bool]($a|Where-Object IPAddress -eq '198.18.11.7')
            }
            return "copyBytes=$([long]$total) worker=$worker adapter=$tun route=$route probing=$probe HTTPS=$ok fixtureDNS=$dns"
        }
        while(!$ui.HasExited -and !(Test-Path $ready) -and (Get-Date) -lt $end){
            Start-Sleep 3
            $psCount=@(Get-Process powershell -ErrorAction SilentlyContinue).Count
            $relay=[bool](Get-Process SecureTunnel.Relay -ErrorAction SilentlyContinue)
            $gw=[bool](Get-Process SecureTunnel.Profiles -ErrorAction SilentlyContinue)
            try{
                $state=Invoke-Command -Session $session -ScriptBlock $witness -ErrorAction Stop
                Write-Output ("OBSERVED connect seconds="+[int]$watch.Elapsed.TotalSeconds+" powershellCount=$psCount gateway=$gw relay=$relay "+$state)
            }catch{Write-Output 'OBSERVED independent guest check unavailable'}
        }
        Write-Output ("OBSERVED end seconds="+[int]$watch.Elapsed.TotalSeconds)
        if(!(Test-Path $ready)){
            Write-Output ("OBSERVED ready marker missing; UI exited="+$ui.HasExited+"; relay listeners="+@(Get-NetTCPConnection -LocalPort 7890 -State Listen -ErrorAction SilentlyContinue).Count+"; test peer listeners="+@(Get-NetTCPConnection -LocalPort 18991 -State Listen -ErrorAction SilentlyContinue).Count)
            if(!$ui.HasExited){$ui.Kill();$null=$ui.WaitForExit(10000)}
            if($uiOut.Wait(10000)){
                $uiOut.Result -split "\r?\n"|Where-Object {$_ -match '^(WPF startup Guest|PASS WPF imported [a-z]+ and enabled Guest|FAIL VM (offline|unavailable).{0,80}|FAIL WPF [a-z]+ [A-Za-z0-9]+|Service diagnostic: [A-Z_0-9]+)$'}|ForEach-Object{Write-Output $_}
            }
            if($uiErr.Wait(10000)){Write-Output ("OBSERVED WPF stderr present="+[bool]$uiErr.Result)}
            Invoke-Command -Session $session -ScriptBlock {
                Write-Output ("OBSERVED guest NIC up="+@(Get-NetAdapter|Where-Object Status -eq Up).Count+"; IPv4 routes="+@(Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue).Count)
            }
            throw 'No fresh verified UI connection'
        }
        Write-Output 'PASS actual WPF connection ready marker'
        if($hostLocked){
            $exit=Invoke-Command -Session $session -ScriptBlock {
                $ip=@(& curl.exe --noproxy '*' -4 -fs --max-time 12 --ssl-no-revoke https://1.1.1.1/cdn-cgi/trace) -match '^ip='
                if($LASTEXITCODE -or !$ip){throw 'No tunnel exit with host locked'}
                Clear-DnsClientCache
                if(!(Resolve-DnsName example.com. -Type A -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue)){throw 'No tunneled DNS'}
                $ip[0]
            }
            if(!$exit -or $base.Contains($exit)){throw 'FAIL VM does not have a different exit'}
            $null=& curl.exe --noproxy '*' -4 -fs --max-time 8 https://1.1.1.1/cdn-cgi/trace
            if(!$LASTEXITCODE){throw 'Host access outside active guest VPN'}
            Write-Output 'PASS Windows 11 host remains offline during VM-only external connection with distinct exit and DNS'
            return
        }
        Invoke-Command -Session $session -ScriptBlock $testTraffic
        if((Snapshot) -ne $base){throw 'Host changed'}
    }

    Start-Connected
    if($ui.HasExited -or !(Get-NetTCPConnection -LocalPort 7890 -State Listen -ErrorAction SilentlyContinue)){throw 'No initial relay'}
    # The outer runner uses PowerShell Direct and retains an independent
    # recovery path if the Windows 11 host is disconnected.
    $env:ST_DISPOSABLE_GUEST='1'
    $expectedAcl=@(Get-VMNetworkAdapterExtendedAcl -VMName $agent|Sort-Object Direction,Weight|Select-Object Direction,Weight,Protocol,Action,LocalIPAddress,RemoteIPAddress,LocalPort,RemotePort|ConvertTo-Json -Compress)
    function Denied-Guest {
        $current=@(Get-VMNetworkAdapterExtendedAcl -VMName $agent|Sort-Object Direction,Weight|Select-Object Direction,Weight,Protocol,Action,LocalIPAddress,RemoteIPAddress,LocalPort,RemotePort|ConvertTo-Json -Compress)
        if(($current -join '') -ne ($expectedAcl -join '')){throw 'VM ACL changed during host toggle'}
        Invoke-Command -Session $session -ScriptBlock {
            $ErrorActionPreference='Continue'
            Clear-DnsClientCache
            if(Resolve-DnsName example.com. -Type A -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue){throw 'DNS while off'}
            $null=& curl.exe --noproxy '*' -fs --max-time 7 https://1.1.1.1/cdn-cgi/trace
            if(!$LASTEXITCODE){throw 'Internet without VPN'}
        }
        Write-Output 'PASS inner Windows guest offline, original Hyper-V ACL unchanged'
    }
    & "$root\GuestWindow.exe" unused x y LockOn
    if($LASTEXITCODE){throw 'Nested host could not arm'}
    Start-Sleep 30
    $null=& curl.exe --noproxy '*' -4 -fs --max-time 8 https://1.1.1.1/cdn-cgi/trace
    if(!$LASTEXITCODE){throw 'Host internet remained available'}
    Denied-Guest
    if(!$ui.HasExited){Set-Content $stop 'stop';if(!$ui.WaitForExit(35000)){throw 'Stopped relay not confirmed'}}
    if($remoteProfile){
        Remove-Item -LiteralPath (Join-Path $credRoot 'profiles.dpapi') -Force
        Start-Connected $true
        Set-Content $stop 'stop'
        if(!$ui.WaitForExit(35000)){throw 'Locked relay not closed'}
        Denied-Guest
    }else{Write-Output 'BLOCKED no protected input for VM-only under host lock'}
    & "$root\GuestWindow.exe" unused x y LockOff
    if($LASTEXITCODE){throw 'Nested host could not disarm'}
    if((Snapshot) -ne $base){throw 'Host baseline not restored'}
    Denied-Guest
    Write-Output 'PASS Windows 11 host lock on/off with isolated VM, host recovered'
    Remove-Item -LiteralPath (Join-Path $credRoot 'profiles.dpapi') -Force
    Start-Connected
    Write-Output 'PASS Windows host active VPN before reboot'
} catch {throw}
