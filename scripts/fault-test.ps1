$ErrorActionPreference='Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Disposable hosted runner required' }
# Start with the actual installer and shipped unattended VM creation script.
$tag=[guid]::NewGuid().ToString('N').Substring(0,8)
$agent="GuardLab$tag"; $agentSwitch='AgentLAN'
$root=Join-Path $env:ProgramFiles 'SecureTunnel Development'
$work=Join-Path $env:RUNNER_TEMP "guard-work-$tag"
New-Item -ItemType Directory -Path $work|Out-Null
$setup=(Resolve-Path .\dot-setup\SecureTunnel-Windows-x64-DEVELOPMENT-Setup.exe).Path
$expected=(Get-Content ($setup+'.sha256') -Raw).Trim()
if($expected -ne 'ee7023fd1e385915ad1311feb3f02bf54aa7cf9037f6b7e81e47a3069a82097e'){throw 'Pinned build mismatch'}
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

    $harness=Join-Path $work 'harness'
    & dotnet publish scripts/guest-window -c Release -r win-x64 --self-contained true "-p:Installed=$root" -o $harness
    if($LASTEXITCODE){throw 'Harness build error'}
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
        $vmrun=Start-Process $windowsPS -ArgumentList $args -PassThru -RedirectStandardOutput $log -RedirectStandardError $err
        $until=(Get-Date).AddMinutes(5)
        do{
            Start-Sleep 5
            if($vmrun.HasExited -or (Get-Date) -ge $until){throw 'Setup waiter not reached'}
        }while(!(Select-String -Path $log -SimpleMatch 'Waiting for the installation' -Quiet))
        $vmBefore=Get-VM -Name $agent
        if($vmBefore.Notes -ne 'SecureTunnel AgentVM v1' -or $vmBefore.State -ne 'Running'){throw 'Managed VM not running'}
        $vmrun.Kill();$vmrun.WaitForExit()
        Write-Output 'Injected setup coordinator exit while Windows Setup was running'
        $opt=@('-NoProfile','-ExecutionPolicy','Bypass','-File',('"'+$vmScript+'"'),'-Action','Resume','-Role','Agent','-Name',$agent,'-InstallTimeoutMinutes','42','-Force')
        $vmrun=Start-Process $windowsPS -ArgumentList $opt -Wait -PassThru -RedirectStandardOutput $log -RedirectStandardError $err
        if($vmBefore.Id -ne (Get-VM -Name $agent).Id){throw 'VM unexpectedly replaced'}
        if(!$vmrun.ExitCode){Write-Output 'PASS resumed interrupted setup on original managed VM ID'}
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
    $failed=@()
    function Check-Offline {
        param([string]$label)
        $ok=Invoke-Command -Session $session -ScriptBlock {
            $ErrorActionPreference='Stop'
            $ip=Get-NetIPAddress -IPAddress 10.77.0.2
            $added=$null;$route=$null
            $orig=@((Get-DnsClientServerAddress -InterfaceIndex $ip.InterfaceIndex -AddressFamily IPv4).ServerAddresses)
            try{
                Set-NetFirewallProfile -Profile Public,Private,Domain -Enabled False
                Set-DnsClientServerAddress -InterfaceIndex $ip.InterfaceIndex -ServerAddresses '8.8.8.8'
                $added=New-NetIPAddress -InterfaceIndex $ip.InterfaceIndex -IPAddress 10.77.0.9 -PrefixLength 24 -SkipAsSource $true
                $route=New-NetRoute -InterfaceIndex $ip.InterfaceIndex -DestinationPrefix '0.0.0.0/1' -NextHop '10.77.0.1' -PolicyStore ActiveStore
                for($attempt=0;$attempt -lt 30;$attempt++){
                    Start-Sleep 1
                    $probeIp=Get-NetIPAddress -InterfaceIndex $ip.InterfaceIndex -IPAddress 10.77.0.9 -ErrorAction SilentlyContinue
                    if($probeIp.AddressState -eq 'Preferred'){break}
                }
                if($probeIp.AddressState -ne 'Preferred'){throw ("Alternate IP not effective "+$probeIp.AddressState)}
                $denied=$true
                foreach($src in '10.77.0.9','10.77.0.2'){
                    foreach($pair in '10.77.0.1:18991','10.77.0.1:445','1.1.1.1:443','8.8.8.8:53'){
                        $c=[Net.Sockets.TcpClient]::new([Net.IPEndPoint]::new([ipaddress]$src,0))
                        try{
                            try{[void]$c.ConnectAsync($pair.Split(':')[0],[int]$pair.Split(':')[1]).Wait(1500)}catch{}
                            if($c.Connected){$denied=$false}
                        }finally{$c.Dispose()}
                    }
                }
                Clear-DnsClientCache
                if(Resolve-DnsName example.com. -Type A -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue){$denied=$false}
                if(Resolve-DnsName tunnel-only.test. -Server 1.1.1.1 -Type A -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue){$denied=$false}
                return $denied
            }finally{
                if($route){Remove-NetRoute -InterfaceIndex $ip.InterfaceIndex -DestinationPrefix '0.0.0.0/1' -NextHop '10.77.0.1' -Confirm:$false -ErrorAction SilentlyContinue}
                if($added){Remove-NetIPAddress -InterfaceIndex $ip.InterfaceIndex -IPAddress 10.77.0.9 -Confirm:$false -ErrorAction SilentlyContinue}
                if($orig.Count){Set-DnsClientServerAddress -InterfaceIndex $ip.InterfaceIndex -ServerAddresses $orig}
                else{Set-DnsClientServerAddress -InterfaceIndex $ip.InterfaceIndex -ResetServerAddresses}
                Set-NetFirewallProfile -Profile Public,Private,Domain -Enabled True
            }
        }
        if(@($ok).Count -ne 1 -or $ok -ne $true){throw 'Denied path unexpectedly reachable'}
        if(!(Get-NetTCPConnection -LocalAddress 10.77.0.1 -LocalPort 18991 -State Listen)){throw 'No positive host listener'}
        if((Snapshot) -ne $base){throw 'Host baseline changed'}
        if(@(Get-VMNetworkAdapterExtendedAcl -VMName $agent).Count -ne 4){throw 'Host ACL changed'}
        Write-Output "PASS $label offline under alternate source IP, gateway, firewall, DNS, routes. Host baseline retained"
    }
    function Start-Connected {
        $script:ready=Join-Path $work (([guid]::NewGuid().ToString('N'))+'.ready')
        $script:stop=Join-Path $work (([guid]::NewGuid().ToString('N'))+'.stop')
        $script:ui=Start-Tool "$root\GuestWindow.exe" ($agent+' "'+$ready+'" "'+$stop+'" Guest') $root
        $profile=@{type='shadowsocks';server='10.77.0.1';server_port=18991;method='aes-256-gcm';password=$key}|ConvertTo-Json -Compress
        $bytes=[Text.Encoding]::UTF8.GetBytes($profile)
        $ui.StandardInput.BaseStream.Write($bytes,0,$bytes.Length)
        $ui.StandardInput.BaseStream.Close()
        $end=(Get-Date).AddSeconds(240)
        while(!$ui.HasExited -and !(Test-Path $ready) -and (Get-Date) -lt $end){Start-Sleep 2}
        if(!(Test-Path $ready)){throw 'No fresh verified UI connection'}
        Invoke-Command -Session $session -ScriptBlock $testTraffic
        if((Snapshot) -ne $base){throw 'Host changed'}
    }
    function Close-Connected {
        if($ui){
            if(!$ui.HasExited){Set-Content $stop 'stop';if(!$ui.WaitForExit(50000)){$ui.Kill();$ui.WaitForExit()}}
            $ui.StandardOutput.ReadToEnd()|Write-Host
            $script:ui=$null
        }
        # The runner has no user profiles. The GUI test always checks a new import.
        Remove-Item -LiteralPath (Join-Path $credRoot 'profiles.dpapi') -Force -ErrorAction SilentlyContinue
        Start-Sleep 6
    }
    try{Check-Offline 'preflight'}catch{$failed+='preflight';Write-Output "FAIL preflight $($_.Exception.Message)"}
    foreach($fault in 'ServiceStop','GuestNIC','GuiCrash','GuestReboot','EngineExit','Manual'){
        Write-Output "START fault $fault"
        try{
            Start-Connected
            Write-Output "PASS $fault initial GUI and fresh data"
            switch($fault){
                'ServiceStop' {Stop-Service SecureTunnelWindows -ErrorAction Stop}
                'GuiCrash' {$ui.Kill();$ui.WaitForExit()}
                'GuestNIC' {
                    $nic=Get-VMNetworkAdapter -VMName $agent
                    $nic|Disconnect-VMNetworkAdapter
                    Start-Sleep 25
                    Connect-VMNetworkAdapter -VMName $agent -SwitchName AgentLAN
                    Start-Sleep 6
                }
                'GuestReboot' {
                    Remove-PSSession $session
                    Restart-VM -Name $agent -Force
                    Start-Sleep 35
                    Open-Guest
                }
                'EngineExit' {
                    Invoke-Command -Session $session -ScriptBlock {
                        $worker=Get-Process sing-box|Where-Object Path -eq 'C:\Program Files\SecureTunnel Guest\sing-box.exe'
                        if(!$worker){throw 'Guest worker missing'}
                        $worker|Stop-Process -Force
                    }
                }
                'Manual' {Close-Connected}
            }
            Start-Sleep 20
            if(Get-NetTCPConnection -LocalAddress 10.77.0.1 -LocalPort 7890 -State Listen -ErrorAction SilentlyContinue){throw 'Relay remained active'}
            Check-Offline $fault
        }catch{
            $failed+=$fault
            Write-Output "FAIL $fault line $($_.InvocationInfo.ScriptLineNumber) $($_.Exception.Message)"
        }finally{
            if($fault -eq 'ServiceStop'){Start-Service SecureTunnelWindows}
            Close-Connected
        }
    }
    if($failed.Count){throw ("Unqualified cases "+($failed -join ', '))}
} finally {
    if($ui -and !$ui.HasExited){$ui.Kill()}
    if($native -and !$native.HasExited){$native.Kill()}
    if($dnsPeer -and !$dnsPeer.HasExited){$dnsPeer.Kill()}
    if($udpJob){Stop-Job $udpJob;Remove-Job $udpJob}
    Get-NetFirewallRule -Group $tag -ErrorAction SilentlyContinue|Remove-NetFirewallRule
    if(Test-Path $root){Remove-Item "$root\GuestWindow.*" -Force -ErrorAction SilentlyContinue}
    if($peer -and !$peer.HasExited){$peer.Kill()}
    if($echoJob){Stop-Job $echoJob;Remove-Job $echoJob}
    if($logPeer -and (Test-Path $logPeer)){Write-Output ("Peer observed connections: "+@(Select-String -Path $logPeer -Pattern 'inbound connection').Count)}
    if($listener -is [Net.Sockets.TcpListener]){$listener.Stop()}
    $guestPassword=$null
    if($session){Remove-PSSession $session -ErrorAction SilentlyContinue}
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
