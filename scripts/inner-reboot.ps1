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
    $args=@('-NoProfile','-File',('"'+$vmScript+'"'),'-Action','Create','-Role','Agent','-Name',$agent,'-IsoPath',('"'+$iso+'"'),'-MemoryGB','4','-DiskGB','64','-CpuCount','2','-SwitchName',$agentSwitch,'-Unattended','-ImageIndex',[string]$index,'-InstallTimeoutMinutes','61','-Force')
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
    $external=Test-Path C:\STPower\test-peer.dpapi
    $addr='10.77.0.1'
    if($external){
        $addr='10.243.18.1'
        $data=ConvertTo-SecureString (Get-Content 'C:\STPower\test-peer.dpapi' -Raw).Trim()
        Remove-Item 'C:\STPower\test-peer.dpapi'
        $pub,$uuid=([pscredential]::new('lab',$data)).GetNetworkCredential().Password.Split(' ')
        Write-Output 'OBSERVED selected peer outside Win11 VM host'
    }else{Write-Output 'OBSERVED selected original independent audit fixture'}
              Test-Fixture
              $controlPort=0
              $portProbe=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
              $portProbe.Start()
              try{$controlPort=$portProbe.LocalEndpoint.Port}finally{$portProbe.Stop()}
              $controlConfig=@{
                  log=@{disabled=$true}
                  inbounds=@(@{type='socks';tag='probe';listen='127.0.0.1';listen_port=$controlPort})
                  outbounds=@(@{type='vless';tag='test';server=$addr;server_port=18992;uuid=$uuid;tls=@{enabled=$true;server_name='cloudflare-dns.com';utls=@{enabled=$true;fingerprint='chrome'};reality=@{enabled=$true;public_key=$pub;short_id='aabbccdd'}}})
                  route=@{final='test'}
              }
              $controlProc=$null
              try{
                  $controlProc=Start-Tool $engine 'run -c stdin' $root
                  $controlBytes=[Text.Encoding]::UTF8.GetBytes(($controlConfig|ConvertTo-Json -Compress -Depth 12))
                  $controlProc.StandardInput.BaseStream.Write($controlBytes,0,$controlBytes.Length)
                  $controlProc.StandardInput.BaseStream.Close()
                  for($i=0;$i -lt 25;$i++){
                      if($controlProc.HasExited -or (Get-NetTCPConnection -LocalPort $controlPort -State Listen -ErrorAction SilentlyContinue)){break}
                      Start-Sleep -Milliseconds 400
                  }
                  $controlReady=(!$controlProc.HasExited -and [bool](Get-NetTCPConnection -LocalPort $controlPort -State Listen -ErrorAction SilentlyContinue))
                  Write-Output ("OBSERVED independent VLESS SOCKS listener="+$controlReady)
                  $controlOK=$false
                  if($controlReady){
                      for($a=0;$a -lt 2 -and !$controlOK;$a++){
                          $trace=@(& curl.exe -4 -fs --noproxy 'unused.invalid' --proxy "socks5h://127.0.0.1:$controlPort" --max-time 8 https://1.1.1.1/cdn-cgi/trace 2>$null)
                          $controlOK=($LASTEXITCODE -eq 0 -and [bool]($trace -match '^ip='))
                      }
                  }
                  Write-Output ("OBSERVED independent VLESS HTTPS through fixture="+$controlOK)
              }catch{
                  Write-Output 'OBSERVED independent VLESS control exception'
              }finally{
                  if($controlProc){if(!$controlProc.HasExited){$controlProc.Kill();$null=$controlProc.WaitForExit(5000)};$controlProc.Dispose()}
                  $controlConfig=$null;$controlBytes=$null;$trace=$null
              }
    if(!$controlOK){throw 'STCHECK-CONTROL'}
    $profile="vless://${uuid}@${addr}:18992?type=tcp&security=reality&sni=cloudflare-dns.com&fp=chrome&pbk=${pub}&sid=aabbccdd#synthetic-vless"
    Copy-Item C:\STPower\roots.pem -ToSession $session -Destination C:\Windows\Temp\witness.pem
    function Guard-Snapshot {
        Get-VMNetworkAdapterExtendedAcl -VMName $agent|Sort-Object Direction,Weight|Select-Object Direction,Weight,Protocol,Action,LocalIPAddress,RemoteIPAddress,LocalPort,RemotePort|ConvertTo-Json -Compress
    }
    $expectedAcl=Guard-Snapshot
    function Confirm-Host {
        if((Guard-Snapshot) -cne $expectedAcl){throw 'STCHECK-ACL'}
        if((Snapshot) -ne $base){throw 'Host changed'}
        Write-Output 'PASS Windows 11 host public IP, DNS, routes and guest ACL unchanged'
    }
    # This independent shell in the inner guest does not query the application's
    # status or its verification program. Only booleans leave the observer.
    $observe={
        param($external,$original,$active)
        $ErrorActionPreference='SilentlyContinue'
        $tun=[bool](Get-NetAdapter STGuest|Where-Object Status -eq Up)
        $worker=[bool](Get-Process sing-box)
        $route=[bool](Get-NetRoute -InterfaceAlias STGuest -AddressFamily IPv4)
        $https=$false;$match=$false;$via=$false;$dns=$false
        if($worker -or $tun -or $active){
            $url='https://1.1.1.1/cdn-cgi/trace'
            $opt=@('--noproxy','*','-4','--max-time','6','-fs','--ssl-no-revoke','--cacert','C:\Windows\Temp\witness.pem')
            $result=@(& curl.exe @opt $url 2>$null) -match '^ip='
            $https=($LASTEXITCODE -eq 0 -and [bool]$result)
            $match=$https -and $original.Contains([string]$result[0])
            if($external -and $https){
                # This unrouted destination exists solely on the test VLESS server.
                $alias=@(& curl.exe @opt --connect-to '1.1.1.1:443:198.18.11.7:18443' $url 2>$null) -match '^ip='
                $via=($LASTEXITCODE -eq 0 -and [bool]$alias -and $alias[0] -eq $result[0])
            }
            Clear-DnsClientCache
            $query=if($external){'example.com.'}else{'tunnel-only.test.'}
            $answer=Resolve-DnsName $query -Type A -Server 1.1.1.1 -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue
            $dns=[bool]($answer|Where-Object {$_.IPAddress -and ($external -or $_.IPAddress -eq '198.18.11.7')})
        }
        [pscustomobject]@{Worker=$worker;Tun=$tun;Route=$route;HTTPS=$https;DNS=$dns;SameNAT=$match;Mapped=$via}
    }
    $offline={
        $ErrorActionPreference='Stop'
        $dir='C:\Program Files\SecureTunnel Guest'
        if(Get-Process sing-box,SecureTunnel.Profiles -ErrorAction SilentlyContinue){throw 'STCHECK-ORPHAN'}
        if(Get-NetAdapter -Name STGuest -ErrorAction SilentlyContinue|Where-Object Status -eq Up){throw 'STCHECK-ADAPTER'}
        if(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -NextHop '10.77.0.1' -ErrorAction SilentlyContinue){throw 'STCHECK-ROUTE'}
        if(Get-ChildItem $dir -File -ErrorAction SilentlyContinue|Where-Object Extension -in '.pid','.zip','.route','.probe','.run'){throw 'STCHECK-FILES'}
        if((Get-CimInstance Win32_ComputerSystem).Model -ne 'Virtual Machine'){throw 'STCHECK-LAB'}
        $ip=Get-NetIPAddress -IPAddress 10.77.0.2
        $r=$null
        try{
            Set-NetFirewallProfile -Profile Public,Private,Domain -Enabled False
            if(Get-NetFirewallProfile|Where-Object Enabled -eq True){throw 'STCHECK-FIREWALL'}
            Set-DnsClientServerAddress -InterfaceIndex $ip.InterfaceIndex -ServerAddresses '8.8.8.8'
            $r=New-NetRoute -InterfaceIndex $ip.InterfaceIndex -DestinationPrefix '1.1.1.1/32' -NextHop '10.77.0.1' -PolicyStore ActiveStore
            foreach($test in @('10.77.0.1:18991','10.77.0.1:7890','1.1.1.1:443','8.8.8.8:53')){
                $tcp=[Net.Sockets.TcpClient]::new()
                try{
                    try{[void]$tcp.ConnectAsync($test.Split(':')[0],[int]$test.Split(':')[1]).Wait(2000)}catch{}
                    if($tcp.Connected){throw 'STCHECK-DIRECT'}
                }finally{$tcp.Dispose()}
            }
            Clear-DnsClientCache
            if(Resolve-DnsName example.com. -Type A -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue){throw 'STCHECK-DNS'}
            $null=& curl.exe --noproxy '*' -4 --max-time 5 -fs --ssl-no-revoke --cacert C:\Windows\Temp\witness.pem https://1.1.1.1/cdn-cgi/trace
            if(!$LASTEXITCODE){throw 'STCHECK-HTTPS'}
        }finally{
            if($r){$r|Remove-NetRoute -Confirm:$false}
            Set-NetFirewallProfile -Profile Public,Private,Domain -Enabled True
            Set-DnsClientServerAddress -InterfaceIndex $ip.InterfaceIndex -ResetServerAddresses
        }
        Write-Output 'PASS guest offline despite admin disabling guest firewall, changing DNS and adding route'
    }
    function Confirm-Offline {
        Start-Sleep 3
        if(Get-Process SecureTunnel.Relay -ErrorAction SilentlyContinue){throw 'STCHECK-RELAY'}
        if(Get-NetTCPConnection -LocalPort 7890 -State Listen -ErrorAction SilentlyContinue){throw 'STCHECK-PORT'}
        if(!(Get-NetTCPConnection -LocalPort 18991 -State Listen -ErrorAction SilentlyContinue)){throw 'STCHECK-WITNESS'}
        Invoke-Command -Session $session -ScriptBlock $offline
        Confirm-Host
        Write-Output 'PASS relay, engine, temp files and guest default route retired'
    }
    function Measure-Connect([string]$mode) {
        Write-Output "OBSERVED starting $mode"
        $ready=Join-Path $work "$mode.ready";$stop=Join-Path $work "$mode.stop"
        $kind=if($mode -eq 'first'){'Guest'}else{'Reuse'}
        if($kind -eq 'Silent'){
            # Accept TCP on the isolated lab service address. No VLESS or
            # TLS bytes are returned, so the real gateway must time out.
            $silent=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Parse('10.77.0.1'),18994)
            $silent.Start(64)
            $profile=$profile.Replace(':18992?',':18994?')
        }
        $ui=Start-Tool "$root\GuestWindow.exe" ($agent+' "'+$ready+'" "'+$stop+'" '+$kind) $root
        $uiOut=$ui.StandardOutput.ReadToEndAsync()
        $uiErr=$ui.StandardError.ReadToEndAsync()
        $watch=[Diagnostics.Stopwatch]::StartNew()
        $observed=$false
        $lines=@()
        try{
            if($kind -eq 'Guest'){
                $bytes=[Text.Encoding]::UTF8.GetBytes($profile)
                $ui.StandardInput.BaseStream.Write($bytes,0,$bytes.Length)
                [Array]::Clear($bytes,0,$bytes.Length)
            }
            $ui.StandardInput.BaseStream.Close()
            $last=''
            while(!$ui.HasExited -and !(Test-Path $ready) -and $watch.Elapsed.TotalSeconds -lt 480){
                $m=Invoke-Command -Session $session -ArgumentList $external,$base,$false -ScriptBlock $observe
                $pending=!$ui.HasExited -and !(Test-Path $ready)
                $state="worker=$($m.Worker) adapter=$($m.Tun) route=$($m.Route) HTTPS=$($m.HTTPS) DNS=$($m.DNS) pending=$pending"
                if($state -ne $last){
                    Write-Output ("OBSERVED "+$mode+" seconds="+[int]$watch.Elapsed.TotalSeconds+" "+$state)
                    $last=$state
                }
                if($m.HTTPS -and $pending){$observed=$true}
                Start-Sleep -Milliseconds 500
            }
            if($observed){Write-Output 'PASS independent guest HTTPS while Connect pending'}
            else{Write-Output 'BLOCKED no successful independent guest HTTPS sample completed before the UI verdict'}
            if(Test-Path $ready){
                Write-Output ("PASS WPF verified "+$mode+" seconds="+[int]$watch.Elapsed.TotalSeconds)
                if($mode -eq 'dns-loss'){throw 'STCHECK-FALSE-READY'}
                if($ui.HasExited -or !(Get-NetTCPConnection -LocalPort 7890 -State Listen -ErrorAction SilentlyContinue)){throw 'STCHECK-RELAY'}
                $m=Invoke-Command -Session $session -ArgumentList $external,$base,$true -ScriptBlock $observe
                Write-Output "OBSERVED active HTTPS=$($m.HTTPS) DNS=$($m.DNS) sharedNAT=$($m.SameNAT) peerMapping=$($m.Mapped)"
                if(!$m.HTTPS -or !$m.DNS -or !$m.Route -or !$m.Tun -or !$m.Worker){throw 'STCHECK-TRAFFIC'}
                if($external){
                    if(!$m.Mapped){throw 'STCHECK-MAPPING'}
                    Write-Output 'PASS external server-only destination returned HTTPS trace with matching IP'
                }else{Invoke-Command -Session $session -ScriptBlock $testTraffic}
                if($m.SameNAT){Write-Output 'BLOCKED both peers have the same upstream public NAT, no distinct public exit test'}
                Invoke-Command -Session $session -ScriptBlock {
                    $ErrorActionPreference='Stop'
                    $tcp=[Net.Sockets.TcpClient]::new()
                    try{
                        Set-NetFirewallProfile -Profile Public,Private,Domain -Enabled False
                        if(Get-NetFirewallProfile|Where-Object Enabled -eq True){throw 'STCHECK-FIREWALL'}
                        try{[void]$tcp.ConnectAsync('10.77.0.1',18991).Wait(2000)}catch{}
                        if($tcp.Connected){throw 'STCHECK-LAN'}
                        $null=& curl.exe --noproxy '*' -4 --max-time 7 -fs --ssl-no-revoke --cacert C:\Windows\Temp\witness.pem https://1.1.1.1/cdn-cgi/trace
                        if($LASTEXITCODE){throw 'STCHECK-TAMPER'}
                        Write-Output 'PASS active guest HTTPS and non-relay listener denied with guest firewall disabled'
                    }finally{
                        $tcp.Dispose()
                        Set-NetFirewallProfile -Profile Public,Private,Domain -Enabled True
                    }
                }
                Confirm-Host
                Set-Content -LiteralPath $stop -Value done
            }
        }finally{
            if(!$ui.HasExited){Set-Content -LiteralPath $stop -Value done}
            if(!$ui.WaitForExit(55000)){$ui.Kill();throw 'STCHECK-WPF-TIMEOUT'}
            $lines=$uiOut.Result -split '[\r\n]+'
            foreach($line in $lines){
                if($line -match '^(STAGE |PASS WPF |PASS installed WPF |FAIL (VM|WPF))'){Write-Output "OBSERVED $line"}
            }
            $code=$ui.ExitCode
            Write-Output "OBSERVED $mode UI exit=$code"
            $ui.Dispose()
            Confirm-Offline
        }
        if($mode -eq 'dns-loss'){
            if($code -ne 3 -or !($lines -match 'HTTPS ok .* DNS (failed|timeout)')){throw 'STCHECK-DNS-VERDICT'}
            Write-Output 'PASS DNS outage rejected despite guest HTTPS success'
        }elseif($code -or !(Test-Path $ready)){throw 'STCHECK-VERIFICATION'}
    }
    Confirm-Offline
    Measure-Connect first
    Measure-Connect reconnect
    if(!$external){
        $dnsPeer.Kill()
        if(!$dnsPeer.WaitForExit(5000)){throw 'STCHECK-INJECTION'}
        Measure-Connect dns-loss
    }
    Write-Output 'PASS verified reconnect and final fail-closed checks'
} finally {
    if($session){Remove-PSSession $session -ErrorAction SilentlyContinue}
    foreach($p in @($dnsPeer,$peer)){if($p -and !$p.HasExited){$p.Kill()}}
    Get-NetFirewallRule -Group $tag -ErrorAction SilentlyContinue|Remove-NetFirewallRule
    foreach($j in @($echoJob,$udpJob)){if($j){Remove-Job -Job $j -Force -ErrorAction SilentlyContinue}}
}
