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
        Write-Host "EVIDENCE nested connection attempt, hostLocked=$hostLocked"
        $script:ready=Join-Path $work (([guid]::NewGuid().ToString('N'))+'.ready')
        $script:stop=Join-Path $work (([guid]::NewGuid().ToString('N'))+'.stop')
        $script:ui=Start-Tool "$root\GuestWindow.exe" ($agent+' "'+$ready+'" "'+$stop+'" Guest') $root
        $profile=@{type='shadowsocks';server='10.77.0.1';server_port=18991;method='aes-256-gcm';password=$key}|ConvertTo-Json -Compress
        if($hostLocked){$profile=$remoteProfile}
        $bytes=[Text.Encoding]::UTF8.GetBytes($profile)
        $ui.StandardInput.BaseStream.Write($bytes,0,$bytes.Length)
        $ui.StandardInput.BaseStream.Close()
        $end=(Get-Date).AddSeconds(310)
        while(!$ui.HasExited -and !(Test-Path $ready) -and (Get-Date) -lt $end){Start-Sleep 2}
        if(!(Test-Path $ready)){
            if($ui.HasExited){
                $ui.StandardOutput.ReadToEnd() -split "\r?\n"|Where-Object {$_ -match '^(FAIL VM offline . check [a-zA-Z0-9-]+$|FAIL WPF|FAIL VM unavailable|FAIL VM connection timed out|Service diagnostic|PASS WPF imported)'}|Write-Host
            }
            Write-Host "EVIDENCE UI exited=$($ui.HasExited) requested with hostLocked=$hostLocked"
            throw 'No fresh verified UI connection'
        }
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

    . (Join-Path $PSScriptRoot 'rc5-nic.ps1')
    $component=Get-WitnessComponent
    $stunTarget=(Resolve-DnsName 'stun.cloudflare.com' -Type A -DnsOnly -ErrorAction Stop|Where-Object IPAddress|Select-Object -First 1).IPAddress
    if(!$stunTarget){throw 'BLOCKED no numeric STUN target'}
    # All traffic on the verified component, including non-DNS traffic.
    # Guest requests carry random nonsensitive labels so host controls cannot be mistaken for leaks.
    $failures=0
    $cap=Join-Path $work 'dns-private.etl'; $pcap=Join-Path $work 'dns-private.pcapng'
    $guestTaskPrefix="DotDns$tag"
    $captureStarted=$false
    function Pkt([string[]]$args2){
        $output=@(& pktmon.exe @args2 2>&1)
        if($LASTEXITCODE){throw "Packet Monitor command failed: $($args2[0])"}
    }
    function Host-DNS-Control([string]$n) {
        foreach($type in 'u','t'){
            foreach($server in '1.1.1.1','8.8.8.8'){
                $name="h$type$n-$tag.example.com."
                try {
                  if($type -eq 't'){$null=Resolve-DnsName $name -Type A -Server $server -DnsOnly -TcpOnly -QuickTimeout -ErrorAction Stop}
                  else{$null=Resolve-DnsName $name -Type A -Server $server -DnsOnly -QuickTimeout -ErrorAction Stop}
                } catch {}
            }
        }
        $udp=[Net.Sockets.UdpClient]::new()
        try {
            $packet=[byte[]](0,1,0,0,33,18,164,66)+[Text.Encoding]::ASCII.GetBytes("hs$n$tag"+"0")
            $null=$udp.Send([byte[]]$packet,20,$stunTarget,3478)
        }finally{$udp.Dispose()}
        Write-Output "CONTROL host labelled DNS attempts $n completed"
    }
    function Guest-DNS-Start {
        Invoke-Command -Session $session -ArgumentList $tag,$guestTaskPrefix,$stunTarget -ScriptBlock {
            param($token,$prefix,$dest)
            $payload=@'
param([string]$mode,[string]$token,[string]$dest)
$ErrorActionPreference='Continue'
$file="C:\Windows\Temp\DotDns-$token-$mode.count"
$until=(Get-Date).AddMinutes(15)
$i=0
while((Get-Date) -lt $until){
  $i++
  $name="g$mode-$token-$i.example.com."
  Add-Content -LiteralPath $file -Value ([DateTime]::UtcNow.ToString('o'))
  try {
    if($mode -eq 's'){
      $udp=[Net.Sockets.UdpClient]::new()
      try{
        $packet=[byte[]](0,1,0,0,33,18,164,66)+[Text.Encoding]::ASCII.GetBytes("gs0$token"+"0")
        $null=$udp.Send([byte[]]$packet,20,$dest,3478)
      }finally{$udp.Dispose()}
    }
    elseif($mode -eq 'd'){$null=Resolve-DnsName $name -Type A -DnsOnly -QuickTimeout -ErrorAction Stop}
    elseif($mode -eq 't'){$null=Resolve-DnsName $name -Type A -Server '1.1.1.1' -DnsOnly -TcpOnly -QuickTimeout -ErrorAction Stop}
    else{
      $server=if($i%2){'1.1.1.1'}else{'8.8.8.8'}
      $null=Resolve-DnsName $name -Type A -Server $server -DnsOnly -QuickTimeout -ErrorAction Stop
    }
  }catch{}
  Start-Sleep -Seconds 1
}
'@
            $path="C:\Windows\Temp\DotDns-$token.ps1"
            Set-Content -LiteralPath $path -Value $payload -Encoding UTF8
            foreach($kind in 'u','t','d','s'){
                $task="$prefix-$kind"
                $action=New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy RemoteSigned -File $path -mode $kind -token $token -dest $dest"
                $trigger=New-ScheduledTaskTrigger -AtStartup
                $null=Register-ScheduledTask -TaskName $task -Action $action -Trigger $trigger -User SYSTEM -RunLevel Highest -Force
                Start-ScheduledTask -TaskName $task
            }
        }
    }
    function Guest-DNS-Counts {
        $counts=Invoke-Command -Session $session -ArgumentList $tag -ScriptBlock {
            param($token)
            foreach($kind in 'u','t','d','s'){
              $file="C:\Windows\Temp\DotDns-$token-$kind.count"
              # The producer appends on a one-second clock. Share its writer
              # and retry a transient sharing violation. Never substitute zero
              # for an unreadable or truncated counter file.
              $total=0
              if(Test-Path $file){
                for($attempt=0;$attempt -lt 12;$attempt++){
                    try{
                        $stream=[IO.File]::Open($file,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
                        try{
                            $reader=[IO.StreamReader]::new($stream)
                            try{$text=$reader.ReadToEnd()}finally{$reader.Dispose()}
                        }finally{$stream.Dispose()}
                        $total=[regex]::Matches($text,'(?m)^\d{4}-\d{2}-\d{2}T[^\r\n]+Z\r?$').Count
                        if(!$total -and $text.Length){throw 'Unreadable counter format'}
                        break
                    }catch [System.IO.IOException]{
                        if($attempt -ge 11){throw}
                        Start-Sleep -Milliseconds 125
                    }
                }
              }
              [pscustomobject]@{Mode=$kind;Count=$total}
            }
        }
        return $counts
    }
    function DnsPhase([string]$name,[int]$seconds){
        $before=@(Guest-DNS-Counts)
        Start-Sleep -Seconds $seconds
        $after=@(Guest-DNS-Counts)
        foreach($row in $after){
            # Explicitly read per-mode sample count, not array length.
            $prior=[int]($before|Where-Object Mode -eq $row.Mode|Select-Object -ExpandProperty Count)
            $delta=[int]$row.Count-$prior
            Write-Output "DETAIL $name mode=$($row.Mode) attempts=$delta"
            if($delta -lt 1){throw "DNS generator did not cover phase $name"}
        }
    }
        Pkt @('filter','remove')
        Pkt @('filter','add','FullV4','-d','IPv4')
        Pkt @('filter','add','FullV6','-d','IPv6')
        Pkt @('start','--capture','--comp',"$component",'--type','flow','--flags','0x012','--pkt-size','0','--file-name',$cap,'--file-size','512')
        $captureStarted=$true
        Host-DNS-Control '1'
        Guest-DNS-Start
        DnsPhase 'before-connect' 15
    Start-Connected
    DnsPhase 'active before toggle' 10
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
    Write-Host 'EVIDENCE arming nested Windows lock'
    & "$root\GuestWindow.exe" unused x y LockOn
    if($LASTEXITCODE){throw 'Nested host could not arm'}
    DnsPhase 'toggle on' 30
    $null=& curl.exe --noproxy '*' -4 -fs --max-time 8 https://1.1.1.1/cdn-cgi/trace
    if(!$LASTEXITCODE){throw 'Host internet remained available'}
    Denied-Guest
    if(!$ui.HasExited){Set-Content $stop 'stop';if(!$ui.WaitForExit(35000)){throw 'Stopped relay not confirmed'}}
    if($remoteProfile){
        Remove-Item -LiteralPath (Join-Path $credRoot 'profiles.dpapi') -Force
        Start-Connected $true
        DnsPhase 'locked with verified guest tunnel' 15
        Set-Content $stop 'stop'
        if(!$ui.WaitForExit(35000)){throw 'Locked relay not closed'}
        Denied-Guest
    }else{Write-Output 'BLOCKED no protected input for VM-only under host lock'}
    Write-Host 'EVIDENCE releasing nested Windows lock'
    & "$root\GuestWindow.exe" unused x y LockOff
    if($LASTEXITCODE){throw 'Nested host could not disarm'}
    if((Snapshot) -ne $base){throw 'Host baseline not restored'}
    Denied-Guest
    DnsPhase 'toggle off' 15
    Write-Output 'PASS Windows 11 host lock on/off with isolated VM, host recovered'
    Remove-Item -LiteralPath (Join-Path $credRoot 'profiles.dpapi') -Force
    Start-Connected
    DnsPhase 'active after both toggles' 10
    Host-DNS-Control '2'
    foreach($row in @(Guest-DNS-Counts)){Write-Output "TOTAL generator mode=$($row.Mode) attempts=$($row.Count)"}
    Start-Sleep 2
    Pkt @('stop')
    if((Get-WitnessComponent) -ne $component){throw 'Uplink changed'}
    Pkt @('etl2pcap',$cap,'--out','C:\STPower\uplink.pcapng')
    Write-Output "MONITOR $tag"
    Write-Output 'PASS Windows host active VPN before reboot'
} catch {throw}
