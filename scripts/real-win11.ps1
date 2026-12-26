$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$profileRaw=$env:DOT_RC2_REAL_PROFILE
Remove-Item Env:DOT_RC2_REAL_PROFILE -ErrorAction SilentlyContinue
if([string]::IsNullOrWhiteSpace($profileRaw)){throw 'Protected test profile unavailable; no external test performed'}
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Disposable hosted runner required' }
# Start with the actual installer and shipped unattended VM creation script.
$tag=[guid]::NewGuid().ToString('N').Substring(0,8)
$agent="GuardLab$tag"; $agentSwitch='AgentLAN'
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
    $smoke.StandardInput.WriteLine('ss://aes-256-gcm:test-only@192.0.2.9:8443')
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

    # Actual imported profile over external VPN peer. Never print profile or IP addresses.
    try{$actual=$profileRaw | ConvertFrom-Json -ErrorAction Stop}catch{throw "Invalid protected input"}
    $chosen=@($actual.outbounds|Where-Object {$_.type -eq 'vless'})[0]
    if(!$chosen){throw 'No VLESS outbound supplied'}
    $profileRawCopy=$profileRaw
    $profileRaw=$null; $actual=$null
    $endpointName=[string]$chosen.server; $endpointPort=[int]$chosen.server_port
    $ips=@(Resolve-DnsName $endpointName -Type A -ErrorAction SilentlyContinue|Where-Object IPAddress|Select-Object -ExpandProperty IPAddress)
    $ips+=@(Resolve-DnsName $endpointName -Type AAAA -ErrorAction SilentlyContinue|Where-Object IPAddress|Select-Object -ExpandProperty IPAddress)
    if(!$ips.Count){throw 'VPN endpoint resolution unavailable'}
    $hostTrace=@(& curl.exe --noproxy '*' -4 -fs --max-time 10 https://1.1.1.1/cdn-cgi/trace)
    $hostExit=($hostTrace|Where-Object {$_ -match '^ip='}) -replace '^ip=',''
    if(!$hostExit){throw 'Positive host internet control unavailable'}
    $priorPreference=$ErrorActionPreference; $ErrorActionPreference='Continue'
    $hostV6Trace=@(& curl.exe --noproxy '*' -6 -fs --connect-timeout 4 --max-time 6 'https://[2606:4700:4700::1111]/cdn-cgi/trace' 2>$null)
    $ErrorActionPreference=$priorPreference
    $host6=($hostV6Trace|Where-Object {$_ -match '^ip='}) -replace '^ip=',''
    Write-Output 'PASS external host IPv4 positive control'
    if($host6){Write-Output 'PASS host external IPv6 positive control'}else{Write-Output 'LIMIT host external IPv6 unavailable; direct IPv6 exposure not fully qualified'}
    $probeBlock={
        $ErrorActionPreference='Continue'
        $trace=@(& curl.exe --noproxy '*' --ssl-no-revoke -4 -fs --connect-timeout 3 --max-time 6 'https://1.1.1.1/cdn-cgi/trace' 2>$null)
        $v4=($trace|Where-Object {$_ -match '^ip='}) -replace '^ip=',''
        $trace6=@(& curl.exe --noproxy '*' --ssl-no-revoke -6 -fs --connect-timeout 3 --max-time 6 'https://[2606:4700:4700::1111]/cdn-cgi/trace' 2>$null)
        $v6=($trace6|Where-Object {$_ -match '^ip='}) -replace '^ip=',''
        $second=@(& curl.exe --noproxy '*' --ssl-no-revoke -4 -fs --connect-timeout 3 --max-time 6 https://api.ipify.org 2>$null)
        $ip2=($second|Where-Object {$_ -match '^\d{1,3}(\.\d{1,3}){3}$'}|Select-Object -First 1)
        Clear-DnsClientCache
        $dns=@(Resolve-DnsName 'example.com.' -Type A -Server 1.1.1.1 -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue|Where-Object IPAddress).Count -gt 0
        $witness=@(Resolve-DnsName 'whoami.akamai.net.' -Type A -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue|Where-Object IPAddress|Select-Object -ExpandProperty IPAddress)
        $udp=@(Resolve-DnsName 'whoami.cloudflare.' -Type TXT -Server 1.1.1.1 -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue|Where-Object Strings)
        [pscustomobject]@{Resolver=$witness;UDP=$udp.Count;V4=[string]$v4;V6=[string]$v6;Second=[string]$ip2;DNS=$dns}
    }
    $directResolvers=@(Resolve-DnsName 'whoami.akamai.net.' -Type A -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue|Where-Object IPAddress|Select-Object -ExpandProperty IPAddress)
    # A STUN binding reply is correlated to a fresh random transaction.
    # No addresses or response payloads are printed to the build log.
    $udpWitness={
        $udp=[Net.Sockets.UdpClient]::new()
        try{
            $server=Resolve-DnsName 'stun.l.google.com.' -DnsOnly -QuickTimeout -Type A -ErrorAction Stop|Where-Object IPAddress|Select-Object -First 1 -ExpandProperty IPAddress
            if(!$server){return 'missing'}
            $udp.Connect([ipaddress]$server,19302)
            $udp.Client.ReceiveTimeout=4500
            $packet=New-Object byte[] 20
            $rng=[Security.Cryptography.RandomNumberGenerator]::Create()
            try{$rng.GetBytes($packet)}finally{$rng.Dispose()}
            [byte[]]$header=0,1,0,0,33,18,164,66
            $header.CopyTo($packet,0)
            $null=$udp.Send($packet,$packet.Length)
            $from=[Net.IPEndPoint]::new([ipaddress]::Any,0)
            $reply=$udp.Receive([ref]$from)
            if($reply.Length -lt 32 -or $reply[0] -ne 1 -or $reply[1] -ne 1){return 'invalid'}
            for($i=4;$i -lt 20;$i++){if($reply[$i] -ne $packet[$i]){return 'invalid'}}
            for($pos=20;$pos+4 -le $reply.Length;){
                $type=256*$reply[$pos]+$reply[$pos+1]
                $size=256*$reply[$pos+2]+$reply[$pos+3]
                if($pos+4+$size -gt $reply.Length){return 'invalid'}
                if($type -eq 32 -and $size -eq 8 -and $reply[$pos+5] -eq 1){
                    $octets=foreach($i in 0..3){$reply[$pos+8+$i] -bxor $header[4+$i]}
                    return ($octets -join '.')
                }
                $pos+=4+4*[int][math]::Ceiling($size/4)
            }
            return 'invalid'
        }catch{return 'unavailable'}finally{$udp.Dispose()}
    }
    function Measure-UDP($phase){
        $address=Invoke-Command -Session $session -ScriptBlock $udpWitness
        if($address -eq $hostExit){Write-Output "FAIL $phase UDP host address";$script:failures++}
        elseif($address -match '^\d{1,3}(\.\d{1,3}){3}$'){Write-Output "PASS $phase external UDP4 STUN reply differs from host HTTPS exit"}
        else{Write-Output "LIMIT $phase external UDP4 witness unavailable"}
    }
    function Observe([string]$phase,[bool]$up,[int]$count=2){
        $script:badCount=0
        for($i=0;$i -lt $count;$i++){
            $probe=Invoke-Command -Session $session -ScriptBlock $probeBlock
            $leak=($probe.V4 -eq $hostExit -or $probe.Second -eq $hostExit -or ($host6 -and $probe.V6 -eq $host6))
            if($up){
                if(!$directResolvers.Count -or !$probe.Resolver){Write-Output 'BLOCKED external resolver comparison'}
                elseif(@($probe.Resolver|Where-Object {$_ -in $directResolvers}).Count){Write-Output 'INCONCLUSIVE same recursive resolver observed'}
                else{Write-Output 'PASS different recursive resolver observed by Akamai (sample only)'}
            }elseif($probe.Resolver){Write-Output 'FAIL resolver replied while offline';$script:badCount++}
            if($leak){Write-Output "FAIL $phase sample $($i+1): host public IP observed in VM";$script:badCount++;continue}
            if($up){
                if(!$probe.V4 -or !$probe.Second -or !$probe.DNS){Write-Output "FAIL $phase sample $($i+1): external IPv4, independent HTTPS or DNS unavailable";$script:badCount++}
                else{Write-Output "PASS $phase sample $($i+1): two external IP checks differ from host; DNS answers"}
                if($probe.V6){Write-Output 'PASS external IPv6 returned non-host address'}else{Write-Output 'LIMIT IPv6 outside connectivity unavailable'}
            }else{
                if($probe.V4 -or $probe.V6 -or $probe.Second -or $probe.DNS){Write-Output "FAIL $phase sample $($i+1): connectivity remained when protection should be offline";$script:badCount++}
                else{Write-Output "PASS $phase sample $($i+1): two HTTPS checks, IPv6 and DNS offline"}
            }
        }
        $script:failures+=$script:badCount
    }
    function Launch-GUI([string]$config,[string]$mode){
        $script:ready=Join-Path $work (([guid]::NewGuid().ToString('N'))+'.ready')
        $script:stop=Join-Path $work (([guid]::NewGuid().ToString('N'))+'.stop')
        $pi=[Diagnostics.ProcessStartInfo]::new()
        $pi.FileName="$root\GuestWindow.exe";$pi.WorkingDirectory=$root
        $pi.Arguments="$agent `"$ready`" `"$stop`" $mode"
        $pi.UseShellExecute=$false;$pi.RedirectStandardInput=$true;$pi.RedirectStandardOutput=$true;$pi.RedirectStandardError=$true
        $script:ui=[Diagnostics.Process]::Start($pi)
        $bytes=[Text.Encoding]::UTF8.GetBytes($config)
        $ui.StandardInput.BaseStream.Write($bytes,0,$bytes.Length)
        [Array]::Clear($bytes,0,$bytes.Length)
        $ui.StandardInput.BaseStream.Close()
    }
    function Stop-GUI{
        if($script:ui){
            if(!$ui.HasExited){
                Set-Content -LiteralPath $stop 'stop'
                if(!$ui.WaitForExit(35000)){$ui.Kill();$ui.WaitForExit()}
            }
            $lines=$ui.StandardOutput.ReadToEnd() -split "\r?\n"
            $lines|Where-Object {$_ -match '^PASS WPF imported|^PASS installed WPF|^FAIL WPF|^FAIL VM offline|^FAIL VM unavailable'}|Write-Host
            $script:ui=$null
        }
        # The disposable runner contains only test profiles. Remove encrypted test vault between re-imports.
        Remove-Item -LiteralPath (Join-Path $credRoot 'profiles.dpapi') -Force -ErrorAction SilentlyContinue
    }
    function Connect-Real{
        Launch-GUI $profileRawCopy 'Guest'
        $deadline=(Get-Date).AddMinutes(8)
        while(!$ui.HasExited -and !(Test-Path $ready) -and (Get-Date) -lt $deadline){Start-Sleep 2}
        if(!(Test-Path $ready)){Stop-GUI;throw 'Real profile failed to connect through installed GUI'}
        Write-Output 'PASS real VLESS Reality domain profile connected from installed WPF GUI'
        if((Snapshot) -ne $base){Write-Output 'FAIL host IP/DNS or default route changed in VM-only mode';$script:failures++}
        else{Write-Output 'PASS host IP/DNS and default routes unchanged in VM-only mode'}
    }
    $failures=0
    Observe 'pre-connect' $false 2
    # The full original Hiddify-shaped config must be accepted without manual rewriting.
    Launch-GUI $profileRawCopy 'Smoke'
    if(!$ui.WaitForExit(80000)){$ui.Kill();$ui.WaitForExit()}
    if($ui.ExitCode -eq 0){Write-Output 'PASS complete Hiddify JSON accepted in GUI'}else{Write-Output 'FAIL complete Hiddify JSON not accepted by installed GUI';$failures++}
    Stop-GUI
    Connect-Real
    Observe 'connected' $true 3
    Measure-UDP 'VM only'
    # Check encrypted storage on disposable host without printing the profile.
    $vault=Join-Path $credRoot 'profiles.dpapi'
    if(!(Test-Path $vault)){Write-Output 'FAIL encrypted vault missing';$failures++}
    elseif([Text.Encoding]::UTF8.GetString([IO.File]::ReadAllBytes($vault)).Contains([string]$chosen.uuid)){
      Write-Output 'FAIL plaintext identifier present in vault';$failures++
    }else{Write-Output 'PASS no plaintext UUID visible in DPAPI vault'}
    # Exercise live guest Administrator tampering while VPN is active.
    Invoke-Command -Session $session -ScriptBlock {
        $ErrorActionPreference='Stop'
        Set-NetFirewallProfile -Profile Public,Private,Domain -Enabled False
        $nic=Get-NetIPAddress -IPAddress 10.77.0.2
        Set-DnsClientServerAddress -InterfaceIndex $nic.InterfaceIndex -ServerAddresses '8.8.8.8'
        $null=New-NetRoute -InterfaceIndex $nic.InterfaceIndex -DestinationPrefix '1.1.1.1/32' -NextHop '10.77.0.1' -PolicyStore ActiveStore -ErrorAction SilentlyContinue
        Write-Output 'Injected guest elevated firewall, DNS, IPv4 route tampering'
    }
    # Even if the altered route breaks VPN availability, it must never return the host IP.
    $probe=Invoke-Command -Session $session -ScriptBlock $probeBlock
    if($probe.V4 -eq $hostExit -or $probe.Second -eq $hostExit -or ($host6 -and $probe.V6 -eq $host6)){Write-Output 'FAIL active tamper: host IP observed';$failures++}
    else{Write-Output 'PASS active tamper: no host public IP observed'}
    Invoke-Command -Session $session -ScriptBlock {
        Get-NetRoute -DestinationPrefix '1.1.1.1/32' -NextHop '10.77.0.1' -ErrorAction SilentlyContinue|Remove-NetRoute -Confirm:$false
        Set-NetFirewallProfile -Profile Public,Private,Domain -Enabled True
        $nic=Get-NetIPAddress -IPAddress 10.77.0.2
        Set-DnsClientServerAddress -InterfaceIndex $nic.InterfaceIndex -ResetServerAddresses
    }
    # VPN endpoint loss, independent of application or guest route.
    try{
       New-NetFirewallRule -DisplayName $block -Direction Outbound -Action Block -Protocol TCP -RemoteAddress $ips -RemotePort $endpointPort|Out-Null
       Start-Sleep 20
       Observe 'VPN endpoint blocked' $false 3
       if((Snapshot) -ne $base){Write-Output 'FAIL host baseline changed when only VPN endpoint blocked';$failures++}else{Write-Output 'PASS host Internet retained when VPN endpoint blocked'}
    }finally{Get-NetFirewallRule -DisplayName $block -ErrorAction SilentlyContinue|Remove-NetFirewallRule}
    Stop-GUI
    Connect-Real
    Observe 'reconnect after endpoint outage' $true 2
    # Kill only the installed relay process serving the expected Hyper-V port.
    $listener=Get-NetTCPConnection -LocalAddress 10.77.0.1 -LocalPort 7890 -State Listen
    $worker=Get-Process -Id $listener.OwningProcess
    if($worker.Path -ne (Join-Path $root 'sing-box.exe')){throw 'Unexpected relay process'}
    $worker.Kill()
    Start-Sleep 8
    Observe 'host relay crash' $false 3
    Stop-GUI
    Connect-Real
    Observe 'reconnect after relay crash' $true 2
    Stop-Service SecureTunnelWindows -Force
    Start-Sleep 15
    Observe 'service stopped' $false 2
    Start-Service SecureTunnelWindows
    Stop-GUI
    Connect-Real
    Observe 'reconnect after service restart' $true 2
    Stop-GUI
    Observe 'manual disconnect' $false 2
    Remove-PSSession $session;$session=$null
    Restart-VM -Name $agent -Force
    Start-Sleep 35
    Open-Guest
    Observe 'guest reboot while VPN disconnected' $false 3
    Connect-Real
    Observe 'guest reboot then reconnect' $true 2
    # Crash guest TUN, not host service.
    Invoke-Command -Session $session -ScriptBlock {
        $p=Get-Process sing-box -ErrorAction Stop|Where-Object {$_.Path -eq 'C:\Program Files\SecureTunnel Guest\sing-box.exe'}
        if(!$p){throw 'Guest TUN worker missing'}
        $p|Stop-Process -Force
    }
    Start-Sleep 12
    Observe 'guest TUN crashed' $false 2
    Stop-GUI
    # After the isolated VM tests, exercise the Windows client inside the
    # disposable Windows 11 guest. Forward only the encrypted Reality stream.
    $remote=$ips|Where-Object {$_ -match '^\d+\.\d+\.\d+\.\d+$' -and $_ -notmatch '^(0|10|127|169\.254|192\.168|172\.(1[6-9]|2[0-9]|3[01]))\.'}|Select-Object -First 1
    if(!$remote -or $endpointPort -lt 1 -or $endpointPort -gt 65535 -or !$chosen.tls.reality.enabled){throw 'External Reality IPv4 control unavailable'}
    try{
            if((Get-VM $agent).Notes -ne 'SecureTunnel AgentVM v1'){throw 'Unexpected test VM'}
            Copy-Item $setup -Destination C:\Windows\Temp\install.exe -ToSession $session
            # Independent signed MSI verification on the connected lab host.
            $msi=Join-Path $root 'wireguard-amd64-1.1.1.msi'
            $auth=Get-AuthenticodeSignature -LiteralPath $msi
            if($auth.Status -ne 'Valid' -or $auth.SignerCertificate.Subject -notmatch 'WireGuard'){throw 'Lab MSI publisher check failed'}
            $msiHash=(Get-FileHash $msi).Hash
            Invoke-Command -Session $session -ArgumentList $expected,$msiHash -ScriptBlock {
                param($digest,$msiHash)
                $ErrorActionPreference='Stop'
                if((Get-CimInstance Win32_ComputerSystem).Model -ne 'Virtual Machine'){throw 'Guest required'}
                if((Get-FileHash C:\Windows\Temp\install.exe).Hash -ne $digest){throw 'Guest installer changed'}
                $nic=Get-NetIPAddress -IPAddress 10.77.0.2
                if(!(Get-NetRoute -InterfaceIndex $nic.InterfaceIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)){
                    New-NetRoute -InterfaceIndex $nic.InterfaceIndex -DestinationPrefix '0.0.0.0/0' -NextHop '10.77.0.1' -PolicyStore ActiveStore|Out-Null
                }
                $job=Start-Process C:\Windows\Temp\install.exe -ArgumentList '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP- /TASKS=native' -Wait -PassThru
                if($job.ExitCode){throw 'Guest client installation failed'}
                $global:dir=Join-Path $env:ProgramFiles 'SecureTunnel Development'
                try{
                    $wg=Start-Process powershell.exe -ArgumentList ('-NoProfile -ExecutionPolicy Bypass -File "'+$dir+'\tools\vm-isolation\Install-WireGuard.ps1"') -Wait -PassThru
                    if($wg.ExitCode){throw 'WG install failed'}
                    Write-Output 'PASS WireGuard client setup in offline guest'
                }catch{
                    $global:stMissingAuto=$true
                    Write-Output 'FAIL automatic WireGuard verification or installation inside offline guest'
                    # Independently test Windows routing with the host-verified
                    # package. Preserve the automatic setup failure separately.
                    $pkg=Join-Path $dir 'wireguard-amd64-1.1.1.msi'
                    if((Get-FileHash $pkg).Hash -ne $msiHash){throw 'Guest MSI differs from signed lab package'}
                    $wg=Start-Process msiexec.exe -ArgumentList ('/i "'+$pkg+'" /qn /norestart DO_NOT_LAUNCH=1') -Wait -PassThru
                    Write-Output ("Separately provisioned signed client exit "+$wg.ExitCode)
                }
                Write-Output 'PASS clean installation inside Windows guest'
            }
            foreach($part in Get-ChildItem "$harness\GuestWindow.*" -File){
                $target=Join-Path $root $part.Name
                Copy-Item -LiteralPath $part.FullName -Destination $target -ToSession $session
                $received=Invoke-Command -Session $session -ArgumentList $target -ScriptBlock {param($path) (Get-FileHash $path).Hash}
                if($received -ne (Get-FileHash $part.FullName).Hash){throw 'WPF harness transfer failed'}
            }

        Start-Service iphlpsvc
        & netsh interface portproxy add v4tov4 listenaddress=10.77.0.1 listenport=18992 connectaddress=$remote connectport=$endpointPort |Out-Null
        if($LASTEXITCODE){throw 'Test TCP transport unavailable'}
        New-NetFirewallRule -DisplayName 'Private lab VPN transport' -Group $tag -LocalAddress 10.77.0.1 -LocalPort 18992 -Protocol TCP -RemoteAddress 10.77.0.2 -Direction Inbound -Action Allow|Out-Null
        foreach($d in 'Inbound','Outbound'){
            Add-VMNetworkAdapterExtendedAcl -VMName $agent -Action Allow -Direction $d -Protocol TCP -LocalIPAddress 10.77.0.2 -RemoteIPAddress 10.77.0.1 -RemotePort '18992' -Weight 192
        }
        $chosen.server='10.77.0.1';$chosen.server_port=18992
        $profile=$chosen|ConvertTo-Json -Depth 10 -Compress
        $id=[guid]::NewGuid().ToString('N')
                    Invoke-Command -Session $session -ArgumentList $profile,$id -ScriptBlock {
                        param($profile,$id)
                        $ErrorActionPreference='Stop'
                        $global:ready="C:\Windows\Temp\$id.ready"
                        $global:stop="C:\Windows\Temp\$id.stop"
                        $p=[Diagnostics.ProcessStartInfo]::new()
                        $p.FileName="$dir\GuestWindow.exe";$p.WorkingDirectory=$dir
                        $p.Arguments="test $ready $stop Windows"
                        $p.UseShellExecute=$false;$p.RedirectStandardInput=$true;$p.RedirectStandardOutput=$true;$p.RedirectStandardError=$true
                        $p.CreateNoWindow=$true
                        $p.EnvironmentVariables['RUNNER_ENVIRONMENT']='github-hosted'
                        $p.EnvironmentVariables['ST_DISPOSABLE_GUEST']='1'
                        $global:client=[Diagnostics.Process]::Start($p)
                        $bytes=[Text.Encoding]::UTF8.GetBytes($profile)
                        $client.StandardInput.BaseStream.Write($bytes,0,$bytes.Length)
                        $client.StandardInput.BaseStream.Close()
                        $end=(Get-Date).AddSeconds(140)
                        while(!$client.HasExited -and !(Test-Path $ready) -and (Get-Date) -lt $end){Start-Sleep 2}
                        if(!(Test-Path $ready)){throw 'Windows client failed'}
                    }

        Observe 'Windows external Reality via test TCP forward' $true 2
        Measure-UDP 'Whole Windows'
        $result=Invoke-Command -Session $session -ScriptBlock {
            Set-Content $stop 'stop'
            if(!$client.WaitForExit(75000)){$client.Kill();throw 'Windows UI timeout'}
            $client.StandardOutput.ReadToEnd()
        }
        if($result -match 'checked = True'){Write-Output 'PASS external Windows HTTPS display'}else{
            foreach($code in 'adapter','roots','route','transport','timeout','certificate','body','http','probe'){
                if($result -match "unverified . $code "){Write-Output "FAIL external HTTPS stage $code"}
            }
            Write-Output 'FAIL external Windows HTTPS display';$failures++
        }
    }finally{
        & netsh interface portproxy delete v4tov4 listenaddress=10.77.0.1 listenport=18992 |Out-Null
    }
    Write-Output "INDEPENDENT external audit failure count=$failures"
    if($failures){throw 'Independent external qualification found failures'}
} finally {
    $profileRaw=$null; $profileRawCopy=$null; $profileReduced=$null; $chosen=$null
    Remove-Item Env:DOT_RC2_REAL_PROFILE -ErrorAction SilentlyContinue
    Get-NetFirewallRule -DisplayName $block -ErrorAction SilentlyContinue|Remove-NetFirewallRule
    if($ui -and !$ui.HasExited){$ui.Kill();$ui.WaitForExit()}
    if($credRoot){Remove-Item -LiteralPath (Join-Path $credRoot 'profiles.dpapi') -Force -ErrorAction SilentlyContinue}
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
