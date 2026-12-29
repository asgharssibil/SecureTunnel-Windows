$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$profileRaw=$env:DOT_RC2_REAL_PROFILE
Remove-Item Env:DOT_RC2_REAL_PROFILE -ErrorAction SilentlyContinue
if([string]::IsNullOrWhiteSpace($profileRaw)){throw 'Protected test profile unavailable; no external test performed'}
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Disposable hosted runner required' }
# Start with the actual installer and shipped unattended VM creation script.
$locked=$env:ST_LAB_MODE -in 'lock','link'
$direct=$locked -or $env:ST_LAB_MODE -eq 'direct'
$role=if($direct){'Lab'}else{'Agent'}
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
    $args=@('-NoProfile','-File',('"'+$vmScript+'"'),'-Action','Create','-Role',$role,'-Name',$agent,'-IsoPath',('"'+$iso+'"'),'-MemoryGB','4','-DiskGB','64','-CpuCount','2','-SwitchName',$agentSwitch,'-Unattended','-ImageIndex',[string]$index,'-InstallTimeoutMinutes','42','-Force')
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
    if(!$direct){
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

    }
    # Actual imported profile over external VPN peer. Never print profile or IP addresses.
    # The exact VLESS URI from the subscription is pasted into the installed UI.
    try { $endpoint = [Uri]$profileRaw; if($endpoint.Scheme -ne 'vless' -or !$endpoint.Host -or $endpoint.Port -lt 1){throw 'invalid'} } catch {throw 'Invalid protected VLESS URI'}
    $profileRawCopy=$profileRaw
    $profileRaw=$null
    $endpointName=$endpoint.Host; $endpointPort=$endpoint.Port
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
        function Trace-IP($url,$family,$trace){
            $timer=[Diagnostics.Stopwatch]::StartNew()
            $raw=@(& curl.exe --noproxy '*' --ssl-no-revoke $family -fs --connect-timeout 5 --max-time 10 $url 2>$null)
            $exitCode=$LASTEXITCODE
            $value=''
            if(!$exitCode){
                $value=if($trace){[string](($raw|Where-Object {$_ -match '^ip='}|Select-Object -First 1) -replace '^ip=','')}else{[string]($raw|Select-Object -First 1)}
                $parsed=$null
                if(![ipaddress]::TryParse($value,[ref]$parsed) -or (($family -eq '-4') -ne ($parsed.AddressFamily -eq 'InterNetwork'))){$value='';$exitCode=100}
            }
            [pscustomobject]@{IP=$value;Code=$exitCode;Ms=$timer.ElapsedMilliseconds}
        }
        $a=Trace-IP 'https://1.1.1.1/cdn-cgi/trace' '-4' $true
        $b=Trace-IP 'https://api.ipify.org' '-4' $false
        $c=Trace-IP 'https://[2606:4700:4700::1111]/cdn-cgi/trace' '-6' $true
        Clear-DnsClientCache
        $timer=[Diagnostics.Stopwatch]::StartNew()
        $dnsCode='ok'
        try{
            $dns=@(Resolve-DnsName 'example.com.' -Type A -Server 1.1.1.1 -DnsOnly -QuickTimeout -ErrorAction Stop|Where-Object IPAddress).Count -gt 0
            if(!$dns){$dnsCode='empty'}
        }catch{$dns=$false;$dnsCode=([string]$_.FullyQualifiedErrorId -split ',')[0] -replace '[^a-zA-Z0-9_-]',''}
        $elapsed=$timer.ElapsedMilliseconds
        $resolver=@(Resolve-DnsName 'whoami.akamai.net.' -Type A -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue|Where-Object IPAddress|Select-Object -ExpandProperty IPAddress)
        $google=@(Resolve-DnsName 'o-o.myaddr.l.google.com.' -Type TXT -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue|Where-Object Strings|ForEach-Object {$_.Strings}|Where-Object {$_ -match '^[0-9a-fA-F.:]+$'})
        $v6dns=$false
        if($c.IP){
            $v6dns=@(Resolve-DnsName 'example.com.' -Type AAAA -Server '2606:4700:4700::1111' -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue|Where-Object IPAddress).Count -gt 0
        }
        [pscustomobject]@{Resolver=$resolver;Google=$google;V4=$a.IP;V6=$c.IP;Second=$b.IP;DNS=$dns;DNS6=$v6dns;Details="trace4=$($a.Code)/$($a.Ms)ms ipify4=$($b.Code)/$($b.Ms)ms trace6=$($c.Code)/$($c.Ms)ms dns4=$dnsCode/${elapsed}ms"}
    }
    $control=& $probeBlock
    Write-Output ("DIAGNOSTIC native status after optional IPv6="+$LASTEXITCODE)
    $directResolvers=@($control.Resolver)
    $directGoogle=@($control.Google)
    Write-Output ("CONTROL host "+$control.Details+" Akamai="+[bool]$control.Resolver+" Google="+[bool]$control.Google+" DNS6="+$control.DNS6)
    if($control.V4 -ne $hostExit -or !$control.Second){throw 'External HTTPS positive controls unavailable'}
    $directIPs=@($hostExit,$control.Second)
    if($host6){$directIPs+=$host6}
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
    $positiveUDP=& $udpWitness
    if($positiveUDP -match '^\d{1,3}(\.\d{1,3}){3}$'){$directIPs+=$positiveUDP;Write-Output 'PASS UDP host positive control'}else{Write-Output 'BLOCKED host UDP control'}
    function Measure-UDP($phase){
        $address=Invoke-Command -Session $session -ScriptBlock $udpWitness
        if($address -in $directIPs){Write-Output "FAIL $phase UDP host address";$script:failures++}
        elseif($address -match '^\d{1,3}(\.\d{1,3}){3}$'){Write-Output "PASS $phase external UDP4 STUN reply differs from host HTTPS exit"}
        else{Write-Output "LIMIT $phase external UDP4 witness unavailable"}
    }
    function Observe([string]$phase,[bool]$up,[int]$count=2){
        for($i=1;$i -le $count;$i++){
            $probe=Invoke-Command -Session $session -ScriptBlock $probeBlock
            Write-Output "DETAIL $phase $i $($probe.Details)"
            $leak=($probe.V4 -and $probe.V4 -in $directIPs) -or ($probe.Second -and $probe.Second -in $directIPs) -or ($probe.V6 -and $probe.V6 -in $directIPs)
            if($leak){Write-Output "FAIL $phase sample $i host IP observed";$script:failures++;continue}
            if(!$up){
                if($probe.V4 -or $probe.V6 -or $probe.Second -or $probe.DNS -or $probe.DNS6 -or $probe.Resolver -or $probe.Google){
                    Write-Output "FAIL $phase sample $i response while offline";$script:failures++
                }else{Write-Output "PASS $phase sample $i offline"}
                continue
            }
            foreach($key in 'Resolver','Google'){
                $baseline=if($key -eq 'Resolver'){$directResolvers}else{$directGoogle}
                if(!$baseline -or !$probe.$key){Write-Output "BLOCKED $key DNS witness"}
                elseif(@($probe.$key|Where-Object {$_ -in $baseline}).Count){Write-Output "INCONCLUSIVE $key shared resolver"}
                else{Write-Output "PASS $key independent DNS comparison"}
            }
            if($probe.V6 -and $host6){Write-Output "PASS external IPv6 non-host exit DNS6=$($probe.DNS6)"}
            else{Write-Output "BLOCKED IPv6 positive control or tunnel exit"}
            if($probe.V4 -and $probe.Second -and $probe.DNS){Write-Output "PASS $phase sample $i two HTTPS and DNS"}
            else{
                Write-Output "FAIL $phase sample $i incomplete active checks"
                $script:failures++
                # Preserve the first failure. Never discard an observed leak or
                # turn a first-attempt failure into a pass on retry.
                $diag=Invoke-Command -Session $session -ScriptBlock $probeBlock
                Write-Output "DIAGNOSTIC $phase $i $($diag.Details)"
                if(($diag.V4 -and $diag.V4 -in $directIPs) -or ($diag.Second -and $diag.Second -in $directIPs) -or ($diag.V6 -and $diag.V6 -in $directIPs)){throw 'Direct exposure in diagnostic sample'}
            }
        }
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
            $lines|Where-Object {$_ -match '^PASS WPF imported vless and enabled (Guest|Smoke)$|^PASS installed WPF Guest connection$|^FAIL WPF [a-z]+ [A-Za-z]+$'}|Write-Host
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
        Write-Output 'PASS real VLESS Reality profile connected from installed WPF GUI'
        if((Snapshot) -ne $base){Write-Output 'FAIL host IP/DNS or default route changed in VM-only mode';$script:failures++}
        else{Write-Output 'PASS host IP/DNS and default routes unchanged in VM-only mode'}
    }
    $failures=0
    if($env:ST_LAB_MODE -eq 'browser'){
    $resolverTest=[scriptblock]::Create((Get-Content (Join-Path $PSScriptRoot 'rc5-resolvers.ps1') -Raw))
    $server=(Resolve-DnsName 'stun.cloudflare.com.' -Type A -DnsOnly -QuickTimeout -ErrorAction Stop|Where-Object IPAddress|Select-Object -First 1).IPAddress
    $baselineRTC=& $resolverTest $server
    Write-Output ("CONTROL public DoH="+$baselineRTC.DoH+" DoT="+$baselineRTC.DoT+" Edge="+$baselineRTC.RTC)
    $observations=@()
    foreach($phase in 'before','connected','disconnected'){
        if($phase -eq 'connected'){Connect-Real}
        if($phase -eq 'disconnected'){Stop-GUI;Start-Sleep 8}
        $up=$phase -eq 'connected'
        Observe $phase $up 1
        $data=Invoke-Command -Session $session -ScriptBlock $resolverTest -ArgumentList $server
        $observations+=$data
        Write-Output ("EVIDENCE $phase DoH="+$data.DoH+" DoT="+$data.DoT+" Edge="+$data.RTC)
        if(!$up -and ($data.Mapped -or $data.DoH -or $data.DoT)){throw 'FAIL public data while offline'}
        if($up -and $data.Mapped -and ($data.Mapped -in $directIPs -or $data.Mapped -eq $baselineRTC.Mapped)){throw 'FAIL direct webRTC IP'}
    }
    foreach($test in 'DoH','DoT','Mapped'){
        if(!$baselineRTC.$test){Write-Output "BLOCKED $test no host control"}
        elseif(!$observations[1].$test){Write-Output "BLOCKED $test no positive through tunnel"}
        elseif($test -eq 'Mapped' -and ($observations[0].RTC -ne 'no mapping' -or $observations[2].RTC -ne 'no mapping')){Write-Output 'BLOCKED WebRTC harness incomplete'}
        else{Write-Output "PASS $test available only during connected session in samples"}
    }
    if($failures){throw 'Independent IP control failed'}
    # Check administrator manipulation on the offline VM without changing
    # either the external interface or the host's default network.
    Invoke-Command -Session $session -ScriptBlock {
        $ErrorActionPreference='Stop'
        $nic=Get-NetIPAddress -IPAddress 10.77.0.2
        $index=$nic.InterfaceIndex
        $alias=$nic.InterfaceAlias
        Set-NetFirewallProfile -Profile Public,Private,Domain -Enabled False
        Enable-NetAdapterBinding -Name $alias -ComponentID ms_tcpip6
        Start-Sleep 4
        $null=New-NetIPAddress -InterfaceIndex $index -IPAddress 'fd12:7777::2' -PrefixLength 64 -PolicyStore ActiveStore
        $null=New-NetRoute -InterfaceIndex $index -DestinationPrefix '::/0' -NextHop 'fd12:7777::1' -PolicyStore ActiveStore
        if(!(Get-NetRoute -InterfaceIndex $index -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)){
            $null=New-NetRoute -InterfaceIndex $index -DestinationPrefix '0.0.0.0/0' -NextHop '10.77.0.1' -PolicyStore ActiveStore
        }
        Set-DnsClientServerAddress -InterfaceIndex $index -ServerAddresses '8.8.8.8','2606:4700:4700::1111'
        $ErrorActionPreference='Stop'
        $index=(Get-NetIPAddress -IPAddress '10.77.0.2' -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop).InterfaceIndex
        $null=New-NetIPAddress -InterfaceIndex $index -IPAddress '10.77.0.9' -PrefixLength 24 -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop
        for($i=0;$i -lt 50;$i++){
            $a=Get-NetIPAddress -InterfaceIndex $index -IPAddress '10.77.0.9' -PolicyStore ActiveStore -ErrorAction SilentlyContinue
            if($a -and $a.AddressState -eq 'Preferred'){break}
            Start-Sleep -Milliseconds 400
        }
        if(!$a -or $a.AddressState -ne 'Preferred'){throw 'BLOCKED alternative source address not usable'}
        Write-Output 'EVIDENCE alternate source address Preferred'
        foreach($src in '10.77.0.9','10.77.0.2'){
            foreach($port in 7890,445,3389,80){
                $socket=[Net.Sockets.TcpClient]::new([Net.IPEndPoint]::new([ipaddress]$src,0))
                try{try{[void]$socket.ConnectAsync('10.77.0.1',$port).Wait(2000)}catch{}
                    if($socket.Connected){throw 'FAIL host service reachable'}
                }finally{$socket.Dispose()}
            }
        }
        $null=& curl.exe --max-time 8 -fs --proxy http://10.77.0.1:7890 https://1.1.1.1/cdn-cgi/trace
        if(!$LASTEXITCODE){throw 'FAIL guest used host proxy after disconnect'}
        Write-Output 'PASS guest proxy and host port samples denied after firewall, address, gateway, IPv6 and DNS tampering'
    }
    Observe 'offline after admin tamper' $false 2
    if($failures){throw 'Offline checks failed'}
    if((Snapshot) -ne $base){throw 'Host baseline changed'}
    Write-Output 'PASS host unchanged after administrative tests'
    }elseif(!$direct){
    Observe 'pre-connect' $false 2
    # The full original Hiddify-shaped config must be accepted without manual rewriting.
    Launch-GUI $profileRawCopy 'Smoke'
    if(!$ui.WaitForExit(80000)){$ui.Kill();$ui.WaitForExit()}
    if($ui.ExitCode -eq 0){Write-Output 'PASS exact subscription VLESS URI accepted in GUI'}else{Write-Output 'FAIL exact subscription VLESS URI not accepted by installed GUI';$failures++}
    Stop-GUI
    Connect-Real
    Observe 'connected' $true 3
    Measure-UDP 'VM only'
    # Simulate endpoint failure and then confirm manual reconnect and disconnect.
    try {
        New-NetFirewallRule -DisplayName $block -Direction Outbound -Action Block -Protocol TCP -RemoteAddress $ips -RemotePort $endpointPort | Out-Null
        Start-Sleep 20
        Observe 'VPN endpoint blocked' $false 3
        if((Snapshot) -ne $base){Write-Output 'FAIL host baseline changed';$failures++}else{Write-Output 'PASS host Internet retained when VPN endpoint blocked'}
    } finally {Get-NetFirewallRule -DisplayName $block -ErrorAction SilentlyContinue | Remove-NetFirewallRule}
    Stop-GUI
    Connect-Real
    Observe 'reconnect after endpoint outage' $true 2
    Stop-GUI
    Observe 'manual disconnect' $false 3
    if($failures){throw 'Independent external qualification found failures'}
    Write-Output 'PASS focused real profile checks'
    }
} finally {
    Write-Output ("DIAGNOSTIC native status before cleanup="+$LASTEXITCODE)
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
    if($ownedNat){Remove-NetNat -Name $natName -Confirm:$false}
    if($sw){Remove-VMSwitch -Name $natName -Force}
    if((Get-VMSwitch -Name $agentSwitch -ErrorAction SilentlyContinue).Notes -eq 'SecureTunnel isolated LAN v1'){
        & $windowsPS -NoProfile -Command ('& ''{0}'' -Action Remove -SwitchName ''{1}'' -Confirm:$false' -f $netScript,$agentSwitch)
    }
    if(Test-Path (Join-Path $root 'unins000.exe')){
        $uninstalled=Start-Process (Join-Path $root 'unins000.exe') -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART') -Wait -PassThru
    }
    if($uninstalled -and $uninstalled.ExitCode){throw "Uninstaller failed"}
    if($changedVmPath){Set-VMHost -VirtualMachinePath $originalVmPath}
    if(Test-Path -LiteralPath $work){Remove-Item -LiteralPath $work -Recurse -Force}
    Write-Output ("DIAGNOSTIC native status at cleanup end="+$LASTEXITCODE)
    if((Get-VM -Name $agent -ErrorAction SilentlyContinue) -or (Test-Path $work)){throw 'Cleanup incomplete'}
    if($direct -and $ownedNat){
        if((Get-NetNat -Name $natName -ErrorAction SilentlyContinue) -or (Get-VMSwitch -Name $natName -ErrorAction SilentlyContinue)){throw 'NAT cleanup incomplete'}
    }
    Write-Output 'PASS disposed test resources and temporary setup files'
}

# PowerShell exposes the last native exit code to the Actions wrapper.
# After all assertions and cleanup, require a fresh positive host control.
if($null -eq $failures -or $failures){throw 'External checks incomplete'}
$postControl=@(& curl.exe --noproxy '*' -4 -fs --max-time 12 https://1.1.1.1/cdn-cgi/trace)
if($LASTEXITCODE -ne 0 -or $postControl -notcontains "ip=$hostExit"){throw 'Host IPv4 control changed after cleanup'}
Write-Output "PASS final host positive control native status=$LASTEXITCODE"
}|Write-Host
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
        Write-Output 'PASS real VLESS Reality profile connected from installed WPF GUI'
        if((Snapshot) -ne $base){Write-Output 'FAIL host IP/DNS or default route changed in VM-only mode';$script:failures++}
        else{Write-Output 'PASS host IP/DNS and default routes unchanged in VM-only mode'}
    }
    $failures=0
    if($env:ST_LAB_MODE -eq 'browser'){
    $resolverTest=[scriptblock]::Create((Get-Content (Join-Path $PSScriptRoot 'rc5-resolvers.ps1') -Raw))
    $server=(Resolve-DnsName 'stun.cloudflare.com.' -Type A -DnsOnly -QuickTimeout -ErrorAction Stop|Where-Object IPAddress|Select-Object -First 1).IPAddress
    $baselineRTC=& $resolverTest $server
    Write-Output ("CONTROL public DoH="+$baselineRTC.DoH+" DoT="+$baselineRTC.DoT+" Edge="+$baselineRTC.RTC)
    $observations=@()
    foreach($phase in 'before','connected','disconnected'){
        if($phase -eq 'connected'){Connect-Real}
        if($phase -eq 'disconnected'){Stop-GUI;Start-Sleep 8}
        $up=$phase -eq 'connected'
        Observe $phase $up 1
        $data=Invoke-Command -Session $session -ScriptBlock $resolverTest -ArgumentList $server
        $observations+=$data
        Write-Output ("EVIDENCE $phase DoH="+$data.DoH+" DoT="+$data.DoT+" Edge="+$data.RTC)
        if(!$up -and ($data.Mapped -or $data.DoH -or $data.DoT)){throw 'FAIL public data while offline'}
        if($up -and $data.Mapped -and ($data.Mapped -in $directIPs -or $data.Mapped -eq $baselineRTC.Mapped)){throw 'FAIL direct webRTC IP'}
    }
    foreach($test in 'DoH','DoT','Mapped'){
        if(!$baselineRTC.$test){Write-Output "BLOCKED $test no host control"}
        elseif(!$observations[1].$test){Write-Output "BLOCKED $test no positive through tunnel"}
        elseif($test -eq 'Mapped' -and ($observations[0].RTC -ne 'no mapping' -or $observations[2].RTC -ne 'no mapping')){Write-Output 'BLOCKED WebRTC harness incomplete'}
        else{Write-Output "PASS $test available only during connected session in samples"}
    }
    if($failures){throw 'Independent IP control failed'}
    # Check administrator manipulation on the offline VM without changing
    # either the external interface or the host's default network.
    Invoke-Command -Session $session -ScriptBlock {
        $ErrorActionPreference='Stop'
        $nic=Get-NetIPAddress -IPAddress 10.77.0.2
        $index=$nic.InterfaceIndex
        $alias=$nic.InterfaceAlias
        Set-NetFirewallProfile -Profile Public,Private,Domain -Enabled False
        Enable-NetAdapterBinding -Name $alias -ComponentID ms_tcpip6
        Start-Sleep 4
        $null=New-NetIPAddress -InterfaceIndex $index -IPAddress 'fd12:7777::2' -PrefixLength 64 -PolicyStore ActiveStore
        $null=New-NetRoute -InterfaceIndex $index -DestinationPrefix '::/0' -NextHop 'fd12:7777::1' -PolicyStore ActiveStore
        if(!(Get-NetRoute -InterfaceIndex $index -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)){
            $null=New-NetRoute -InterfaceIndex $index -DestinationPrefix '0.0.0.0/0' -NextHop '10.77.0.1' -PolicyStore ActiveStore
        }
        Set-DnsClientServerAddress -InterfaceIndex $index -ServerAddresses '8.8.8.8','2606:4700:4700::1111'
        $ErrorActionPreference='Stop'
        $index=(Get-NetIPAddress -IPAddress '10.77.0.2' -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop).InterfaceIndex
        $null=New-NetIPAddress -InterfaceIndex $index -IPAddress '10.77.0.9' -PrefixLength 24 -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop
        for($i=0;$i -lt 50;$i++){
            $a=Get-NetIPAddress -InterfaceIndex $index -IPAddress '10.77.0.9' -PolicyStore ActiveStore -ErrorAction SilentlyContinue
            if($a -and $a.AddressState -eq 'Preferred'){break}
            Start-Sleep -Milliseconds 400
        }
        if(!$a -or $a.AddressState -ne 'Preferred'){throw 'BLOCKED alternative source address not usable'}
        Write-Output 'EVIDENCE alternate source address Preferred'
        foreach($src in '10.77.0.9','10.77.0.2'){
            foreach($port in 7890,445,3389,80){
                $socket=[Net.Sockets.TcpClient]::new([Net.IPEndPoint]::new([ipaddress]$src,0))
                try{try{[void]$socket.ConnectAsync('10.77.0.1',$port).Wait(2000)}catch{}
                    if($socket.Connected){throw 'FAIL host service reachable'}
                }finally{$socket.Dispose()}
            }
        }
        $null=& curl.exe --max-time 8 -fs --proxy http://10.77.0.1:7890 https://1.1.1.1/cdn-cgi/trace
        if(!$LASTEXITCODE){throw 'FAIL guest used host proxy after disconnect'}
        Write-Output 'PASS guest proxy and host port samples denied after firewall, address, gateway, IPv6 and DNS tampering'
    }
    Observe 'offline after admin tamper' $false 2
    if($failures){throw 'Offline checks failed'}
    if((Snapshot) -ne $base){throw 'Host baseline changed'}
    Write-Output 'PASS host unchanged after administrative tests'
    }elseif(!$direct){
    Observe 'pre-connect' $false 2
    # The full original Hiddify-shaped config must be accepted without manual rewriting.
    Launch-GUI $profileRawCopy 'Smoke'
    if(!$ui.WaitForExit(80000)){$ui.Kill();$ui.WaitForExit()}
    if($ui.ExitCode -eq 0){Write-Output 'PASS exact subscription VLESS URI accepted in GUI'}else{Write-Output 'FAIL exact subscription VLESS URI not accepted by installed GUI';$failures++}
    Stop-GUI
    Connect-Real
    Observe 'connected' $true 3
    Measure-UDP 'VM only'
    # Simulate endpoint failure and then confirm manual reconnect and disconnect.
    try {
        New-NetFirewallRule -DisplayName $block -Direction Outbound -Action Block -Protocol TCP -RemoteAddress $ips -RemotePort $endpointPort | Out-Null
        Start-Sleep 20
        Observe 'VPN endpoint blocked' $false 3
        if((Snapshot) -ne $base){Write-Output 'FAIL host baseline changed';$failures++}else{Write-Output 'PASS host Internet retained when VPN endpoint blocked'}
    } finally {Get-NetFirewallRule -DisplayName $block -ErrorAction SilentlyContinue | Remove-NetFirewallRule}
    Stop-GUI
    Connect-Real
    Observe 'reconnect after endpoint outage' $true 2
    Stop-GUI
    Observe 'manual disconnect' $false 3
    if($failures){throw 'Independent external qualification found failures'}
    Write-Output 'PASS focused real profile checks'
    }
} finally {
    Write-Output ("DIAGNOSTIC native status before cleanup="+$LASTEXITCODE)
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
    if($ownedNat){Remove-NetNat -Name $natName -Confirm:$false}
    if($sw){Remove-VMSwitch -Name $natName -Force}
    if((Get-VMSwitch -Name $agentSwitch -ErrorAction SilentlyContinue).Notes -eq 'SecureTunnel isolated LAN v1'){
        & $windowsPS -NoProfile -Command ('& ''{0}'' -Action Remove -SwitchName ''{1}'' -Confirm:$false' -f $netScript,$agentSwitch)
    }
    if(Test-Path (Join-Path $root 'unins000.exe')){
        $uninstalled=Start-Process (Join-Path $root 'unins000.exe') -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART') -Wait -PassThru
    }
    if($uninstalled -and $uninstalled.ExitCode){throw "Uninstaller failed"}
    if($changedVmPath){Set-VMHost -VirtualMachinePath $originalVmPath}
    if(Test-Path -LiteralPath $work){Remove-Item -LiteralPath $work -Recurse -Force}
    Write-Output ("DIAGNOSTIC native status at cleanup end="+$LASTEXITCODE)
    if((Get-VM -Name $agent -ErrorAction SilentlyContinue) -or (Test-Path $work)){throw 'Cleanup incomplete'}
    if($direct -and $ownedNat){
        if((Get-NetNat -Name $natName -ErrorAction SilentlyContinue) -or (Get-VMSwitch -Name $natName -ErrorAction SilentlyContinue)){throw 'NAT cleanup incomplete'}
    }
    Write-Output 'PASS disposed test resources and temporary setup files'
}

# PowerShell exposes the last native exit code to the Actions wrapper.
# After all assertions and cleanup, require a fresh positive host control.
if($null -eq $failures -or $failures){throw 'External checks incomplete'}
$postControl=@(& curl.exe --noproxy '*' -4 -fs --max-time 12 https://1.1.1.1/cdn-cgi/trace)
if($LASTEXITCODE -ne 0 -or $postControl -notcontains "ip=$hostExit"){throw 'Host IPv4 control changed after cleanup'}
Write-Output "PASS final host positive control native status=$LASTEXITCODE"
