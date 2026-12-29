$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$profileRaw=$env:DOT_RC2_REAL_PROFILE
Remove-Item Env:DOT_RC2_REAL_PROFILE -ErrorAction SilentlyContinue
if($env:ST_LAB_MODE -ne 'boot' -and [string]::IsNullOrWhiteSpace($profileRaw)){throw 'Protected test profile unavailable; no external test performed'}
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Disposable hosted runner required' }
# Start with the actual installer and shipped unattended VM creation script.
$locked=$env:ST_LAB_MODE -in 'lock','link','boot'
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
    if($env:ST_LAB_MODE -ne 'boot'){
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
    }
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
    if($worker.Path -ne (Join-Path $root 'SecureTunnel.Relay.exe')){throw 'Unexpected relay process'}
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
    # Add a second, non-preferred default route on a disposable host NIC.
    # Do not change the runner's primary path or the protected guest's switch.
    Connect-Real
    Observe 'pre network change' $true 1
    $netName="STChange$tag"
    try{
        $testSwitch=New-VMSwitch -SwitchType Internal -Name $netName
        $index2=(Get-NetAdapter -Name "vEthernet ($netName)").ifIndex
        $null=New-NetIPAddress -IPAddress 10.245.52.1 -PrefixLength 24 -InterfaceIndex $index2
        $route=New-NetRoute -InterfaceIndex $index2 -DestinationPrefix '0.0.0.0/0' -NextHop '10.245.52.254' -RouteMetric 7000 -PolicyStore ActiveStore
        if(!(Get-NetRoute -InterfaceIndex $index2 -DestinationPrefix '0.0.0.0/0')){throw 'Host route was not installed'}
        $until=(Get-Date).AddSeconds(50)
        do{
            Start-Sleep 2
            $relay=Get-NetTCPConnection -LocalAddress 10.77.0.1 -LocalPort 7890 -State Listen -ErrorAction SilentlyContinue
        }while($relay -and (Get-Date) -lt $until)
        if($relay){throw 'Host network change did not revoke relay'}
        if(!(Snapshot).Contains($hostExit)){throw 'Host Internet changed during route injection'}
        Write-Output 'PASS host secondary route changed and relay revoked with host online'
        Observe 'host route changed' $false 2
    }finally{
        if($route){$route|Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue}
        if($testSwitch){Remove-VMSwitch -VMSwitch $testSwitch -Force}
        Stop-GUI
    }
    Start-Sleep 6
    Observe 'host route restored before connect' $false 1
    Connect-Real
    Observe 'reconnect after host route change' $true 2
    Stop-GUI
    }else{
    # This job has its own Lab VM, never the isolated Agent VM. WinNAT
    # supplies ordinary IP routing, with no VPN endpoint rewriting.
    if($role -ne 'Lab' -or (Get-VMNetworkAdapter -VMName $agent).SwitchName){throw 'Expected disconnected Lab VM'}
    $natName="STLab$tag"
    if(Get-NetNat -ErrorAction Stop){throw 'Nonempty NAT configuration'}
    $sw=New-VMSwitch -SwitchType Internal -Name $natName
    $labIndex=(Get-NetAdapter -Name "vEthernet ($natName)").ifIndex
    $null=New-NetIPAddress -InterfaceIndex $labIndex -IPAddress 10.243.18.1 -PrefixLength 24
    $ownedNat=New-NetNat -Name $natName -InternalIPInterfaceAddressPrefix '10.243.18.0/24'
    Connect-VMNetworkAdapter -VMName $agent -SwitchName $natName
    Start-Sleep 5
    Invoke-Command -Session $session -ScriptBlock {
        $ErrorActionPreference='Stop'
        $nic=@(Get-NetAdapter|Where-Object Status -eq Up)
        if($nic.Count -ne 1){throw 'Expected one active lab NIC'}
        $null=New-NetIPAddress -InterfaceIndex $nic[0].ifIndex -IPAddress 10.243.18.2 -PrefixLength 24 -DefaultGateway 10.243.18.1
        Set-DnsClientServerAddress -InterfaceIndex $nic[0].ifIndex -ServerAddresses ('1.1.1.1','8.8.8.8','168.63.129.16')
        Start-Sleep 6
        if(Get-NetTCPConnection -LocalPort 18992 -State Listen -ErrorAction SilentlyContinue){throw 'Unexpected listener'}
    }
    for($i=0;$i -lt 3;$i++){
        $before=Invoke-Command -Session $session -ScriptBlock $probeBlock
        Write-Output ("CONTROL ordinary Windows uplink "+$before.Details)
        if($before.V4 -and $before.Second){break}
        Start-Sleep 3
    }
    if(!$before.V4 -or !$before.Second){throw 'No positive public HTTPS controls before Windows connection'}
    $directIPs+=@($before.V4,$before.Second)
    if($before.V6){$directIPs+=$before.V6}
    $directUDP=Invoke-Command -Session $session -ScriptBlock $udpWitness
    if($directUDP -match '^\d{1,3}(\.\d{1,3}){3}$'){$directIPs+=$directUDP;Write-Output 'PASS Windows UDP positive control'}
    $directResolvers=@($before.Resolver)
    $directGoogle=@($before.Google)
    Write-Output ("PASS pre-VPN public controls on Windows 11 via WinNAT Akamai="+[bool]$before.Resolver+" Google="+[bool]$before.Google)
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

    function Start-WindowsTunnel {
        $profile=$profileRawCopy
        $id=[guid]::NewGuid().ToString('N')
                    Invoke-Command -Session $session -ArgumentList $profile,$id,$locked -ScriptBlock {
                        param($profile,$id,$isLocked)
                        $ErrorActionPreference='Stop'
                        $global:ready="C:\Windows\Temp\$id.ready"
                        $global:stop="C:\Windows\Temp\$id.stop"
                        $p=[Diagnostics.ProcessStartInfo]::new()
                        $p.FileName="$dir\GuestWindow.exe";$p.WorkingDirectory=$dir
                        $targetMode=if($isLocked){"Locked"}else{"Windows"}
                        $p.Arguments="test $ready $stop $targetMode"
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
                        if(!(Test-Path $ready)){
                            if($client.HasExited){$client.StandardOutput.ReadToEnd() -split "\r?\n"|Where-Object {$_ -match '^(PASS WPF|Service diagnostic|FAIL WPF)'}|Write-Host}
                            throw 'Windows client failed'
                        }
                    }

    }
        if($locked){. (Join-Path $PSScriptRoot 'rc5-lock.ps1')}
        if($env:ST_LAB_MODE -eq 'boot'){
            . (Join-Path $PSScriptRoot 'rc5-boot.ps1')
        }elseif($env:ST_LAB_MODE -eq 'link'){
            . (Join-Path $PSScriptRoot 'rc5-link.ps1')
        }else{
        Start-WindowsTunnel
        $connected=Invoke-Command -Session $session -ArgumentList $endpointPort -ScriptBlock {
            param($port)
            $proc=Get-Process 'sing-box'|Where-Object Path -eq "$dir\sing-box.exe"
            if(!$proc){return $false}
            $held=[Net.Sockets.TcpClient]::new()
            try{
                if(!$held.ConnectAsync('1.1.1.1',443).Wait(10000)){throw 'Control connection failed'}
                $tls=[Net.Security.SslStream]::new($held.GetStream(),$false)
                if(!$tls.AuthenticateAsClientAsync('1.1.1.1').Wait(12000)){throw 'Live client handshake failed'}
                $sockets=@(Get-NetTCPConnection -OwningProcess $proc.Id -RemotePort $port -State Established -ErrorAction SilentlyContinue|Where-Object {
                $_.RemoteAddress -notmatch '^(::ffff:)?(0\.|10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)' -and $_.RemoteAddress -ne '::1'
            })
                return ($sockets.Count -gt 0)
            }finally{if($tls){$tls.Dispose()};$held.Dispose()}
        }
        if(!$connected){throw 'No established native engine connection to a public VPN endpoint'}
        Write-Output 'PASS installed Windows engine connected directly to public endpoint on original port using unmodified profile'
        if($locked){
            Invoke-Command -Session $session -ScriptBlock {
                $tcp=[Net.Sockets.TcpListener]::new([ipaddress]::Loopback,0)
                $tcp.Start()
                $loop=[Net.Sockets.TcpClient]::new()
                try{
                    if(!$loop.ConnectAsync([ipaddress]::Loopback,$tcp.LocalEndpoint.Port).Wait(3000)){throw 'Loopback not available for the DNS client'}
                    $tcp.AcceptTcpClient().Dispose()
                    Write-Output 'PASS Windows loopback TCP pair in connected state'
                }finally{$tcp.Stop();$loop.Dispose()}
            }
        }
        Observe 'Windows direct' $true 4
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
        if($locked){
            Check-Blocked 'Disconnect retained strict policy'
            Invoke-Command -Session $session -ScriptBlock {Remove-Item "$env:LOCALAPPDATA\SecureTunnelWindows\profiles.dpapi" -ErrorAction Stop}
            Start-WindowsTunnel
            Observe 'strict reconnect' $true 2
            Invoke-Command -Session $session -ScriptBlock {
                $worker=Get-Process 'sing-box'|Where-Object Path -eq "$dir\sing-box.exe"
                if(!$worker){throw 'No engine'}
                $worker.Kill()
                Start-Sleep 6
            }
            Check-Blocked 'engine crash'
            Invoke-Command -Session $session -ScriptBlock {if(!$client.HasExited){$client.Kill()}}
            Set-LockUI LockOff
        }
        }
        $after=Invoke-Command -Session $session -ScriptBlock $probeBlock
        if(!$after.V4 -or $after.V4 -ne $before.V4){throw 'Windows baseline not restored after Disconnect'}
        Write-Output ("PASS Windows public exit restored after Disconnect "+$after.Details)
    }
    Write-Output "INDEPENDENT external audit failure count=$failures"
    if($failures){throw 'Independent external qualification found failures'}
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
