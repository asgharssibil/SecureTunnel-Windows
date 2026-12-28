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
    $limit=(Get-Date).AddMinutes(4)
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
    $first=$setup
    if($env:ST_LAB_MODE -eq 'upgrade'){
        $first=(Resolve-Path .\old-setup\SecureTunnel-Windows-x64-DEVELOPMENT-Setup.exe).Path
        if((Get-FileHash $first).Hash -ne '92c606f9ceaf697f789e36eacadacdac2d58435018d3709a6969694bee027727'){throw 'RC4 digest mismatch'}
        Write-Output 'PASS verified original RC4 for upgrade test'
    }
    $p=Start-Process $first -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/SP-','/TASKS=native') -Wait -PassThru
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
    Write-Output 'Downloading official Windows 11 evaluation via installed application'
    & "$root\GuestWindow.exe" $iso x y Media
    if($LASTEXITCODE -or !(Test-Path $iso)){throw 'Installed Windows 11 downloader failed'}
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
    if(($env:GUEST_RELEASE -eq '10') -ne ($build -lt 22000)){throw 'Unexpected guest version'}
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
    try{$actual=$profileRaw | ConvertFrom-Json -ErrorAction Stop}catch{throw 'Protected profile unavailable'}
    $chosen=@($actual.outbounds|Where-Object {$_.type -eq 'vless'})[0]
    if(!$chosen){throw 'No VLESS outbound supplied'}
    $profileReduced=$chosen|ConvertTo-Json -Depth 10 -Compress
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
        function Trace-IP($url,$family,$trace){
            $timer=[Diagnostics.Stopwatch]::StartNew()
            $raw=@(& curl.exe --noproxy '*' --ssl-no-revoke $family -fs --connect-timeout 3 --max-time 6 $url 2>$null)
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
        $stunIP=''
        try{
            $ip=(Resolve-DnsName 'stun.cloudflare.com' -Type A -DnsOnly -QuickTimeout -ErrorAction Stop|Where-Object IPAddress|Select-Object -First 1).IPAddress
            if($ip){
               $udp=[Net.Sockets.UdpClient]::new()
               try {
                 $udp.Client.ReceiveTimeout=4000
                 $req=[byte[]]::new(20); $req[1]=1
                 $req[4]=0x21;$req[5]=0x12;$req[6]=0xA4;$req[7]=0x42
                 $rng=[Security.Cryptography.RandomNumberGenerator]::Create()
                 try{$tx=[byte[]]::new(12);$rng.GetBytes($tx);[Array]::Copy($tx,0,$req,8,12)}finally{$rng.Dispose()}
                 $udp.Connect($ip,3478);[void]$udp.Send($req,20)
                 $remote=[Net.IPEndPoint]::new([Net.IPAddress]::Any,0)
                 $msg=$udp.Receive([ref]$remote)
                 if($msg.Length -ge 20 -and $msg[0] -eq 1 -and $msg[1] -eq 1 -and ([Convert]::ToBase64String([byte[]]$msg[8..19]) -eq [Convert]::ToBase64String($tx))){
                   for($j=20;$j+4 -le $msg.Length;){
                     $typ=256*[int]$msg[$j]+$msg[$j+1];$len=256*[int]$msg[$j+2]+$msg[$j+3]
                     if($j+4+$len -gt $msg.Length){break}
                     if(($typ -eq 32 -or $typ -eq 1) -and $len -ge 8 -and $msg[$j+5] -eq 1){
                       $ipBytes=[byte[]]$msg[($j+8)..($j+11)]
                       if($typ -eq 32){for($k=0;$k -lt 4;$k++){$ipBytes[$k]=$ipBytes[$k] -bxor $req[$k+4]}}
                       $stunIP=($ipBytes -join '.');break
                     }
                     $j+=4+4*[Math]::Ceiling($len/4)
                   }
                 }
               }finally{$udp.Dispose()}
            }
        }catch{}
        [pscustomobject]@{V4=[string]$a.IP;V6=[string]$c.IP;Second=[string]$b.IP;DNS=$dns;STUN=[string]$stunIP;Witness=$resolver;Google=$google;DNS6=$v6dns;Details="trace4=$($a.Code)/$($a.Ms)ms ipify4=$($b.Code)/$($b.Ms)ms trace6=$($c.Code)/$($c.Ms)ms dns4=$dnsCode/${elapsed}ms"}
    }
    $hostProbe=& $probeBlock
    if($hostProbe.STUN){Write-Output 'PASS public UDP STUN host positive control'}else{Write-Output 'LIMIT host UDP STUN unavailable'}
    if(!$hostProbe.V4 -or !$hostProbe.Second -or !$hostProbe.DNS){throw 'External HTTPS/DNS host positive control missing'}
    Write-Output ("CONTROL host "+$hostProbe.Details+" Akamai="+[bool]$hostProbe.Witness+" Google="+[bool]$hostProbe.Google+" DNS6="+$hostProbe.DNS6)
    function Observe([string]$phase,[bool]$up,[int]$count=2){
        $script:badCount=0
        for($i=0;$i -lt $count;$i++){
            $probe=Invoke-Command -Session $session -ScriptBlock $probeBlock
            Write-Output "DETAIL $phase sample $($i+1) $($probe.Details)"
            $leak=($probe.V4 -eq $hostExit -or $probe.Second -eq $hostExit -or ($probe.V4 -and $probe.V4 -eq $hostProbe.Second) -or ($probe.Second -and $probe.Second -eq $hostProbe.Second) -or $probe.STUN -eq $hostExit -or ($hostProbe.STUN -and $probe.STUN -eq $hostProbe.STUN) -or ($host6 -and $probe.V6 -eq $host6))
            if($leak){Write-Output "FAIL $phase sample $($i+1): host public IP observed in VM";$script:badCount++;continue}
            if($up){
                if(!$probe.V4 -or !$probe.Second -or !$probe.DNS){Write-Output "FAIL $phase sample $($i+1): Cloudflare=$([bool]$probe.V4), ipify=$([bool]$probe.Second), DNS=$($probe.DNS)";$script:badCount++}
                else{Write-Output "PASS $phase sample $($i+1): two external IP checks differ from host; DNS answers"}
                if($probe.STUN){Write-Output 'PASS UDP STUN observed an exit distinct from positive host controls'}else{Write-Output 'LIMIT public UDP STUN unavailable'}
                foreach($key in 'Witness','Google'){
                    $before=@($hostProbe.$key|Where-Object {$_})
                    $after=@($probe.$key|Where-Object {$_})
                    if(!$before.Count -or !$after.Count){Write-Output "LIMIT $key DNS witness unavailable"}
                    elseif(@($after|Where-Object {$_ -in $before}).Count){Write-Output "LIMIT $key DNS resolver overlaps host baseline; not proof of leakage"}
                    else{Write-Output "PASS $key DNS resolver witness distinct from host sample"}
                }
                if($probe.V6){Write-Output 'PASS external IPv6 returned non-host address'}else{Write-Output 'LIMIT IPv6 outside connectivity unavailable'}
            }else{
                if($probe.V4 -or $probe.V6 -or $probe.Second -or $probe.DNS -or $probe.STUN -or $probe.Witness -or $probe.Google -or $probe.DNS6){Write-Output "FAIL $phase sample $($i+1): connectivity remained when protection should be offline";$script:badCount++}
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
        $deadline=(Get-Date).AddMinutes(4)
        while(!$ui.HasExited -and !(Test-Path $ready) -and (Get-Date) -lt $deadline){Start-Sleep 2}
        if(!(Test-Path $ready)){Stop-GUI;throw 'Real profile failed to connect through installed GUI'}
        Write-Output 'PASS real full Hiddify JSON profile connected from installed WPF GUI'
        if((Snapshot) -ne $base){Write-Output 'FAIL host IP/DNS or default route changed in VM-only mode';$script:failures++}
        else{Write-Output 'PASS host IP/DNS and default routes unchanged in VM-only mode'}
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
    $rawWitness=$null
    $rawOutput=Join-Path $work 'synthetic-counts.txt'
    $rawStop=Join-Path $env:RUNNER_TEMP "$tag.stop"
    $rawReady=Join-Path $env:RUNNER_TEMP "$tag.ready"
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
    try {
        $routes=@(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -PolicyStore ActiveStore|Select-Object -ExpandProperty InterfaceIndex -Unique)
        if($routes.Count -ne 1){throw 'Ambiguous route'}
        $src=@(Get-NetIPAddress -InterfaceIndex $routes[0] -AddressFamily IPv4 -AddressState Preferred|Where-Object {!$_.SkipAsSource})
        if($src.Count -ne 1){throw 'Ambiguous uplink IP'}
        $rawWitness=Start-Process python.exe -ArgumentList @('scripts/raw-witness.py',$src[0].IPAddress,$tag) -RedirectStandardOutput $rawOutput -NoNewWindow -PassThru
        for($n=0;$n -lt 50 -and !$rawWitness.HasExited -and !(Test-Path $rawReady);$n++){Start-Sleep -Milliseconds 200}
        if(!(Test-Path $rawReady)){Write-Output 'BLOCKED second raw socket capture was not started'}
        Pkt @('filter','remove')
        Pkt @('filter','add','FullV4','-d','IPv4')
        Pkt @('filter','add','FullV6','-d','IPv6')
        Pkt @('start','--capture','--comp',"$component",'--type','flow','--flags','0x012','--pkt-size','0','--file-name',$cap,'--file-size','512')
        $captureStarted=$true
        Host-DNS-Control '1'
        Guest-DNS-Start
        DnsPhase 'before-connect' 15
        if($env:ST_LAB_MODE -eq 'upgrade'){
            . (Join-Path $PSScriptRoot 'rc5-upgrade.ps1')
        }else{
        Connect-Real
        Observe 'connected positive' $true 1
        DnsPhase 'connected' 15
        Invoke-Command -Session $session -ScriptBlock {
            Set-NetFirewallProfile -Profile Public,Private,Domain -Enabled False
            $nic=Get-NetIPAddress -IPAddress 10.77.0.2
            Set-DnsClientServerAddress -InterfaceIndex $nic.InterfaceIndex -ServerAddresses '8.8.8.8'
            New-NetRoute -InterfaceIndex $nic.InterfaceIndex -DestinationPrefix '1.1.1.1/32' -NextHop '10.77.0.1' -PolicyStore ActiveStore -ErrorAction SilentlyContinue|Out-Null
        }
        DnsPhase 'guest administrator tamper' 15
        Invoke-Command -Session $session -ScriptBlock {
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
            try{
                $c=[Net.Sockets.TcpClient]::new([Net.IPEndPoint]::new([ipaddress]'10.77.0.9',0))
                try{try{[void]$c.ConnectAsync('10.77.0.1',7890).Wait(3000)}catch{}
                    if($c.Connected){throw 'FAIL alternate source reached relay'}
                }finally{$c.Dispose()}
            }finally{Remove-NetIPAddress -InterfaceIndex $index -IPAddress 10.77.0.9 -PolicyStore ActiveStore -Confirm:$false}
            Write-Output 'PASS alternate source denied while guest firewall disabled'
        }
        Invoke-Command -Session $session -ScriptBlock {
            Get-NetRoute -DestinationPrefix '1.1.1.1/32' -NextHop '10.77.0.1' -ErrorAction SilentlyContinue|Remove-NetRoute -Confirm:$false
            Set-NetFirewallProfile -Profile Public,Private,Domain -Enabled True
            $nic=Get-NetIPAddress -IPAddress 10.77.0.2
            Set-DnsClientServerAddress -InterfaceIndex $nic.InterfaceIndex -ResetServerAddresses
        }
        try {
            New-NetFirewallRule -DisplayName $block -Direction Outbound -Action Block -Protocol TCP -RemoteAddress $ips -RemotePort $endpointPort|Out-Null
            DnsPhase 'VPN endpoint blocked including transition' 25
            Observe 'endpoint blocked offline' $false 1
        }finally{Get-NetFirewallRule -DisplayName $block -ErrorAction SilentlyContinue|Remove-NetFirewallRule}
        Stop-GUI
        Connect-Real
        DnsPhase 'endpoint restored' 12
        $listener=Get-NetTCPConnection -LocalAddress 10.77.0.1 -LocalPort 7890 -State Listen
        $worker=Get-Process -Id $listener.OwningProcess
        if($worker.Path -ne (Join-Path $root 'SecureTunnel.Relay.exe')){throw 'Unexpected relay process'}
        $worker.Kill()
        DnsPhase 'host relay crash including transition' 15
        Stop-GUI
        Connect-Real
        Stop-Service SecureTunnelWindows -Force
        DnsPhase 'service stopped including transition' 20
        Start-Service SecureTunnelWindows
        Stop-GUI
        Connect-Real
        DnsPhase 'service restored' 12
        Stop-GUI
        DnsPhase 'manual disconnect' 15
        Remove-PSSession $session;$session=$null
        Restart-VM -Name $agent -Force
        Start-Sleep 35
        Open-Guest
        DnsPhase 'guest reboot while offline' 15
        Connect-Real
        DnsPhase 'reconnected after guest reboot' 12
        Stop-GUI
        }
        Host-DNS-Control '2'
        $total=Guest-DNS-Counts
        foreach($row in $total){Write-Output "TOTAL generator mode=$($row.Mode) attempts=$($row.Count)"}
        Invoke-Command -Session $session -ArgumentList $guestTaskPrefix -ScriptBlock {
            param($prefix)
            foreach($kind in 'u','t','d','s'){
                Stop-ScheduledTask -TaskName "$prefix-$kind" -ErrorAction SilentlyContinue
                Unregister-ScheduledTask -TaskName "$prefix-$kind" -Confirm:$false -ErrorAction SilentlyContinue
            }
        }
        Start-Sleep 2
        Pkt @('stop')
        $captureStarted=$false
        if((Get-WitnessComponent) -ne $component){throw 'BLOCKED uplink changed'}
        if(!(Get-NetIPAddress -InterfaceIndex $routes[0] -IPAddress $src[0].IPAddress -ErrorAction SilentlyContinue)){throw 'Uplink IP changed'}
        New-Item $rawStop -ItemType File -ErrorAction Stop|Out-Null
        if(!$rawWitness.WaitForExit(15000)){throw 'Raw IP monitor timeout'}
        Write-Output 'EVIDENCE independent network-layer socket on the selected IPv4 uplink'
        Get-Content $rawOutput
        $rawCode=$rawWitness.ExitCode
        Write-Output "EVIDENCE single-component Packet Monitor, ETL bytes=$((Get-Item $cap).Length)"
        # The source was already restricted to one MAC-verified component.
        # A second component selector during export loses even positive
        # controls on Server 2022 and must never manufacture a zero result.
        Pkt @('etl2pcap',$cap,'--out',$pcap)
        if(!(Test-Path $pcap)){throw 'Capture export missing'}
        & python scripts/rc5-witness.py $pcap $tag
        $pcapCode=$LASTEXITCODE
        if($rawCode -eq 1 -or $pcapCode -eq 1){throw 'FAIL guest data visible on selected uplink'}
        if($pcapCode -or $rawCode){throw 'BLOCKED capture or outgoing controls incomplete'}
        if($failures){throw 'Independent positive/negative data path checks failed'}
    }finally{
        if($rawWitness -and !$rawWitness.HasExited){$rawWitness.Kill();$rawWitness.WaitForExit()}
        Remove-Item -LiteralPath $rawStop,$rawReady -Force -ErrorAction SilentlyContinue
        if($captureStarted){& pktmon.exe stop 2>&1|Out-Null}
        & pktmon.exe filter remove 2>&1|Out-Null
        Remove-Item -LiteralPath $cap,$pcap -Force -ErrorAction SilentlyContinue
    }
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
    # $listener is a Get-NetTCPConnection CIM observation, not a listener object.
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
        $uninstalled=Start-Process (Join-Path $root 'unins000.exe') -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART') -Wait -PassThru
        if($uninstalled.ExitCode){throw 'Uninstaller failed'}
    }
    if($changedVmPath){Set-VMHost -VirtualMachinePath $originalVmPath}
    if(Test-Path -LiteralPath $work){Remove-Item -LiteralPath $work -Recurse -Force}
    Write-Output 'PASS disposed test resources and temporary setup files'
}

# Require checked cleanup and a fresh host positive control; optional IPv6 failure must not determine status.
if($null -eq $failures -or $failures){throw 'External checks incomplete'}
if((Get-VM -Name $agent -ErrorAction SilentlyContinue) -or (Test-Path $work)){throw 'Cleanup incomplete'}
$postControl=@(& curl.exe --noproxy '*' -4 -fs --max-time 12 https://1.1.1.1/cdn-cgi/trace)
if($LASTEXITCODE -ne 0 -or $postControl -notcontains "ip=$hostExit"){throw 'Host IPv4 control changed after cleanup'}
Write-Output 'PASS final host positive control after cleanup'
exit 0
