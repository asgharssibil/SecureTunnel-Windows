$ErrorActionPreference='Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Disposable hosted runner required' }
# Start with the actual installer and shipped unattended VM creation script.
$tag=[guid]::NewGuid().ToString('N').Substring(0,8)
$agent="GuardLab$tag"; $agentSwitch="DotLAN$tag"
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
    Write-Output 'Downloading official Windows 11 Enterprise LTSC evaluation ISO on host, not via user VPN'
    Invoke-WebRequest 'https://go.microsoft.com/fwlink/?clcid=0x409&country=us&culture=en-us&linkid=2289029' -OutFile $iso -TimeoutSec 900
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

    # A direct socket landing on this host is positive evidence of escape.
    # Listener is internal, does not relay traffic or accept user data.
    $listener=[Net.Sockets.TcpListener]::new([ipaddress]'10.77.0.1',7890)
    $listener.Start()
    # Only the internal test switch is attached. Provide a default route
    # for TUN auto-detection. The switch has no NAT or forwarding.
    Invoke-Command -Session $session -ScriptBlock {
        $nic=Get-NetIPAddress -IPAddress 10.77.0.2 -ErrorAction Stop
        New-NetRoute -InterfaceIndex $nic.InterfaceIndex -DestinationPrefix '0.0.0.0/0' -NextHop '10.77.0.1' -PolicyStore ActiveStore -ErrorAction Stop | Out-Null
    }
    Copy-Item $setup -Destination C:\Windows\Temp\guard.exe -ToSession $session
    Invoke-Command -Session $session -ArgumentList $expected -ScriptBlock {
        param($digest)
        $ErrorActionPreference='Stop'
        if ((Get-FileHash C:\Windows\Temp\guard.exe).Hash -ne $digest){throw 'Guest installer changed'}
        if ((Get-CimInstance Win32_ComputerSystem).Model -ne 'Virtual Machine'){throw 'Guest VM required'}
        $p=Start-Process C:\Windows\Temp\guard.exe -ArgumentList '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP- /TASKS=globalguard' -Wait -PassThru
        if($p.ExitCode){throw "Guest setup rejected $($p.ExitCode)"}
        function global:Direct {
            $c=[Net.Sockets.TcpClient]::new()
            try {return ($c.ConnectAsync('10.77.0.1',7890).Wait(2000) -and $c.Connected)}catch{return $false}finally{$c.Dispose()}
        }
function global:Call-Control([string]$Op,[string]$Id=''){
    $pipe=[IO.Pipes.NamedPipeClientStream]::new('.','SecureTunnel.Windows.Control.v1',[IO.Pipes.PipeDirection]::InOut,[IO.Pipes.PipeOptions]::Asynchronous,[Security.Principal.TokenImpersonationLevel]::Identification)
    try{
        $pipe.Connect(5000)
        $body=@{version=1;operation=$Op}
        if ($Id) { $body.profileId=$Id }
        $bytes=[Text.Encoding]::UTF8.GetBytes(($body|ConvertTo-Json -Compress)+[char]10)
        $pipe.Write($bytes,0,$bytes.Length)
        $reader=[IO.StreamReader]::new($pipe,[Text.Encoding]::UTF8)
        $job=$reader.ReadLineAsync()
        if (!$job.Wait(5000)) {throw 'Control timeout'}
        return ($job.Result|ConvertFrom-Json)
    }finally{$pipe.Dispose()}
}
function global:Wait-State([string]$State){
    $limit=(Get-Date).AddSeconds(65)
    do{
        Start-Sleep -Milliseconds 400
        $result=Call-Control status
        if (!$result.busy -and $result.state -eq $State) {return $result}
        if (!$result.busy -and $result.errorCode) {throw "Transition to $State failed, $($result.state) $($result.errorCode)"}
    }while ((Get-Date) -lt $limit)
    throw "Timeout waiting for $State, last state $($result.state) $($result.errorCode)"
}
function global:Add-Fixture([string]$Protocol,[string]$Id,[string]$Suffix){
    $config="ss://aes-256-gcm:$($global:fixtureKey)@10.77.0.1:7890"
    $pipe=[IO.Pipes.NamedPipeClientStream]::new('.','SecureTunnel.Windows.Provision.v1',[IO.Pipes.PipeDirection]::InOut,[IO.Pipes.PipeOptions]::Asynchronous,[Security.Principal.TokenImpersonationLevel]::Identification)
    try{
        $pipe.Connect(5000)
        $body=@{version=1;profileId=$Id;protocol=$Protocol;original=$config}
        $bytes=[Text.Encoding]::UTF8.GetBytes(($body|ConvertTo-Json -Compress))
        $pipe.Write([BitConverter]::GetBytes([int]$bytes.Length),0,4)
        $pipe.Write($bytes,0,$bytes.Length)
        $reader=[IO.StreamReader]::new($pipe,[Text.Encoding]::UTF8)
        $job=$reader.ReadLineAsync()
        if (!$job.Wait(10000)) {throw 'Provision timeout'}
        $reply=$job.Result|ConvertFrom-Json
        if ($reply.errorCode -or $reply.version -ne 1) {throw "Fixture rejected $Protocol $($reply.errorCode)"}
    }finally{$pipe.Dispose()}
}

        $r=Call-Control status
        if (!$r.globalGuard -or $r.state -ne 'Disconnected'){throw 'Global mode missing'}
        if (!(Direct)){throw 'Baseline blocked'}
        Write-Output 'PASS Windows 11 global guard installed, direct physical TCP reachable before connection'
    }
    if(!$listener.Pending()){throw 'Missing independent baseline'}
    $listener.AcceptTcpClient().Dispose()
    $listener.Stop()
    $key=[guid]::NewGuid().ToString('N')
    $challenge=[guid]::NewGuid().ToString('N')
    $cfg=Join-Path $work 'peer.json'
    $logPeer=Join-Path $work 'peer.log'
    # This internal fixture accepts a single disposable guest. Only controlled
    # echo addresses and the fixed HTTPS test destination may leave the peer.
    $peerConfig=@{
        log=@{level='info';timestamp=$true}
        inbounds=@(@{type='shadowsocks';tag='ss-in';listen='10.77.0.1';listen_port=7890;method='aes-256-gcm';password=$key})
        outbounds=@(@{type='direct';tag='direct'})
        route=@{rules=@(
            @{ip_cidr=@('198.18.11.7/32','2001:db8:7::1/128');port=18081;action='route';outbound='direct';override_address='127.0.0.1'},
            @{ip_cidr=@('1.1.1.1/32');port=443;network='tcp';action='route';outbound='direct'},
            @{action='reject'}
        )}
    }
    $peerConfig|ConvertTo-Json -Depth 10|Set-Content -Encoding ASCII $cfg
    $engine=Join-Path $root 'sing-box.exe'
    & $engine check -c $cfg
    if($LASTEXITCODE){throw 'Peer fixture config invalid'}
    $echoJob=Start-Job -ArgumentList $challenge -ScriptBlock {
        param($challenge)
        $server=[Net.Sockets.TcpListener]::new([ipaddress]::Loopback,18081)
        $server.Start()
        try{
            while($true){
                $c=$server.AcceptTcpClient()
                try{
                    $stream=$c.GetStream()
                    $stream.ReadTimeout=4000
                    if($stream.ReadByte() -eq 88){
                        $data=[Text.Encoding]::ASCII.GetBytes($challenge)
                        $stream.Write($data,0,$data.Length)
                        Write-Output 'echo sent'
                    }
                }catch{}finally{$c.Dispose()}
            }
        }finally{$server.Stop()}
    }
    $peer=Start-Process $engine -ArgumentList @('run','-c',('"'+$cfg+'"')) -RedirectStandardError $logPeer -PassThru
    Start-Sleep 4
    if($peer.HasExited -or $echoJob.State -ne 'Running'){throw 'Local test peer unavailable'}
    # Supply a second unmodified HTTPS client with its public root bundle.
    # Do not change machine trust, proxy configuration or certificate checks.
    $gitRoot=Join-Path $env:ProgramFiles 'Git\mingw64'
    $gitCurl=Join-Path $gitRoot 'bin\curl.exe'
    $ca=Join-Path $gitRoot 'etc\ssl\certs\ca-bundle.crt'
    if(!(Test-Path $ca)){$ca=Join-Path $gitRoot 'ssl\certs\ca-bundle.crt'}
    if(!(Test-Path $ca)){$ca=(Get-ChildItem $gitRoot -Filter 'ca-bundle.crt' -Recurse|Select-Object -First 1).FullName}
    $bundle=Join-Path $work 'curl-client'
    New-Item -ItemType Directory -Path $bundle|Out-Null
    Copy-Item $gitCurl $bundle
    Copy-Item "$gitRoot\bin\*.dll" $bundle
    Copy-Item $ca (Join-Path $bundle 'roots.pem')
    $trace=@(& $gitCurl --noproxy '*' --cacert $ca -fsS --max-time 12 https://1.1.1.1/cdn-cgi/trace)
    if($LASTEXITCODE -ne 0 -or !($trace -match '^ip=')){throw 'Independent peer HTTPS baseline failed'}
    Write-Output 'PASS peer HTTPS baseline'
    $clientZip=Join-Path $work 'checked-client.zip'
    Compress-Archive -Path "$bundle\*" -DestinationPath $clientZip -CompressionLevel Fastest
    Copy-Item $clientZip -Destination C:\Windows\Temp\checked-client.zip -ToSession $session
    Invoke-Command -Session $session -ScriptBlock {
        $ErrorActionPreference='Stop'
        $ProgressPreference='SilentlyContinue'
        Expand-Archive C:\Windows\Temp\checked-client.zip C:\Windows\Temp\checked-client
        & C:\Windows\Temp\checked-client\curl.exe --version|Select-Object -First 1
        if($LASTEXITCODE -ne 0){throw 'Independent HTTPS client failed'}
    }
    Invoke-Command -Session $session -ArgumentList $key,$challenge -ScriptBlock {
        param($key,$challenge)
        $global:fixtureKey=$key
        function Echo-Through([string]$addr) {
            $ip=[ipaddress]$addr
            $c=[Net.Sockets.TcpClient]::new($ip.AddressFamily)
            try{
                if(!$c.ConnectAsync($ip,18081).Wait(6000)){return $false}
                $stream=$c.GetStream()
                $stream.ReadTimeout=6000
                $stream.WriteByte(88)
                $reader=[IO.StreamReader]::new($stream)
                return ($reader.ReadToEnd() -eq $challenge)
            }catch{return $false}finally{$c.Dispose()}
        }
        $id=[guid]::NewGuid().ToString('N')
        Add-Fixture ss $id 0
        if (!(Call-Control connect $id).busy){throw 'Connection rejected'}
        $limit=(Get-Date).AddSeconds(50)
        do{Start-Sleep -Milliseconds 500;$state=Call-Control status}while($state.busy -and (Get-Date) -lt $limit)
        Write-Output "Guest route result $($state.state) $($state.errorCode)"
        if ($state.state -eq 'Connected'){
            if(Direct){throw 'Unrelated application reached physical VPN endpoint'}
            $ok4=Echo-Through '198.18.11.7'
            $ok6=Echo-Through '2001:db8:7::1'
            Write-Output "Guest challenge via encrypted peer IPv4=$ok4 IPv6=$ok6"
            $native=@(& curl.exe --noproxy '*' -fsS --max-time 12 https://1.1.1.1/cdn-cgi/trace 2>&1)
            Write-Output "Guest system curl exit $LASTEXITCODE"
            $native|Where-Object{"$_" -match '^curl: ' }|ForEach-Object{Write-Output ("System client: "+$_)}
            $client='C:\Windows\Temp\checked-client\curl.exe'
            $caBundle='C:\Windows\Temp\checked-client\roots.pem'
            $remote=@(& $client --noproxy '*' --cacert $caBundle -fsS --max-time 12 https://1.1.1.1/cdn-cgi/trace 2>&1)
            $exit=$LASTEXITCODE
            Write-Output "Guest alternate client exit $exit"
            $remote|Where-Object{"$_" -match '^curl: ' }|ForEach-Object{Write-Output ("Second client: "+$_)}
            $online=($exit -eq 0 -and [bool]($remote -match '^ip='))
            Write-Output "Guest HTTPS via encrypted peer (address redacted) success=$online"
            $ErrorActionPreference='Stop'
            $worker=Get-Process sing-box -ErrorAction Stop
            if ($worker.Path -ne "$env:ProgramFiles\SecureTunnel Development\sing-box.exe"){throw 'Wrong worker'}
            $worker.Kill()
            $null=Wait-State Guarded
            Write-Output 'PASS active route, unrelated process blocked and forced sing-box loss'
        }elseif($state.state -ne 'Guarded'){throw 'Did not reach protected state'}
        1..4|ForEach-Object{if(Direct){throw 'Direct leak after failure'}}
        if((Echo-Through '198.18.11.7') -or (Echo-Through '2001:db8:7::1')){throw 'Challenge reachable after engine failure'}
        $null=& $client --noproxy '*' --cacert $caBundle -fs --max-time 6 https://1.1.1.1/cdn-cgi/trace
        if($LASTEXITCODE -eq 0){throw 'Internet reachable after engine failure'}
        Write-Output 'PASS no guest echo payload or public HTTPS after engine loss'
        if($ok4 -and $ok6 -and $online){Write-Output 'Positive controls passed'}
        $service=Get-CimInstance Win32_Service -Filter "Name='SecureTunnelWindows'"
        if($service.ProcessId -le 0 -or $service.PathName -notmatch 'global-guard'){throw 'Unexpected service identity'}
        Stop-Process -Id $service.ProcessId -Force
        Start-Sleep 2
        if(Direct){throw 'Leak after service crash'}
        Start-Service SecureTunnelWindows
        $after=Wait-State Guarded
        if(Direct){throw 'Leak after service recovery'}
        Write-Output 'PASS block-only, service crash and restart'
        if($state.state -ne 'Connected'){Write-Output 'Missing active route'}
        $state.state
    } -OutVariable before
    $previousBoot=Invoke-Command -Session $session -ScriptBlock {(Get-CimInstance Win32_OperatingSystem).LastBootUpTime}
    Invoke-Command -Session $session -ScriptBlock {shutdown.exe /r /t 4 /f}
    Remove-PSSession $session
    $session=$null
    Start-Sleep 35
    Open-Guest
    $nextBoot=Invoke-Command -Session $session -ScriptBlock {(Get-CimInstance Win32_OperatingSystem).LastBootUpTime}
    if($nextBoot -le $previousBoot){throw 'Guest did not reboot'}
    Invoke-Command -Session $session -ScriptBlock {
        $ErrorActionPreference='Stop'
        (Get-Service SecureTunnelWindows).WaitForStatus('Running',[timespan]::FromSeconds(60))
        function global:Direct {
            $c=[Net.Sockets.TcpClient]::new()
            try {return ($c.ConnectAsync('10.77.0.1',7890).Wait(2000) -and $c.Connected)}catch{return $false}finally{$c.Dispose()}
        }
function global:Call-Control([string]$Op,[string]$Id=''){
    $pipe=[IO.Pipes.NamedPipeClientStream]::new('.','SecureTunnel.Windows.Control.v1',[IO.Pipes.PipeDirection]::InOut,[IO.Pipes.PipeOptions]::Asynchronous,[Security.Principal.TokenImpersonationLevel]::Identification)
    try{
        $pipe.Connect(5000)
        $body=@{version=1;operation=$Op}
        if ($Id) { $body.profileId=$Id }
        $bytes=[Text.Encoding]::UTF8.GetBytes(($body|ConvertTo-Json -Compress)+[char]10)
        $pipe.Write($bytes,0,$bytes.Length)
        $reader=[IO.StreamReader]::new($pipe,[Text.Encoding]::UTF8)
        $job=$reader.ReadLineAsync()
        if (!$job.Wait(5000)) {throw 'Control timeout'}
        return ($job.Result|ConvertFrom-Json)
    }finally{$pipe.Dispose()}
}
function global:Wait-State([string]$State){
    $limit=(Get-Date).AddSeconds(65)
    do{
        Start-Sleep -Milliseconds 400
        $result=Call-Control status
        if (!$result.busy -and $result.state -eq $State) {return $result}
        if (!$result.busy -and $result.errorCode) {throw "Transition to $State failed, $($result.state) $($result.errorCode)"}
    }while ((Get-Date) -lt $limit)
    throw "Timeout waiting for $State, last state $($result.state) $($result.errorCode)"
}

        $null=Wait-State Guarded
        if(Direct){throw 'Direct leak after reboot'}
        Write-Output 'PASS Windows 11 reboot with filters retained'
        $null=Call-Control disconnect
        $null=Wait-State Disconnected
        if(!(Direct)){throw 'Release failed'}
        Write-Output 'PASS release restored direct connectivity'
        $p=Start-Process "$env:ProgramFiles\SecureTunnel Development\unins000.exe" -ArgumentList '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART' -PassThru -Wait
        if($p.ExitCode -or !(Direct)){throw 'Uninstall recovery failed'}
        Write-Output 'PASS global mode uninstall'
            }

    if(@(Receive-Job $echoJob|Where-Object {$_ -eq 'echo sent'}).Count -lt 2){throw 'Independent peer evidence missing'}
    Write-Output 'PASS independent peer confirmed both payloads'
    if($before -notcontains 'Positive controls passed'){throw 'Missing IPv4, IPv6 or HTTPS evidence'}
    if($before -notcontains 'Connected'){throw 'No connected-state evidence'}
} finally {
    if($peer -and !$peer.HasExited){$peer.Kill()}
    if($echoJob){Stop-Job $echoJob;Remove-Job $echoJob}
    if($logPeer -and (Test-Path $logPeer)){Write-Output ("Peer observed connections: "+@(Select-String -Path $logPeer -Pattern 'inbound connection').Count)}
    if($listener){$listener.Stop()}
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
