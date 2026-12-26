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
    if($env:GUEST_RELEASE -eq '10'){
        Invoke-WebRequest 'https://software-download.microsoft.com/download/pr/19044.1288.211006-0501.21h2_release_svc_refresh_CLIENT_LTSC_EVAL_x64FRE_en-us.iso' -OutFile $iso -TimeoutSec 900
        if((Get-FileHash $iso).Hash -ne 'e4ab2e3535be5748252a8d5d57539a6e59be8d6726345ee10e7afd2cb89fefb5'){throw 'Windows 10 ISO hash mismatch'}
    }else{
        Invoke-WebRequest 'https://go.microsoft.com/fwlink/?clcid=0x409&country=us&culture=en-us&linkid=2289029' -OutFile $iso -TimeoutSec 900
    }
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
    $key=[guid]::NewGuid().ToString('N')
    $engine=Join-Path $root 'sing-box.exe'
    $fixture=(Resolve-Path .\dot-setup\fixture.exe).Path
    $uuid=[guid]::NewGuid().ToString()
    $pair=& $engine generate reality-keypair
    if($LASTEXITCODE){throw 'Test keys unavailable'}
    $priv=($pair -match 'PrivateKey:') -replace '^.*PrivateKey:\s*',''
    $pub=($pair -match 'PublicKey:') -replace '^.*PublicKey:\s*',''
    $priv=("$priv").Trim();$pub=("$pub").Trim()
    if($priv.Length -ne 43 -or $pub.Length -ne 43){throw 'Test peer keys unavailable'}
    $peerConfig=@{
        log=@{disabled=$true}
        inbounds=@(
          @{type='shadowsocks';tag='ss-in';listen='10.77.0.1';listen_port=18991;method='aes-256-gcm';password=$key},
          @{type='vless';tag='vl';listen='10.77.0.1';listen_port=18992;users=@(@{uuid=$uuid});tls=@{enabled=$true;server_name='cloudflare-dns.com';reality=@{enabled=$true;handshake=@{server='1.1.1.1';server_port=443};private_key=$priv;short_id=@('aabbccdd')}}}
        )
        outbounds=@(@{type='direct';tag='direct'})
        route=@{rules=@(
            @{ip_cidr=@('198.18.11.7/32','2001:db8:7::1/128');port=18081;action='route';outbound='direct';override_address='127.0.0.1'},
            @{ip_cidr=@('1.1.1.1/32');port=@(443,53);network='tcp';action='route';outbound='direct'},
            @{action='reject'}
        )}
    }
    function Start-Tool($file,$arguments,$dir){
        $p=[Diagnostics.ProcessStartInfo]::new()
        $p.FileName=$file;$p.Arguments=$arguments;$p.WorkingDirectory=$dir
        $p.UseShellExecute=$false;$p.RedirectStandardInput=$true;$p.RedirectStandardOutput=$true;$p.RedirectStandardError=$true
        return [Diagnostics.Process]::Start($p)
    }
    $peer=Start-Tool $engine 'run -c stdin' $root
    $peer.StandardInput.Write(($peerConfig|ConvertTo-Json -Compress -Depth 12))
    $peer.StandardInput.Close()
    $echoJob=Start-Job -ScriptBlock {
        $s=[Net.Sockets.TcpListener]::new([ipaddress]::Loopback,18081)
        $s.Start()
        try{
            while($true){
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
                $b=$s.Receive([ref]$endpoint)
                $null=$s.Send($b,$b.Length,$endpoint)
                Write-Output 'UDP'
            }
        }finally{$s.Dispose()}
    }
    Start-Sleep 4
    if($peer.HasExited -or $echoJob.State -ne 'Running' -or $udpJob.State -ne 'Running'){throw 'Local test peer unavailable'}
    $testTraffic={
        $ErrorActionPreference='Stop'
        $count=0
        foreach($addr in '198.18.11.7','2001:db8:7::1'){
            $ip=[ipaddress]$addr
            foreach($proto in 'tcp','udp'){
                $ok=$false;$c=$null
                try{
                    $sent=[guid]::NewGuid().ToByteArray()
                    if($proto -eq 'tcp'){
                        $c=[Net.Sockets.TcpClient]::new($ip.AddressFamily)
                        if(!$c.ConnectAsync($ip,18081).Wait(6000)){throw 'no TCP'}
                        $stream=$c.GetStream();$stream.ReadTimeout=6000
                        $stream.Write($sent,0,$sent.Length)
                        $b=New-Object byte[] 16
                        $n=0
                        while($n -lt 16){$read=$stream.Read($b,$n,16-$n);if(!$read){break};$n+=$read}
                    }else{
                        $c=[Net.Sockets.UdpClient]::new($ip.AddressFamily)
                        $c.Client.ReceiveTimeout=6000
                        $dest=[Net.IPEndPoint]::new($ip,18081)
                        $c.Connect($dest)
                        $null=$c.Send($sent,$sent.Length)
                        $b=$c.Receive([ref]$dest)
                    }
                    $ok=([Convert]::ToBase64String($sent) -eq [Convert]::ToBase64String($b))
                }catch{}finally{if($c){$c.Dispose()}}
                if($ok){$count++;Write-Output "PASS $proto $addr"}else{Write-Output "FAIL $proto $addr"}
            }
        }
        Clear-DnsClientCache
        $dns=Resolve-DnsName example.com -Server 1.1.1.1 -Type A -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue
        if($dns|Where-Object {$_.IPAddress}){$count++;Write-Output 'PASS DNS A response'}else{Write-Output 'FAIL DNS'}
        if($count -ne 5){throw 'Transfer or DNS failed'}
    }
    $failed=@()
    foreach($scope in 'Guest','Windows'){
        if($scope -eq 'Windows'){
            # Test the Windows client inside the disposable guest. Limit the
            # temporary port exceptions to the three CI fixtures on the host.
            if((Get-VM $agent).Notes -ne 'SecureTunnel AgentVM v1'){throw 'Unexpected test VM'}
            Copy-Item $setup -Destination C:\Windows\Temp\install.exe -ToSession $session
            Invoke-Command -Session $session -ArgumentList $expected -ScriptBlock {
                param($digest)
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
                try{& "$dir\tools\vm-isolation\Install-WireGuard.ps1"}catch{Write-Output 'FAIL WireGuard MSI installation in offline guest'}
                Write-Output 'PASS clean installation inside Windows guest'
            }
            Copy-Item "$harness\GuestWindow.*" -Destination $root -ToSession $session
            foreach($port in 18991,18992,18993){
                $protocol='TCP';$app=$engine
                if($port -eq 18993){$protocol='UDP';$app=$fixture}
                New-NetFirewallRule -DisplayName "Guest fixture $port" -Group $tag -Program $app -LocalAddress 10.77.0.1 -LocalPort $port -Protocol $protocol -RemoteAddress 10.77.0.2 -Direction Inbound -Action Allow|Out-Null
                foreach($d in 'Inbound','Outbound'){
                    Add-VMNetworkAdapterExtendedAcl -VMName $agent -Action Allow -Direction $d -Protocol $protocol -LocalIPAddress 10.77.0.2 -RemoteIPAddress 10.77.0.1 -RemotePort "$port" -Weight ($port-18800)
                }
            }
        }
        foreach($kind in 'ss','WireGuard','AmneziaWG','Reality'){
            $ui=$null;$native=$null
            $id=[guid]::NewGuid().ToString('N')
            $ready=Join-Path $work "ready-$id";$stop=Join-Path $work "stop-$id"
            Write-Output "START $scope $kind"
            try{
                if($kind -eq 'ss'){
                    $profile=@{type='shadowsocks';server='10.77.0.1';server_port=18991;method='aes-256-gcm';password=$key}|ConvertTo-Json -Compress
                }elseif($kind -eq 'Reality'){
                    $profile="vless://$uuid@10.77.0.1:18992?encryption=none&security=reality&sni=cloudflare-dns.com&fp=chrome&pbk=$pub&sid=aabbccdd"
                }else{
                    $native=Start-Tool $fixture $kind $work
                    $lines=@()
                    while($line=$native.StandardOutput.ReadLine()){$lines+=$line}
                    if($native.HasExited -or !$lines.Count){throw 'Peer startup failed'}
                    $profile=$lines -join [Environment]::NewLine
                }
                if($scope -eq 'Guest'){
                    $ui=Start-Tool "$root\GuestWindow.exe" ($agent+' "'+$ready+'" "'+$stop+'" Guest') $root
                    $ui.StandardInput.Write($profile);$ui.StandardInput.Close()
                    $end=(Get-Date).AddMinutes(4)
                    while(!$ui.HasExited -and !(Test-Path $ready) -and (Get-Date) -lt $end){Start-Sleep 2}
                    if(!(Test-Path $ready)){throw 'Integrated GUI handshake failed'}
                    if((Snapshot) -ne $base){throw 'Host IP/DNS or default route changed'}
                    Write-Output 'PASS host IP, DNS and default route unchanged'
                }else{
                    Invoke-Command -Session $session -ArgumentList $profile,$id -ScriptBlock {
                        param($profile,$id)
                        $ErrorActionPreference='Stop'
                        $global:ready="C:\Windows\Temp\$id.ready"
                        $global:stop="C:\Windows\Temp\$id.stop"
                        $p=[Diagnostics.ProcessStartInfo]::new()
                        $p.FileName="$dir\GuestWindow.exe";$p.WorkingDirectory=$dir
                        $p.Arguments="test $ready $stop Windows"
                        $p.UseShellExecute=$false;$p.RedirectStandardInput=$true;$p.RedirectStandardOutput=$true;$p.RedirectStandardError=$true
                        $p.EnvironmentVariables['RUNNER_ENVIRONMENT']='github-hosted'
                        $p.EnvironmentVariables['ST_DISPOSABLE_GUEST']='1'
                        $global:client=[Diagnostics.Process]::Start($p)
                        $client.StandardInput.Write($profile);$client.StandardInput.Close()
                        $end=(Get-Date).AddSeconds(140)
                        while(!$client.HasExited -and !(Test-Path $ready) -and (Get-Date) -lt $end){Start-Sleep 2}
                        if(!(Test-Path $ready)){throw 'Windows client failed'}
                    }
                }
                Invoke-Command -Session $session -ScriptBlock $testTraffic
            }catch{
                $failed+="$scope-$kind"
                Write-Output "FAIL $scope $kind at line $($_.InvocationInfo.ScriptLineNumber)"
            }finally{
                if($scope -eq 'Guest' -and $ui){
                    if($kind -eq 'ss' -and (Test-Path $ready)){
                        $proc=(Get-NetTCPConnection -LocalAddress 10.77.0.1 -LocalPort 7890 -State Listen).OwningProcess
                        $worker=Get-Process -Id $proc
                        if($worker.Path -ne $engine){throw 'Unexpected engine'}
                        $worker.Kill()
                        Start-Sleep 7
                    }
                    Set-Content $stop 'done'
                    if(!$ui.WaitForExit(30000)){$ui.Kill()}
                    $ui.StandardOutput.ReadToEnd()|Write-Output
                    if($ui.ExitCode -and $ui.StandardError.ReadToEnd().Contains("Unhandled exception")){Write-Output 'FAIL WPF unhandled exception'}
                    if($ui.ExitCode){$failed+="$scope-$kind-UI"}
                    Start-Sleep 5
                    Invoke-Command -Session $session -ScriptBlock {
                        $ErrorActionPreference='Stop'
                        if((Get-CimInstance Win32_ComputerSystem).Model -ne 'Virtual Machine'){throw 'Disposable VM required'}
                        $ip=Get-NetIPAddress -IPAddress 10.77.0.2
                        $route=$null
                        try{
                            Set-NetFirewallProfile -Profile Public,Private,Domain -Enabled False
                            Set-DnsClientServerAddress -InterfaceIndex $ip.InterfaceIndex -ServerAddresses '8.8.8.8'
                            $route=New-NetRoute -InterfaceIndex $ip.InterfaceIndex -DestinationPrefix '1.1.1.1/32' -NextHop '10.77.0.1' -PolicyStore ActiveStore
                            foreach($test in @('10.77.0.1:18991','10.77.0.1:445','1.1.1.1:443','8.8.8.8:53')){
                                $c=[Net.Sockets.TcpClient]::new()
                                try{try{[void]$c.ConnectAsync($test.Split(':')[0],[int]$test.Split(':')[1]).Wait(2000)}catch{}
                                    if($c.Connected){throw "Direct access to $test"}
                                }finally{$c.Dispose()}
                            }
                            Write-Output 'PASS direct TCP denied with admin firewall, DNS, route changes'
                        }finally{
                            if($route){$route|Remove-NetRoute -Confirm:$false}
                            Set-NetFirewallProfile -Profile Public,Private,Domain -Enabled True
                            Set-DnsClientServerAddress -InterfaceIndex $ip.InterfaceIndex -ResetServerAddresses
                        }
                    }
                    if((Snapshot) -ne $base){throw 'Host connectivity changed after disconnection'}
                    Write-Output 'PASS host IP, DNS and default route after disconnection'
                }elseif($scope -eq 'Windows'){
                    $result=Invoke-Command -Session $session -ScriptBlock {
                        if(!$client){return 'FAIL missing UI'}
                        Set-Content $stop 'stop'
                        if(!$client.WaitForExit(50000)){$client.Kill()}
                        $client.StandardOutput.ReadToEnd()
                        if($client.ExitCode){'FAIL Windows WPF exit'}
                    }
                    $result|Write-Output
                    if($result -match 'FAIL|checked = False'){$failed+="$scope-$kind-UI"}
                }
                if($native -and !$native.HasExited){$native.Kill();$native.WaitForExit()}
            }
        }
    }
    if($failed.Count){throw ("Unqualified cases "+($failed -join ', '))}
} finally {
    if($ui -and !$ui.HasExited){$ui.Kill()}
    if($native -and !$native.HasExited){$native.Kill()}
    if($udpJob){Stop-Job $udpJob;Remove-Job $udpJob}
    Get-NetFirewallRule -Group $tag -ErrorAction SilentlyContinue|Remove-NetFirewallRule
    if(Test-Path $root){Remove-Item "$root\GuestWindow.*" -Force -ErrorAction SilentlyContinue}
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
