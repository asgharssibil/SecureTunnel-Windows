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
    & dotnet build scripts/guest-window -c Release "-p:Installed=$root" -o $harness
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
    $challenge=[guid]::NewGuid().ToString('N')
    $cfg=Join-Path $work 'peer.json'
    $logPeer=Join-Path $work 'peer.log'
    # This internal fixture accepts a single disposable guest. Only controlled
    # echo addresses and the fixed HTTPS test destination may leave the peer.
    $peerConfig=@{
        log=@{level='info';timestamp=$true}
        inbounds=@(@{type='shadowsocks';tag='ss-in';listen='10.77.0.1';listen_port=18991;method='aes-256-gcm';password=$key})
        outbounds=@(@{type='direct';tag='direct'})
        route=@{rules=@(
            @{ip_cidr=@('198.18.11.7/32','2001:db8:7::1/128');port=18081;action='route';outbound='direct';override_address='127.0.0.1'},
            @{ip_cidr=@('1.1.1.1/32');port=443;network='tcp';action='route';outbound='direct'},
            @{ip_cidr=@('1.1.1.1/32');port=53;network='tcp';action='route';outbound='direct'},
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

    $ready=Join-Path $work 'ready';$stop=Join-Path $work 'stop'
    $p=[Diagnostics.ProcessStartInfo]::new()
    $p.FileName=(Get-Command dotnet.exe).Source
    $p.Arguments='"'+$root+'\GuestWindow.dll" '+$agent+' "'+$ready+'" "'+$stop+'"'
    $p.WorkingDirectory=$root;$p.UseShellExecute=$false
    $p.RedirectStandardInput=$true;$p.RedirectStandardOutput=$true
    $ui=[Diagnostics.Process]::Start($p)
    $ui.StandardInput.WriteLine("ss://aes-256-gcm:$key@10.77.0.1:18991")
    $ui.StandardInput.Close()
    $end=(Get-Date).AddMinutes(5)
    while(!$ui.HasExited -and !(Test-Path $ready) -and (Get-Date) -lt $end){Start-Sleep 2}
    if(!(Test-Path $ready)){throw 'Integrated GUI handshake failed'}
    if((Snapshot) -ne $base){throw 'Host IP/DNS or default route changed'}
    Write-Output 'PASS host IP, DNS and default route unchanged'
    Invoke-Command -Session $session -ArgumentList $challenge -ScriptBlock {
        param($challenge)
        $ErrorActionPreference='Stop'
        function global:Echo-Through([string]$addr) {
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

        $ok4=Echo-Through '198.18.11.7'
        $ok6=Echo-Through '2001:db8:7::1'
        Write-Output "Guest echo v4=$ok4 v6=$ok6"
        if(!$ok4 -or !$ok6){throw 'Positive transfer missing'}
        Write-Output 'PASS IPv4 and IPv6 without app proxy'
        $dns=Resolve-DnsName example.com -Server 1.1.1.1 -Type A -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue
        Write-Output ("Guest DNS answer count "+@($dns).Count)
    }
    if(@(Receive-Job $echoJob|Where-Object {$_ -eq 'echo sent'}).Count -lt 2){throw 'No independent evidence'}
    $proc=(Get-NetTCPConnection -LocalAddress 10.77.0.1 -LocalPort 7890 -State Listen).OwningProcess
    $worker=Get-Process -Id $proc
    if($worker.Path -ne $engine){throw 'Unexpected engine'}
    $worker.Kill()
    Start-Sleep 4
    Invoke-Command -Session $session -ScriptBlock {
        $ErrorActionPreference='Stop'
        if((Get-CimInstance Win32_ComputerSystem).Model -ne 'Virtual Machine'){throw 'Only in disposable VM'}
        $ip=Get-NetIPAddress -IPAddress 10.77.0.2
        try {
            Set-NetFirewallProfile -Profile Public,Private,Domain -Enabled False
            Set-DnsClientServerAddress -InterfaceIndex $ip.InterfaceIndex -ServerAddresses '8.8.8.8'
            New-NetRoute -InterfaceIndex $ip.InterfaceIndex -DestinationPrefix '1.1.1.1/32' -NextHop '10.77.0.1' -PolicyStore ActiveStore |Out-Null
            foreach($test in @('10.77.0.1:18991','10.77.0.1:445','1.1.1.1:443','8.8.8.8:53')){
                $c=[Net.Sockets.TcpClient]::new()
                try{try{[void]$c.ConnectAsync($test.Split(':')[0],[int]$test.Split(':')[1]).Wait(2000)}catch{}
                    if($c.Connected){throw "Direct access to $test"}
                }finally{$c.Dispose()}
            }
            Write-Output 'PASS direct TCP denied after crash and guest administrator firewall, DNS, route changes'
        }finally{Set-NetFirewallProfile -Profile Public,Private,Domain -Enabled True}
    }
    if((Snapshot) -ne $base){throw 'Host connectivity changed after guest crash'}
    Set-Content $stop 'done'
    if(!$ui.WaitForExit(30000) -or $ui.ExitCode){throw 'UI cleanup failed'}
    Write-Output 'PASS host IP, DNS and default route after crash'
} finally {
    if($ui){
        if(!$ui.HasExited){$ui.Kill()}
        $ui.StandardOutput.ReadToEnd()|Write-Output
    }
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
