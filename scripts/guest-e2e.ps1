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

    if($env:ST_LAB_MODE -eq 'diagnostic'){
        $engine=Join-Path $root 'sing-box.exe'
        [Console]::InputEncoding=[Text.UTF8Encoding]::new($false)
        $pair=& $engine generate reality-keypair
        $priv=($pair -match 'PrivateKey:') -replace '^.*PrivateKey:\s*',''
        $pub=($pair -match 'PublicKey:') -replace '^.*PublicKey:\s*',''
        $priv=("$priv").Trim();$pub=("$pub").Trim()
        $uuid=[guid]::NewGuid().ToString()
        if($priv.Length -ne 43 -or $pub.Length -ne 43){throw 'Ephemeral keys unavailable'}
        $dns='1.1.1.1'
        $public=[bool](Resolve-DnsName example.com. -Type A -DnsOnly -QuickTimeout -TcpOnly -Server $dns -ErrorAction SilentlyContinue|Where-Object IPAddress)
        if(!$public){
            $dns='168.63.129.16'
            if(!(Resolve-DnsName example.com. -Type A -DnsOnly -QuickTimeout -TcpOnly -Server $dns -ErrorAction SilentlyContinue|Where-Object IPAddress)){throw 'BLOCKED no independent DNS control'}
            Write-Output 'BLOCKED public TCP DNS control failed, lab peer uses platform DNS'
        }else{Write-Output 'PASS public TCP DNS positive control on separate server'}
        $cfg=@{
            log=@{disabled=$true}
            inbounds=@(@{type='vless';tag='vl';listen='127.0.0.1';listen_port=19914;users=@(@{uuid=$uuid});tls=@{enabled=$true;server_name='cloudflare-dns.com';reality=@{enabled=$true;handshake=@{server='1.1.1.1';server_port=443};private_key=$priv;short_id=@('aabbccdd')}}})
            outbounds=@(@{type='direct';tag='direct'})
            route=@{rules=@(
                @{ip_cidr=@('1.1.1.1/32');port=53;network='tcp';action='route';outbound='direct';override_address=$dns},
                @{ip_cidr=@('1.1.1.1/32');port=443;network='tcp';action='route';outbound='direct'},
                @{ip_cidr=@('198.18.11.7/32');port=18443;network='tcp';action='route';outbound='direct';override_address='1.1.1.1';override_port=443},
                @{action='reject'}
            )}
        }
        if($public){$cfg.route.rules[0].Remove('override_address')}
        $info=[Diagnostics.ProcessStartInfo]::new()
        $info.FileName=$engine;$info.WorkingDirectory=$root;$info.Arguments='run -c stdin'
        $info.UseShellExecute=$false;$info.RedirectStandardInput=$true;$info.RedirectStandardError=$true
        $extPeer=[Diagnostics.Process]::Start($info)
        $errTask=$extPeer.StandardError.ReadToEndAsync()
        $bytes=[Text.Encoding]::UTF8.GetBytes(($cfg|ConvertTo-Json -Compress -Depth 14))
        $extPeer.StandardInput.BaseStream.Write($bytes,0,$bytes.Length)
        $extPeer.StandardInput.BaseStream.Close()
        [Array]::Clear($bytes,0,$bytes.Length)
        $cfg=$null;$priv=$null;$pair=$null
        Start-Sleep 2
        if($extPeer.HasExited){
            foreach($reason in 'decode','invalid character','unknown field','bind','handshake','listen','tls','unmarshal','permission','routing'){
                if($errTask.Result -match $reason){Write-Output "OBSERVED isolated server error class $reason"}
            }
            throw 'Ephemeral server failed'
        }
        $extPeer.Kill()
        Write-Output 'PASS independent peer startup preflight on loopback'
    }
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
    if($env:ST_LAB_MODE -in 'manual','resume'){
        . (Join-Path $PSScriptRoot 'rc5-setup-check.ps1')
        if($env:ST_LAB_MODE -eq 'manual'){return}
    }else{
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
    if($env:ST_LAB_MODE -eq 'resume'){
        if(!$svcShare -or $svcShare.Enabled){throw 'Guest file copy enabled'}
        Invoke-Command -Session $session -ScriptBlock {
            $ErrorActionPreference='Stop'
            $win='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
            if((Get-ItemProperty $win).AutoAdminLogon -eq '1' -or (Get-Item $win).GetValueNames() -contains 'DefaultPassword'){throw 'Automatic login retained'}
            $policy=Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
            foreach($k in 'fDisableCdm','fDisableClip','fDisableCpm','fDisablePNPRedir'){
                if($policy.$k -ne 1){throw 'Missing RDP device restriction'}
            }
            if(Get-NetRoute -DestinationPrefix '0.0.0.0/0','::/0' -ErrorAction SilentlyContinue){throw 'Unexpected guest default route'}
            $i=(Get-NetIPAddress -IPAddress 10.77.0.2 -AddressFamily IPv4).InterfaceIndex
            $d=(Get-DnsClientServerAddress -InterfaceIndex $i -AddressFamily IPv4).ServerAddresses
            if($d){throw 'Unexpected IPv4 underlay DNS'}
            Write-Output 'PASS disabled setup login and restricted drive, clipboard, printer and device redirection'
            Write-Output 'PASS no guest default route and empty private-adapter IPv4 DNS before VPN'
        }
        Write-Output 'PASS recovered after interrupted owner process and verified guest'
        return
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
    if($env:ST_LAB_MODE -eq 'diagnostic'){
    # This job is strictly a diagnostic. Its instrumented controller is not
    # installation qualification. Only fixed labels and numeric positions leave it.
    $diag=Join-Path $env:TEMP 'st-diag.txt'
    Remove-Item $diag -Force -ErrorAction SilentlyContinue
    $control=Join-Path $root 'tools\vm-isolation\Connect-Guest.ps1'
    $src=Get-Content -Raw -LiteralPath $control
    $insert=@'
        try{
            $result=$op.EndInvoke($pending)
        }catch{
            $why=$op.InvocationStateInfo.Reason
            $record=$why.ErrorRecord
            $category=$record.CategoryInfo.Category
            $n=[int]$record.InvocationInfo.ScriptLineNumber
            $kind=$why.GetType().Name
            if($kind -notmatch '^[A-Za-z]+Exception$'){$kind='Other'}
            $msg="OBSERVED phase=$phase class=$kind line=$n category=$category"
            foreach($label in @('session','paused','not running','argument','parameter','binding','process','not found','runspace','null','available','remote','busy','disconnected','network','PSSession','not in a valid state','cannot be started','not recognized','engine exited','stopped','broken')){
                if($why.Message -match $label){$msg+=" "+$label}
            }
            Add-Content -Path (Join-Path $env:TEMP 'st-diag.txt') -Value $msg -Encoding ASCII
            throw
        }
'@
    $src=$src.Replace('        $result=$op.EndInvoke($pending)',$insert)
    Set-Content -LiteralPath $control -Value $src -Encoding ASCII
    Write-Output 'OBSERVED instrumented diagnostic run only'
    }
    if($env:ST_LAB_MODE -in 'stall','diagnostic'){
    function Guard-Snapshot {
        Get-VMNetworkAdapterExtendedAcl -VMName $agent|Sort-Object Direction,Weight|Select-Object Direction,Weight,Protocol,Action,LocalIPAddress,RemoteIPAddress,LocalPort,RemotePort|ConvertTo-Json -Compress
    }
    $expectedAcl=Guard-Snapshot
    function Confirm-Host {
        if((Guard-Snapshot) -cne $expectedAcl){throw 'STCHECK-ACL'}
        if((Snapshot) -ne $base){throw 'Host changed'}
        Write-Output 'PASS lab host public IP, DNS, routes and guest ACL unchanged'
    }
    $offline={
        $ErrorActionPreference='Stop'
        $dir='C:\Program Files\SecureTunnel Guest'
        if(Get-Process sing-box,SecureTunnel.Profiles -ErrorAction SilentlyContinue){throw 'STCHECK-ORPHAN'}
        if(Get-NetAdapter -Name STGuest -ErrorAction SilentlyContinue|Where-Object Status -eq Up){throw 'STCHECK-ADAPTER'}
        if(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -NextHop '10.77.0.1' -ErrorAction SilentlyContinue){throw 'STCHECK-ROUTE'}
        if(Get-ChildItem $dir -File -ErrorAction SilentlyContinue|Where-Object Extension -in '.pid','.zip','.route'){throw 'STCHECK-FILES'}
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
    $profile="vless://${uuid}@10.77.0.1:18992?type=tcp&security=reality&sni=cloudflare-dns.com&fp=chrome&pbk=${pub}&sid=aabbccdd#synthetic-vless"
    Copy-Item .\cmd\stprofiles\trace-roots.pem -ToSession $session -Destination C:\Windows\Temp\witness.pem
    $ownedId=(Get-VM -Name $agent).Id
    $modes='Stall','Cancel','Reuse'
    if($env:ST_LAB_MODE -eq 'diagnostic'){$modes='Guest','Stall'}
    foreach($kind in $modes){
        $ready=Join-Path $work "$kind.ready"
        $stop=Join-Path $work "$kind.stop"
        Write-Output "OBSERVED starting $kind"
        $ui=Start-Tool "$root\GuestWindow.exe" ($agent+' "'+$ready+'" "'+$stop+'" '+$kind) $root
        $reader=$ui.StandardOutput.ReadToEndAsync()
        $errors=$ui.StandardError.ReadToEndAsync()
        if($kind -eq 'Guest' -or ($kind -eq 'Stall' -and $env:ST_LAB_MODE -ne 'diagnostic')){
            $bytes=[Text.Encoding]::UTF8.GetBytes($profile)
            $ui.StandardInput.BaseStream.Write($bytes,0,$bytes.Length)
            [Array]::Clear($bytes,0,$bytes.Length)
        }
        $ui.StandardInput.BaseStream.Close()
        $end=(Get-Date).AddMinutes(8)
        $injected=$false
        while(!$ui.HasExited -and !(Test-Path $ready) -and (Get-Date) -lt $end){
            if($kind -eq 'Stall' -and !$injected -and (Test-Path ($ready+'.pause'))){
                $vm=Get-VM -Id $ownedId
                if($vm.Name -ne $agent -or $vm.Notes -ne 'SecureTunnel AgentVM v1' -or $vm.State -ne 'Running'){throw 'Lab identity changed'}
                $relay=Get-Process SecureTunnel.Relay -ErrorAction Stop
                if($relay.Path -ne "$root\SecureTunnel.Relay.exe"){throw 'Unexpected relay'}
                $watch=[Diagnostics.Stopwatch]::StartNew()
                Suspend-VM -VM $vm -Confirm:$false
                try{
                    if((Get-VM -Id $ownedId).State -ne 'Paused'){throw 'Did not suspend lab VM'}
                    Write-Output 'OBSERVED held guest during adapter or route verification'
                    if(!$relay.WaitForExit(48000)){throw 'Relay alive beyond deadline'}
                    if(Get-NetTCPConnection -LocalPort 7890 -State Listen -ErrorAction SilentlyContinue){throw 'Relay still listening'}
                    Write-Output ("PASS relay retired during forced stall after "+[int]$watch.Elapsed.TotalSeconds+" seconds")
                    $injected=$true
                }finally{Resume-VM -VM $vm -Confirm:$false}
            }
            Start-Sleep -Milliseconds 75
        }
        if(Test-Path $ready){
            if($kind -notin 'Reuse','Guest'){throw 'Unexpected verified UI after interruption'}
            Invoke-Command -Session $session -ScriptBlock $testTraffic
            Confirm-Host
            Set-Content -LiteralPath $stop -Value done
        }
        if(!$ui.WaitForExit(50000)){throw 'UI cleanup timeout'}
        $lines=$reader.Result -split '[\r\n]+'
        foreach($line in $lines){
            if($line -match '^(STAGE |PASS WPF |PASS installed WPF |FAIL (VM|WPF)|CLEANUP )'){Write-Output "OBSERVED $line"}
        }
        Write-Output ("OBSERVED "+$kind+" UI code="+$ui.ExitCode)
        if($env:ST_LAB_MODE -eq 'diagnostic'){
            if(Test-Path $diag){Get-Content -LiteralPath $diag|Where-Object {$_ -match '^OBSERVED phase=[a-z-]+ class=[a-z]+ line=[0-9]+ category=[a-z]+[A-Za-z ]*$'}|Write-Output}
            Start-Sleep 2
            Invoke-Command -Session $session -ScriptBlock {
                $d='C:\Program Files\SecureTunnel Guest'
                $w=[bool](Get-Process sing-box -ErrorAction SilentlyContinue)
                $p=[bool](Get-Process SecureTunnel.Profiles -ErrorAction SilentlyContinue)
                $r=[bool](Get-NetRoute -NextHop '10.77.0.1' -ErrorAction SilentlyContinue)
                $a=[bool](Get-NetAdapter STGuest -ErrorAction SilentlyContinue|Where-Object Status -eq Up)
                $o=@(Get-ChildItem $d -Filter '*.pid' -ErrorAction SilentlyContinue)
                Write-Output "OBSERVED worker=$w probe=$p route=$r adapter=$a markers=$($o.Count)"
            }
        }
        if($session.State -ne 'Opened' -or $session.Availability -ne 'Available'){Open-Guest}
        Confirm-Offline
        if($kind -eq 'Stall'){
            if(!$injected -or $ui.ExitCode -ne 3 -or !($lines -match 'STAGE .*timeout')){throw 'Stage timeout unconfirmed'}
        }elseif($kind -eq 'Cancel'){
            if($ui.ExitCode -or !($lines -match 'PASS WPF cancellation')){throw 'UI cancellation unconfirmed'}
        }elseif($ui.ExitCode -or !(Test-Path $ready)){throw 'Cannot reconnect after interruption'}
        if(!($lines -match 'CLEANUP complete')){throw 'Helper cleanup unconfirmed'}
        Write-Output "PASS $kind verified"
    }
        return
    }
    $failed=@()
    $scopes=@('Guest')
    if($env:WINDOWS_ONLY -eq '1'){$scopes=@('Windows')}
    foreach($scope in $scopes){
        if($scope -eq 'Windows'){
            # Test the Windows client inside the disposable guest. Limit the
            # temporary port exceptions to the three CI fixtures on the host.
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
            if($env:ST_LAB_MODE -eq 'strict'){
                Invoke-Command -Session $session -ScriptBlock {
                    $env:RUNNER_ENVIRONMENT='github-hosted'
                    $env:ST_DISPOSABLE_GUEST='1'
                    & "$dir\GuestWindow.exe" unused x y LockOn
                    if($LASTEXITCODE){throw 'Default-off or WPF lock activation failed'}
                }
            }
            # The SS fixture, unlike the TCP-only VM relay, also uses UDP.
            New-NetFirewallRule -DisplayName 'Guest SS datagrams' -Group $tag -Program $engine -LocalAddress 10.77.0.1 -LocalPort 18991 -Protocol UDP -RemoteAddress 10.77.0.2 -Direction Inbound -Action Allow|Out-Null
            foreach($d in 'Inbound','Outbound'){
                Add-VMNetworkAdapterExtendedAcl -VMName $agent -Action Allow -Direction $d -Protocol UDP -LocalIPAddress 10.77.0.2 -RemoteIPAddress 10.77.0.1 -RemotePort '18991' -Weight 194
            }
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
                    $profile=@{log=@{level='debug'};route=@{final='direct'};outbounds=@(@{type='selector';tag='auto'},@{type='vless';server='10.77.0.1';server_port=18992;uuid=$uuid;tls=@{enabled=$true;insecure=$false;server_name='cloudflare-dns.com';utls=@{enabled=$true;fingerprint='chrome'};reality=@{enabled=$true;public_key=$pub;short_id='aabbccdd'}}},@{type='direct'})}|ConvertTo-Json -Depth 10 -Compress
                }else{
                    $native=Start-Tool $fixture $kind $work
                    $lines=@()
                    while($line=$native.StandardOutput.ReadLine()){$lines+=$line}
                    if($native.HasExited -or !$lines.Count){throw 'Peer startup failed'}
                    $profile=$lines -join [Environment]::NewLine
                }
                if($scope -eq 'Guest'){
                    $ui=Start-Tool "$root\GuestWindow.exe" ($agent+' "'+$ready+'" "'+$stop+'" Guest') $root
                    $bytes=[Text.Encoding]::UTF8.GetBytes($profile)
                    $ui.StandardInput.BaseStream.Write($bytes,0,$bytes.Length)
                    $ui.StandardInput.BaseStream.Close()
                    $end=(Get-Date).AddMinutes(8)
                    while(!$ui.HasExited -and !(Test-Path $ready) -and (Get-Date) -lt $end){Start-Sleep 2}
                    if(!(Test-Path $ready)){throw 'Integrated GUI handshake failed'}
                    if((Snapshot) -ne $base){throw 'Host IP/DNS or default route changed'}
                    Write-Output 'PASS host IP, DNS and default route unchanged'
                }else{
                    Invoke-Command -Session $session -ArgumentList $profile,$id,$env:ST_LAB_MODE -ScriptBlock {
                        param($profile,$id,$testMode)
                        $ErrorActionPreference='Stop'
                        $global:ready="C:\Windows\Temp\$id.ready"
                        $global:stop="C:\Windows\Temp\$id.stop"
                        $p=[Diagnostics.ProcessStartInfo]::new()
                        $p.FileName="$dir\GuestWindow.exe";$p.WorkingDirectory=$dir
                        $mode=if($testMode -eq "strict"){"Locked"}else{"Windows"}
                        $p.Arguments="test $ready $stop $mode"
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
                }
                Invoke-Command -Session $session -ScriptBlock $testTraffic

                if($scope -eq 'Guest'){
                    Invoke-Command -Session $session -ScriptBlock {
                        $ErrorActionPreference='Stop'
                        $nic=Get-NetIPAddress -IPAddress 10.77.0.2
                        $addedRoute=$null
                        try {
                            Set-NetFirewallProfile -Profile Public,Private,Domain -Enabled False
                            $addedRoute=New-NetRoute -InterfaceIndex $nic.InterfaceIndex -DestinationPrefix '1.1.1.1/32' -NextHop '10.77.0.1' -PolicyStore ActiveStore -ErrorAction SilentlyContinue
                            foreach($port in 18991,445,3389){
                                $c=[Net.Sockets.TcpClient]::new()
                                try {try{[void]$c.ConnectAsync('10.77.0.1',$port).Wait(2000)}catch{}
                                    if($c.Connected){throw "Unexpected direct host port $port"}
                                }finally{$c.Dispose()}
                            }
                            Write-Output 'PASS active VPN: guest Administrator disabled firewall; non-relay host ports denied'
                        } finally {
                            if($addedRoute){$addedRoute|Remove-NetRoute -Confirm:$false}
                            Set-NetFirewallProfile -Profile Public,Private,Domain -Enabled True
                        }
                    }
                    Invoke-Command -Session $session -ScriptBlock $testTraffic
                }

            }catch{
                $failed+="$scope-$kind"
                Write-Output "FAIL $scope $kind at line $($_.InvocationInfo.ScriptLineNumber)"
            }finally{
                if($scope -eq 'Guest' -and $ui){
                    if($kind -eq 'ss' -and (Test-Path $ready)){
                        $proc=(Get-NetTCPConnection -LocalAddress 10.77.0.1 -LocalPort 7890 -State Listen).OwningProcess
                        $worker=Get-Process -Id $proc
                        if($worker.Path -ne (Join-Path $root 'SecureTunnel.Relay.exe')){throw 'Unexpected engine'}
                        $worker.Kill()
                        Write-Output 'Injected termination of the verified guest relay'
                        Start-Sleep 7
                    }
                    Set-Content $stop 'done'
                    if(!$ui.WaitForExit(30000)){$ui.Kill()}
                    $ui.StandardOutput.ReadToEnd()|Write-Output
                    if($ui.ExitCode -and $ui.StandardError.ReadToEnd().Contains("Unhandled exception")){Write-Output 'FAIL WPF unhandled exception'}
                    if($ui.ExitCode){$failed+="$scope-$kind-UI"}
                    Start-Sleep 5
                    Test-Fixture
                    if(!(Get-NetTCPConnection -LocalAddress 10.77.0.1 -LocalPort 18991 -State Listen -ErrorAction SilentlyContinue)){throw 'Missing denial witness'}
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
                            Clear-DnsClientCache
                            if(Resolve-DnsName tunnel-only.test. -Server 1.1.1.1 -Type A -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue){throw 'DNS answered after disconnect'}
                            Write-Output 'PASS direct TCP denied and test DNS offline with admin firewall, DNS, route changes'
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
                        if($client.ExitCode){
                            Write-Output ("FAIL Windows WPF exit "+$client.ExitCode)
                            $reason=$client.StandardError.ReadToEnd()
                            foreach($pattern in 'FileNotFoundException','UnauthorizedAccessException','BadImageFormatException','XamlParseException','FileLoadException','Win32Exception','IOException','InvalidOperationException','PlatformNotSupportedException','TypeInitializationException','NullReferenceException','To run this application','failed to load','Unhandled exception','could not be found','runtimeconfig'){
                                if($reason -match $pattern){Write-Output $pattern}
                            }
                        }
                    }
                    $result|Write-Output
                    if(($result -join " ") -notmatch "checked = True" -or ($result -join " ") -match "FAIL|checked = False"){$failed+="$scope-$kind-UI"}
                }
                if($env:ST_LAB_MODE -eq 'strict'){
                    Invoke-Command -Session $session -ScriptBlock {
                        $c=[Net.Sockets.TcpClient]::new()
                        try{
                            try{[void]$c.ConnectAsync('10.77.0.1',18991).Wait(2000)}catch{}
                            if($c.Connected){throw 'Windows direct TCP opened while locked'}
                            Write-Output 'PASS disconnected Windows test client cannot reach active physical listener'
                        }finally{$c.Dispose()}
                    }
                }
                if($native -and !$native.HasExited){$native.Kill();$native.WaitForExit()}
            }
        }
    }
    if($env:ST_LAB_MODE -eq 'strict'){
        Invoke-Command -Session $session -ScriptBlock {
            & "$dir\GuestWindow.exe" unused x y LockOff
            if($LASTEXITCODE){throw 'WPF unlock failed'}
            $c=[Net.Sockets.TcpClient]::new()
            try{if(!$c.ConnectAsync('10.77.0.1',18991).Wait(6000) -or !$c.Connected){throw 'Positive unlock control absent'}}
            finally{$c.Dispose()}
            Write-Output 'PASS direct TCP restored after explicit switch off'
        }
    }
    if($scopes -contains 'Windows'){
        $auto=Invoke-Command -Session $session -ScriptBlock {$global:stMissingAuto}
        if($auto){$failed+='WireGuard-automatic-setup'}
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
