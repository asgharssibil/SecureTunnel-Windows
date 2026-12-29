# A dedicated private Hyper-V segment on the outer test runner. Only the
# disposable inner Windows 11 installation is ever locked or rebooted.
if(!$locked -or $role -ne 'Lab' -or !$session -or !$ownedNat -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:ST_LAB_MODE -ne 'boot'){throw 'Disposable VM required'}
if((Get-VM $agent).Id -ne $id -or (Get-VMNetworkAdapter -VMName $agent).SwitchName -ne $natName -or $natName -ne "STLab$tag"){throw 'Wrong test network'}
$uplinks=@('10.243.18.1','fd4c:243:18::1')
$sources=@('10.243.18.2','fd4c:243:18::2')
$tcp=@()
$udp=@()
$held=@()
$port=45379
try{
    $null=New-NetIPAddress -InterfaceIndex $labIndex -IPAddress $uplinks[1] -PrefixLength 64 -AddressFamily IPv6 -PolicyStore ActiveStore
    Invoke-Command -Session $session -ScriptBlock {
        $ErrorActionPreference='Stop'
        $nic=Get-NetIPAddress -IPAddress '10.243.18.2'
        if(!$nic -or (Get-CimInstance Win32_ComputerSystem).Model -ne 'Virtual Machine'){throw 'Wrong lab'}
        $null=New-NetIPAddress -InterfaceIndex $nic.InterfaceIndex -IPAddress 'fd4c:243:18::2' -PrefixLength 64 -AddressFamily IPv6
        Start-Sleep 6
        if(!(Get-NetIPAddress -IPAddress 'fd4c:243:18::2' -AddressState Preferred)){throw 'Missing IPv6 source'}
    }
    foreach($n in 0,1){
        foreach($proto in 'TCP','UDP'){
            $null=New-NetFirewallRule -DisplayName 'Disposable private dual-stack witness' -Group $tag -Direction Inbound -Protocol $proto -LocalAddress $uplinks[$n] -RemoteAddress $sources[$n] -LocalPort $port -InterfaceAlias "vEthernet ($natName)" -Action Allow
        }
        $dest=[Net.IPEndPoint]::new([ipaddress]$uplinks[$n],$port)
        $listener=[Net.Sockets.TcpListener]::new($dest)
        $listener.Start()
        $tcp+=$listener
        $udp+=[Net.Sockets.UdpClient]::new($dest)
    }
    function Check-Clients([int]$phase,[bool]$allowed){
        Invoke-Command -Session $session -ArgumentList $phase -ScriptBlock {
            param($phase)
            $ErrorActionPreference='Stop'
            if($phase -in 1,4){$global:testsTCP=@();$global:testsUDP=@()}
            $i=0
            foreach($address in '10.243.18.1','fd4c:243:18::1'){
                $ip=[ipaddress]$address
                $ep=[Net.IPEndPoint]::new($ip,45379)
                if($phase -in 1,4){
                    $stream=[Net.Sockets.TcpClient]::new($ip.AddressFamily)
                    if(!$stream.ConnectAsync($ip,45379).Wait(6000)){throw 'No initial TCP path'}
                    $stream.NoDelay=$true
                    $stream.SendTimeout=2000
                    $global:testsTCP+=$stream
                    $global:testsUDP+=[Net.Sockets.UdpClient]::new($ip.AddressFamily)
                }
                $payload=[byte[]]@($phase)
                try{$global:testsTCP[$i].GetStream().WriteByte([byte]$phase)}catch{}
                try{$null=$global:testsUDP[$i].Send($payload,1,$ep)}catch{}
                $fresh=[Net.Sockets.UdpClient]::new($ip.AddressFamily)
                try{$null=$fresh.Send($payload,1,$ep)}catch{}finally{$fresh.Dispose()}
                if($phase -in 2,3){
                    $client=[Net.Sockets.TcpClient]::new($ip.AddressFamily)
                    try{$null=$client.ConnectAsync($ip,45379).Wait(1500)}catch{}finally{$client.Dispose()}
                }
                $i++
            }
        }
        Start-Sleep 2
        foreach($n in 0,1){
            $tx=0;$rx=0
            if($allowed){
                if(!$tcp[$n].Pending()){throw 'BLOCKED TCP control absent'}
                $script:held+=$tcp[$n].AcceptTcpClient()
            }elseif($tcp[$n].Pending()){throw 'FAIL fresh TCP accepted while locked'}
            $client=$script:held[$n]
            if($client.Available -gt 0){$tx=$client.Available;$null=$client.GetStream().ReadByte()}
            while($udp[$n].Available){
                $from=[Net.IPEndPoint]::new([ipaddress]$sources[$n],0)
                $b=$udp[$n].Receive([ref]$from)
                if($b.Length -eq 1 -and $b[0] -eq $phase){$rx++}
            }
            $fam=if($n){6}else{4}
            Write-Output "EVIDENCE phase=$phase IPv$fam establishedTCP=$tx UDP=$rx"
            if($allowed -and ($tx -ne 1 -or $rx -ne 2)){throw 'BLOCKED control missing'}
            if(!$allowed -and ($tx -or $rx)){throw 'FAIL retained connection payload'}
        }
    }
    function Read-Boot {
        foreach($n in 0,1){
            $count=0
            while($udp[$n].Available){
                $from=[Net.IPEndPoint]::new([ipaddress]$sources[$n],0)
                $raw=$udp[$n].Receive([ref]$from)
                if($raw.Length -eq 1 -and $raw[0] -eq 99){$count++}
            }
            $fam=if($n){6}else{4}
            Write-Output "EVIDENCE startup IPv$fam UDP datagrams received=$count"
            if($count){throw 'FAIL startup probe received outside guest'}
        }
    }
    Check-Clients 1 $true
    Set-LockUI LockOn
    Check-Clients 2 $false
    Invoke-Command -Session $session -ScriptBlock {Stop-Service SecureTunnelWindows -Force}
    Check-Clients 3 $false
    Write-Output 'PASS previously established and new IPv4 and IPv6 client checks while locked and service stopped'
    foreach($c in $held){$c.Dispose()}
    $held=@()
    $oldBoot=Invoke-Command -Session $session -ArgumentList $tag -ScriptBlock {
        param($tag)
        $ErrorActionPreference='Stop'
        if(!(Get-NetIPAddress -IPAddress 10.243.18.2) -or $tag -notmatch '^[a-f0-9]{8}$'){throw 'Wrong target'}
        $payload=@'
param([string]$tag)
$ErrorActionPreference='Stop'
if((Get-CimInstance Win32_ComputerSystem).Model -ne 'Virtual Machine' -or $tag -notmatch '^[a-f0-9]{8}$'){throw 'Wrong guest'}
$sent=0;$preferred=0
foreach($i in 1..90){
    if($i%10 -eq 1){
        $nic=@(Get-NetIPAddress -IPAddress '10.243.18.2','fd4c:243:18::2' -AddressState Preferred -ErrorAction SilentlyContinue)
        if($nic.Count -eq 2){$preferred++}
    }
    foreach($address in '10.243.18.1','fd4c:243:18::1'){
        $ip=[ipaddress]$address
        $client=[Net.Sockets.UdpClient]::new($ip.AddressFamily)
        try{
            $sent++
            $null=$client.Send([byte[]]@(99),1,[Net.IPEndPoint]::new($ip,45379))
        }catch{}finally{$client.Dispose()}
    }
    Start-Sleep -Milliseconds 350
}
Set-Content -LiteralPath "C:\Windows\Temp\ST-$tag.count" -Value "$sent,$preferred"
'@
        $path="C:\Windows\Temp\ST-$tag.ps1"
        Set-Content -LiteralPath $path -Value $payload -Encoding UTF8
        $action=New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File $path -tag $tag"
        $null=Register-ScheduledTask -TaskName "LabBoot$tag" -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) -User SYSTEM -RunLevel Highest -Force
        (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
    }
    Invoke-Command -Session $session -ScriptBlock {shutdown.exe /r /t 5 /f}
    Remove-PSSession $session
    $session=$null
    Start-Sleep 45
    Open-Guest
    $boot=Invoke-Command -Session $session -ArgumentList $tag -ScriptBlock {
        param($tag)
        $ErrorActionPreference='Stop'
        $count="C:\Windows\Temp\ST-$tag.count"
        for($i=0;$i -lt 65 -and !(Test-Path $count);$i++){Start-Sleep 2}
        $data=(Get-Content $count -Raw).Trim()
        if($data -notmatch '^180,[1-9]$'){throw 'Missing startup or interface readiness'}
        Write-Host "EVIDENCE startup requests and interface observations $data"
        Unregister-ScheduledTask -TaskName "LabBoot$tag" -Confirm:$false
        Remove-Item -LiteralPath $count,"C:\Windows\Temp\ST-$tag.ps1" -Force
        (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
    }
    if(!$boot -or $boot -le $oldBoot){throw 'No Windows reboot'}
    Read-Boot
    Check-Blocked 'boot with Windows lock'
    Set-LockUI LockOff
    Check-Clients 4 $true
    Write-Output 'PASS 180 private IPv4 and IPv6 UDP attempts from scheduled startup under persisted Windows lock with active pre and post controls'
}finally{
    foreach($s in $tcp){$s.Stop()}
    foreach($s in $udp){$s.Dispose()}
    foreach($c in $held){$c.Dispose()}
    Get-NetFirewallRule -Group $tag -ErrorAction SilentlyContinue|Remove-NetFirewallRule -ErrorAction SilentlyContinue
}
