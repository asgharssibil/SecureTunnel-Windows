# PowerShell Direct survives unplugging this disposable WinNAT guest.
# The build runner never changes its own external route or locks its uplink.
if(!$locked -or $role -ne 'Lab' -or !$session -or !$ownedNat -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted'){throw 'Expected disposable lab'}
if((Get-VM -Name $agent).Id -ne $id -or (Get-VMNetworkAdapter -VMName $agent).SwitchName -ne $natName){throw 'Wrong switch'}
$destination=[Net.IPEndPoint]::new([ipaddress]'10.243.18.1',45371)
$witness=[Net.Sockets.UdpClient]::new($destination)
try{
    New-NetFirewallRule -DisplayName 'Private lab packet witness' -Group $tag -Direction Inbound -Protocol UDP -LocalAddress '10.243.18.1' -RemoteAddress '10.243.18.2','10.243.18.3' -LocalPort 45371 -InterfaceAlias "vEthernet ($natName)" -Action Allow|Out-Null
    function Witness([string]$phase,[bool]$expected){
        $code=[guid]::NewGuid().ToString('N')
        Invoke-Command -Session $session -ArgumentList $code -ScriptBlock {
            param($token)
            $payload=[Text.Encoding]::ASCII.GetBytes($token)
            if(!$global:heldUDP){$global:heldUDP=[Net.Sockets.UdpClient]::new()}
            $fresh=[Net.Sockets.UdpClient]::new()
            try{
                foreach($c in $global:heldUDP,$fresh){
                    foreach($i in 1..4){
                        try{$null=$c.Send($payload,$payload.Length,'10.243.18.1',45371)}catch{}
                        Start-Sleep -Milliseconds 80
                    }
                }
            }finally{$fresh.Dispose()}
        }
        Start-Sleep 2
        $count=0
        while($witness.Available){
            $from=[Net.IPEndPoint]::new([ipaddress]::Any,0)
            $message=[Text.Encoding]::ASCII.GetString($witness.Receive([ref]$from))
            if($message -eq $code){$count++}
        }
        Write-Output "EVIDENCE $phase direct UDP at outer hypervisor=$count/8"
        if($expected -and !$count){throw 'BLOCKED no direct positive control'}
        if(!$expected -and $count){throw 'FAIL direct datagram under Windows lock'}
    }
    function Retire-TestWindow {
        Invoke-Command -Session $session -ScriptBlock {
            if(!$client.HasExited){$client.Kill();$client.WaitForExit()}
            Remove-Item "$env:LOCALAPPDATA\SecureTunnelWindows\profiles.dpapi" -ErrorAction Stop
        }
    }
    function Read-DNSStatus {
        Invoke-Command -Session $session -ScriptBlock {
            foreach($q in 'api.ipify.org.','whoami.akamai.net.','example.com.'){
                foreach($mode in 'system','explicit'){
                    $params=@{Name=$q;Type='A';DnsOnly=$true;QuickTimeout=$true;ErrorAction='Stop'}
                    if($mode -eq 'explicit'){$params.Server='1.1.1.1'}
                    Clear-DnsClientCache
                    try{
                        $answer=@(Resolve-DnsName @params|Where-Object IPAddress)
                        Write-Output "DIAGNOSTIC DNS $q $mode answers=$($answer.Count)"
                    }catch{
                        $name=($_.FullyQualifiedErrorId -split ',')[0] -replace '[^A-Za-z0-9_-]',''
                        Write-Output "DIAGNOSTIC DNS $q $mode status=$name"
                    }
                }
            }
        }
    }
    Witness 'before lock' $true
    Set-LockUI LockOn
    Witness 'lock enabled' $false
    Start-WindowsTunnel
    Witness 'VPN running' $false
    Observe 'before losing link' $true 1
    Read-DNSStatus
    $firstNic=Get-VMNetworkAdapter -VMName $agent
    if(@($firstNic).Count -ne 1 -or $firstNic.SwitchName -ne $natName){throw 'Unexpected adapter'}
    Disconnect-VMNetworkAdapter -VMNetworkAdapter $firstNic
    Start-Sleep 22
    if((Get-VMNetworkAdapter -VMName $agent).SwitchName){throw 'Link not detached'}
    Observe 'link unplugged' $false 1
    Retire-TestWindow
    # Change both the NIC and the local address. The physical upstream and
    # external NAT gateway are unchanged. This is not a physical ISP handover.
    $nic2="LabNIC$tag"
    Add-VMNetworkAdapter -VMName $agent -Name $nic2 -SwitchName $natName
    Start-Sleep 6
    Invoke-Command -Session $session -ScriptBlock {
        $ErrorActionPreference='Stop'
        $nic=@(Get-NetAdapter|Where-Object {$_.Status -eq 'Up' -and $_.InterfaceDescription -like '*Hyper-V*'})
        if($nic.Count -ne 1){throw 'No replacement Hyper-V adapter'}
        $null=New-NetIPAddress -InterfaceIndex $nic[0].ifIndex -IPAddress 10.243.18.3 -PrefixLength 24 -DefaultGateway 10.243.18.1
        Set-DnsClientServerAddress -InterfaceIndex $nic[0].ifIndex -ServerAddresses ('1.1.1.1','8.8.8.8','168.63.129.16')
        Start-Sleep 6
    }
    Witness 'replacement NIC' $false
    Check-Blocked 'new Hyper-V adapter before user reconnect'
    Start-WindowsTunnel
    Observe 'new adapter after reconnect' $true 1
    Witness 'reconnected' $false
    Invoke-Command -Session $session -ScriptBlock {
        $svc=Get-CimInstance Win32_Service -Filter "Name='SecureTunnelWindows'"
        if(!$svc.ProcessId -or $svc.PathName -notmatch 'SecureTunnel.Service.exe'){throw 'Wrong service'}
        Stop-Process -Id $svc.ProcessId -Force
        Start-Sleep 6
    }
    Witness 'active service crashed' $false
    Observe 'active service crashed' $false 1
    Retire-TestWindow
    Invoke-Command -Session $session -ScriptBlock {Start-Service SecureTunnelWindows}
    Check-Blocked 'post-crash recovery'
    Set-LockUI LockOff
    Witness 'user unlocked' $true
}finally{
    $witness.Dispose()
    Get-NetFirewallRule -Group $tag -ErrorAction SilentlyContinue|Remove-NetFirewallRule -ErrorAction SilentlyContinue
}
