if(!$locked -or $role -ne 'Lab' -or !$session -or !$ownedNat){throw 'Isolated Lab only'}
Invoke-Command -Session $session -ScriptBlock {
    $ErrorActionPreference='Stop'
    if((Get-CimInstance Win32_ComputerSystem).Model -ne 'Virtual Machine' -or !(Get-NetIPAddress -IPAddress 10.243.18.2)){throw 'Invalid target'}
    $nic=Get-NetAdapter -Name SecureTunnelProxy -ErrorAction Stop
    $physical=Get-NetIPAddress -IPAddress 10.243.18.2
    $start=Get-Date
    auditpol.exe /set '/subcategory:Filtering Platform Connection' /failure:enable
    auditpol.exe /set '/subcategory:Filtering Platform Packet Drop' /failure:enable
    Get-NetIPInterface -AddressFamily IPv4|ForEach-Object {
        $mode=if($_.ifIndex -eq $nic.ifIndex){'VPN'}elseif($_.ifIndex -eq $physical.InterfaceIndex){'lab'}else{'other'}
        $dns=Get-DnsClientServerAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4
        Write-Output "INTERFACE $mode metric=$($_.InterfaceMetric) state=$($_.ConnectionState) dnsCount=$($dns.ServerAddresses.Count)"
    }
    function Try-Name($phase){
        Clear-DnsClientCache
        $null=& curl.exe --noproxy '*' -4 --max-time 9 --ssl-no-revoke -fs https://api.ipify.org
        Write-Output "CHECK $phase ipify curl code=$LASTEXITCODE"
        foreach($q in 'api.ipify.org.','whoami.akamai.net.','example.com.','stun.l.google.com.'){
            foreach($mode in 'auto','server','tcp'){
                $props=@{Name=$q;Type='A';DnsOnly=$true;QuickTimeout=$true;ErrorAction='Stop'}
                if($mode -ne 'auto'){$props.Server='1.1.1.1'}
                if($mode -eq 'tcp'){$props.TcpOnly=$true}
                Clear-DnsClientCache
                $clock=[Diagnostics.Stopwatch]::StartNew()
                try{
                    $answer=@(Resolve-DnsName @props|Where-Object IPAddress)
                    Write-Output "DNS $phase $q $mode answers=$($answer.Count) elapsed=$($clock.ElapsedMilliseconds)"
                }catch{
                    $e=($_.FullyQualifiedErrorId -split ',')[0] -replace '[^a-zA-Z0-9_-]',''
                    Write-Output "DNS $phase $q $mode status=$e elapsed=$($clock.ElapsedMilliseconds)"
                }
            }
        }
        try{
            Clear-DnsClientCache
            $a=[Net.Dns]::GetHostAddresses('api.ipify.org')
            Write-Output "SYSTEM $phase addresses=$($a.Count)"
        }catch{Write-Output ("SYSTEM $phase error="+$_.Exception.InnerException.SocketErrorCode)}
    }
    Try-Name 'initial'
    $d=Get-DnsClientServerAddress -AddressFamily IPv4 -InterfaceIndex $physical.InterfaceIndex
    $d2=Get-DnsClientServerAddress -AddressFamily IPv4 -InterfaceIndex $nic.ifIndex
    try{
        Set-DnsClientServerAddress -InterfaceIndex $physical.InterfaceIndex -ResetServerAddresses
        Try-Name 'only-tunnel'
        Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses '172.29.254.2'
        Try-Name 'internal'
        Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses '9.9.9.9'
        Try-Name 'alternative'
    }finally{
        Set-DnsClientServerAddress -InterfaceIndex $physical.InterfaceIndex -ServerAddresses $d.ServerAddresses
        Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses $d2.ServerAddresses
    }
    $drops=Get-WinEvent -FilterHashtable @{LogName='Security';Id=5157,5152;StartTime=$start} -MaxEvents 500 -ErrorAction SilentlyContinue|ForEach-Object{
        $event=[xml]$_.ToXml()
        $f=@{}
        foreach($field in $event.Event.EventData.Data){$f[$field.Name]=$field.'#text'}
        $app=[IO.Path]::GetFileName($f.Application)
        if($app -notin 'svchost.exe','System','curl.exe','lsass.exe','sing-box.exe','powershell.exe'){$app='other'}
        $toward=switch($f.DestAddress){'1.1.1.1' {'publicdns'} '172.29.254.2' {'tun'} '127.0.0.1' {'localhost'} default {'other'}}
        $port=if($f.DestPort -in '53','443','80','137','5353','5355'){$f.DestPort}else{'other'}
        "$app/$toward/$port/$($f.LayerRTID)/$($f.Protocol)"
    }
    $drops|Group-Object|ForEach-Object {Write-Host "DROP $($_.Name) count=$($_.Count)"}
}
