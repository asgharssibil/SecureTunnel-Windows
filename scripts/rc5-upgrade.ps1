if($env:ST_LAB_MODE -ne 'upgrade' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or !$session -or !$captureStarted){throw 'Isolated upgrade lab only'}
function Read-PortPolicy {
    $v=Get-VM -Id $id
    if($v.Notes -ne 'SecureTunnel AgentVM v1' -or $v.State -ne 'Running'){throw 'Unexpected VM'}
    $nic=@(Get-VMNetworkAdapter -VM $v)
    if($nic.Count -ne 1 -or $nic[0].SwitchName -ne 'AgentLAN'){throw 'Unexpected switch'}
    $a=@(Get-VMNetworkAdapterExtendedAcl -VMName $agent)
    if($a.Count -ne 4){throw 'Unexpected rule count'}
    $a|Sort-Object Direction,Weight|Select-Object Direction,Weight,Protocol,Action,LocalIPAddress,RemoteIPAddress,LocalPort,RemotePort|ConvertTo-Json -Compress
}
$originalACL=Read-PortPolicy
foreach($version in 'RC4','RC5'){
    $prior=(Get-FileHash "$root\SecureTunnel.Service.exe").Hash
    $conflict=Start-Process $setup -ArgumentList '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP- /TASKS=native' -Wait -PassThru
    if(!$conflict.ExitCode -or (Get-FileHash "$root\SecureTunnel.Service.exe").Hash -ne $prior -or (Read-PortPolicy) -ne $originalACL){throw 'Unexpected overwrite or ACL modification'}
    Write-Output "PASS $version overwrite refused, service binary and port policy unchanged"
    Remove-Item "$root\GuestWindow.*" -Force -ErrorAction Stop
    $uninstall=Start-Process "$root\unins000.exe" -ArgumentList '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-' -Wait -PassThru
    if($uninstall.ExitCode){throw 'Uninstall failed'}
    Start-Sleep 4
    if((Read-PortPolicy) -ne $originalACL -or (Get-Service SecureTunnelWindows -ErrorAction SilentlyContinue)){throw 'Unmanaged state'}
    Observe "$version uninstalled, VM running" $false 1
    DnsPhase "$version uninstalled" 15
    if((Get-FileHash $setup).Hash -ne $expected){throw 'New installer changed'}
    $install=Start-Process $setup -ArgumentList '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP- /TASKS=native' -Wait -PassThru
    if($install.ExitCode -or (Read-PortPolicy) -ne $originalACL){throw 'Installer or policy failure'}
    Copy-Item "$harness\GuestWindow.*" $root
    Observe "before entry after $version" $false 1
    Stop-GUI
    Connect-Real
    Observe "reconnected after $version" $true 1
    $allowed=(Get-NetFirewallRule -Name 'SecureTunnelAgent-Proxy-In-AgentLAN'|Get-NetFirewallApplicationFilter).Program
    if([Environment]::ExpandEnvironmentVariables($allowed) -ne "$root\SecureTunnel.Relay.exe"){throw 'Incorrect relay rule after upgrade'}
    Invoke-Command -Session $session -ScriptBlock {
        $index=(Get-NetIPAddress -IPAddress 10.77.0.2).InterfaceIndex
        $list=Get-DnsClientServerAddress -InterfaceIndex $index -AddressFamily IPv4
        if($list.ServerAddresses -contains '1.1.1.1'){throw 'Legacy underlay resolver retained'}
        foreach($proto in 'UDP','TCP'){
            if(!(Get-NetFirewallRule -DisplayName "SecureTunnel underlay DNS $proto" -ErrorAction SilentlyContinue|Where-Object {$_.Direction -eq 'Outbound' -and $_.Enabled -eq 'True' -and $_.Action -eq 'Block'})){throw 'Missing secondary protection'}
        }
        Write-Output 'PASS underlay public DNS removed with both extra guest rules present'
    }
    DnsPhase "tunneled after $version" 15
    Stop-GUI
    if((Read-PortPolicy) -ne $originalACL){throw 'Port policy changed at reconnect'}
    Write-Output "PASS live isolated guest persisted through $version removal and RC5 installation"
}
