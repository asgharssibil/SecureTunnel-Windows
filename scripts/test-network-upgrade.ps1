$ErrorActionPreference='Stop'
if($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:GITHUB_ACTIONS -ne 'true'){throw 'Ephemeral Windows host required'}
$vm='TestMigration'
$rule='SecureTunnelAgent-Proxy-In-AgentLAN'
if((Get-VM -Name $vm -ErrorAction SilentlyContinue) -or (Get-VMSwitch -Name AgentLAN -ErrorAction SilentlyContinue) -or (Get-NetFirewallRule -Name $rule -ErrorAction SilentlyContinue)){throw 'Unexpected initial state'}
if((Test-Path .\SecureTunnel.Relay.exe) -or (Test-Path .\sing-box.exe)){throw 'Unexpected files'}
$agent=New-VM -Name $vm -NoVHD -Generation 2 -MemoryStartupBytes 1GB
$script=(Resolve-Path .\tools\vm-isolation\Manage-AgentNetwork.ps1).Path
Set-VM -VM $agent -Notes 'SecureTunnel AgentVM v1'
# The test only checks file identity on a rule for a VM that never boots.
$relay=(New-Item .\SecureTunnel.Relay.exe -ItemType File).FullName
$old=(New-Item .\sing-box.exe -ItemType File).FullName
try{
    & $script -Action Setup -VMName $vm -Confirm:$false
    Start-Sleep 4
    $before=Get-VMNetworkAdapterExtendedAcl -VMName $vm|Sort-Object Direction,Weight|Select-Object Direction,Weight,Protocol,Action,LocalIPAddress,RemoteIPAddress,LocalPort,RemotePort|ConvertTo-Json
    Get-NetFirewallRule -Name $rule|Get-NetFirewallPortFilter|Select-Object Protocol,LocalPort,RemotePort|Format-List
    Get-NetFirewallRule -Name $rule|Get-NetFirewallAddressFilter|Select-Object LocalAddress,RemoteAddress|Format-List
    Get-NetFirewallRule -Name $rule|Get-NetFirewallInterfaceFilter|Select-Object InterfaceAlias|Format-List
    & powershell.exe -NoProfile -File $script -Action Verify -VMName $vm
    if($LASTEXITCODE){throw 'Fresh rule did not validate'}
    for($i=0;$i -lt 2;$i++){
        $verified=@(& $script -Action Verify -VMName $vm -ConnectCheck)
        if($verified.Count -ne 1 -or $verified[0] -cne 'isolation-verified'){throw 'In-process verification failed'}
    }
    Write-Output 'PASS repeated in-process isolation verification'
    Get-NetFirewallRule -Name $rule|Set-NetFirewallRule -Program $old -Confirm:$false
    & powershell.exe -NoProfile -File $script -Action Verify -VMName $vm -UpgradeRelay
    if($LASTEXITCODE){throw 'Upgrade failed'}
    if((Get-NetFirewallRule -Name $rule|Get-NetFirewallApplicationFilter).Program -ne $relay){throw 'Migration incomplete'}
    $after=Get-VMNetworkAdapterExtendedAcl -VMName $vm|Sort-Object Direction,Weight|Select-Object Direction,Weight,Protocol,Action,LocalIPAddress,RemoteIPAddress,LocalPort,RemotePort|ConvertTo-Json
    if($before -ne $after){throw 'Port ACL modified'}
    Write-Output 'PASS relay program migrated with all four ACLs intact'
    Get-NetFirewallRule -Name $rule|Set-NetFirewallRule -RemoteAddress '10.77.0.3' -Confirm:$false
    $bad=& powershell.exe -NoProfile -File $script -Action Verify -VMName $vm -UpgradeRelay
    if(!$LASTEXITCODE){throw 'Mismatched guest scope accepted'}
    $rejected=$false
    try{$null=& $script -Action Verify -VMName $vm -ConnectCheck}catch{$rejected=$true}
    if(!$rejected){throw 'In-process verification accepted mismatched guest scope'}
    Write-Output 'PASS unexpected address rejected by both verification paths'
    $global:LASTEXITCODE=0
}finally{
    Remove-VM -VM $agent -Force
    Get-NetFirewallRule -Name $rule -ErrorAction SilentlyContinue|Where-Object Group -eq 'SecureTunnel agent isolation'|Remove-NetFirewallRule
    Get-VMSwitch -Name AgentLAN -ErrorAction SilentlyContinue|Where-Object Notes -eq 'SecureTunnel isolated LAN v1'|Remove-VMSwitch -Force
    Remove-Item -LiteralPath $relay,$old
}
