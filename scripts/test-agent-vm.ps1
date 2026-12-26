# Disposable Windows runner only. No OS, upload, user VM, external
# adapter, system-wide firewall change or network traffic is needed.
$ErrorActionPreference='Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {throw 'Hosted CI only'}
$svc=Get-Service vmms -ErrorAction SilentlyContinue
if (!$svc -or $svc.Status -ne 'Running' -or !(Get-Command New-VM -ErrorAction SilentlyContinue)) {
    Write-Output 'SKIP Agent VM requires running Hyper-V'
    return
}
$name='STAgent'+[guid]::NewGuid().ToString('N').Substring(0,12)
$sw='STLan'+[guid]::NewGuid().ToString('N').Substring(0,10)
$dir=Join-Path $PSScriptRoot '..\tools\vm-isolation'
$vm=Join-Path $dir 'New-AgentVM.ps1'
$net=Join-Path $dir 'Manage-AgentNetwork.ps1'
$iso=Join-Path $env:RUNNER_TEMP "$name.iso"
if ((Get-VM -Name $name -ErrorAction SilentlyContinue) -or (Get-VMSwitch -Name $sw -ErrorAction SilentlyContinue)) {throw 'Unexpected name collision'}
# Generate real, nonbootable test media with the shipped ISO generator.
$tokens=$null; $errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile($vm,[ref]$tokens,[ref]$errors)
$generator=$ast.EndBlock.Statements | Where-Object { $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -in 'Protect-SetupFolder','New-AnswerIso' }
foreach($fn in $generator){. ([scriptblock]::Create($fn.Extent.Text))}
try {
    New-AnswerIso -Path $iso -AnswerXml '<fixture />' -FirstLogon '# fixture'
    & "$PSHOME\powershell.exe" -NoProfile -NonInteractive -File $vm -Action Create -Role Agent -Name $name -SwitchName $sw -IsoPath $iso -DiskGB 32 -MemoryGB 2 -Force
    if ($LASTEXITCODE -ne 0) {
        Get-VMNetworkAdapterExtendedAcl -VMName $name -ErrorAction SilentlyContinue | Format-List Direction,Action,LocalIPAddress,RemoteIPAddress,LocalPort,RemotePort,Protocol,Weight
        throw 'Agent VM creation failed'
    }
    $guest=Get-VM -Name $name
    $nic=@(Get-VMNetworkAdapter -VM $guest)
    $rules=@(Get-VMNetworkAdapterExtendedAcl -VMName $name)
    if ($guest.State -ne 'Running' -or $guest.Generation -ne 2 -or $nic.Count -ne 1 -or $nic[0].SwitchName -ne $sw -or $rules.Count -ne 4) {throw 'Unexpected guest, NIC or policy'}
    if ((Get-VMSwitch -Name $sw).SwitchType -ne 'Internal') {throw 'Bad switch type'}
    if ($nic[0].DhcpGuard -ne 'On' -or $nic[0].RouterGuard -ne 'On' -or $nic[0].MacAddressSpoofing -ne 'Off') { throw 'Unexpected port guards' }
    $hostNic=Get-NetIPInterface -InterfaceAlias "vEthernet ($sw)" -AddressFamily IPv4
    if ($hostNic.Forwarding -ne 'Disabled') { throw 'Forwarding enabled' }
    Write-Output 'PASS actual Agent VM started with an internal switch, port guards, 4 ACLs and host IPv4 forwarding off. No guest OS.'
} finally {
    $guest=Get-VM -Name $name -ErrorAction SilentlyContinue
    if ($guest -and $guest.Notes -eq 'SecureTunnel AgentVM v1') {
        & "$PSHOME\powershell.exe" -NoProfile -NonInteractive -File $vm -Action Remove -Name $name -DeleteDisk -Force
        if ($LASTEXITCODE) {throw 'Agent cleanup failed'}
    }
    $switch=Get-VMSwitch -Name $sw -ErrorAction SilentlyContinue
    if ($switch -and $switch.Notes -eq 'SecureTunnel isolated LAN v1') { & $net -Action Remove -SwitchName $sw -Confirm:$false }
    Remove-Item -LiteralPath $iso -ErrorAction SilentlyContinue
}
if ((Get-VM -Name $name -ErrorAction SilentlyContinue) -or (Get-VMSwitch -Name $sw -ErrorAction SilentlyContinue) -or (Get-NetFirewallRule -Name "SecureTunnelAgent-Proxy-In-$sw" -ErrorAction SilentlyContinue)) {throw 'Agent cleanup incomplete'}
Write-Output 'PASS agent VM, firewall rule and switch retired'
