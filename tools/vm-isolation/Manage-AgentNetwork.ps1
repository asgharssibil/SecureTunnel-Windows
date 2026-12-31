#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Sets up, checks or removes an isolated Hyper-V network for an untrusted VM
    (topology 1 in docs/VM_ISOLATION.md): an Internal switch WITHOUT any NAT or
    routing, where the only reachable address is a proxy on the host.

.DESCRIPTION
    Host configuration smoke-tested. Guest traffic isolation is unverified.
    Read the script, run it first with -WhatIf, and work
    through the manual checks in docs/VM_ISOLATION.md before relying on it.

    What "Setup" does:
      1. Creates an Internal virtual switch (host-only, no physical NIC bound).
      2. Gives the host-side adapter a static IPv4 address and NO default gateway.
      3. Turns IP forwarding off on that adapter (IPv4 and IPv6), removes IPv6
         from it, and clears its DNS servers.
      4. Refuses to continue if a NetNat object overlaps the subnet.
      5. Adds ONE inbound Windows Firewall allow rule: TCP proxy port, from the
         VM address only, on this adapter only. Everything else relies on the
         profile's default inbound action (Block), which Verify checks.
      6. Optionally, for -VMName: attaches the VM's single network adapter to the
         switch and adds Hyper-V extended port ACLs that allow only traffic to and
         from the host address.

    What it does NOT do:
      * It does not install or start the proxy. See sing-box-agent-proxy.example.json.
      * It does not touch SecureTunnel, its Kill Switch, or the VPN.
      * It does not prove isolation. Verify inspects configuration only.

    The proxy is what gives the VM internet access. If the VPN drops, the proxy
    must have no other path (see the example: it is bound to the tunnel adapter).

.PARAMETER Action
    Setup, Verify or Remove.

.PARAMETER SwitchName
    Name of the Internal switch. The host adapter is named "vEthernet (<SwitchName>)".

.PARAMETER HostAddress
    Private IPv4 address of the host on that switch (the proxy listens here).

.PARAMETER VMAddress
    Private IPv4 address you give the VM (static, no gateway, no DNS server).

.PARAMETER PrefixLength
    Subnet prefix length (8-30). Default 24.

.PARAMETER ProxyPort
    TCP port of the host-side proxy that the VM may reach.

.PARAMETER VMName
    Optional. The VM to attach to the switch and to restrict with port ACLs.
    The VM must have exactly one network adapter.

.EXAMPLE
    .\Manage-AgentNetwork.ps1 -Action Setup -VMName AgentVM -WhatIf
.EXAMPLE
    .\Manage-AgentNetwork.ps1 -Action Verify -VMName AgentVM
.EXAMPLE
    .\Manage-AgentNetwork.ps1 -Action Remove -VMName AgentVM
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet('Setup', 'Verify', 'Remove')]
    [string]$Action,

    [ValidatePattern('^[A-Za-z0-9_-]{1,32}$')]
    [string]$SwitchName = 'AgentLAN',

    [ValidatePattern('^(\d{1,3}\.){3}\d{1,3}$')]
    [string]$HostAddress = '10.77.0.1',

    [ValidatePattern('^(\d{1,3}\.){3}\d{1,3}$')]
    [string]$VMAddress = '10.77.0.2',

    [ValidateRange(8, 30)]
    [int]$PrefixLength = 24,

    [ValidateRange(1024, 65535)]
    [int]$ProxyPort = 7890,

    [ValidatePattern('^[^\\/:*?"<>|]{1,100}$')]
    [string]$VMName,

    # Only the elevated connection preflight may request this migration.
    [switch]$UpgradeRelay,

    # The connection supervisor needs a result without launching another
    # PowerShell host or emitting network details to its console.
    [switch]$ConnectCheck
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
if($ConnectCheck -and ($Action -ne 'Verify' -or !$VMName)){throw 'Invalid connection verification'}

$RuleName = "SecureTunnelAgent-Proxy-In-$SwitchName"
$RuleGroup = 'SecureTunnel agent isolation'
$HostAlias = "vEthernet ($SwitchName)"

# ----------------------------------------------------------------- helpers

function Get-AddressValue([string]$Address) {
    # Plain arithmetic instead of bit shifts: shifts on unsigned values behave differently
    # between Windows PowerShell and PowerShell 7.
    $parts = $Address.Split('.')
    if ($parts.Count -ne 4) { throw "Not an IPv4 address: $Address" }
    [double]$value = 0
    foreach ($p in $parts) {
        $n = 0
        if (-not [int]::TryParse($p, [ref]$n) -or $n -lt 0 -or $n -gt 255) { throw "Not an IPv4 address: $Address" }
        $value = ($value * 256) + $n
    }
    return $value
}

function Test-PrivateIPv4([string]$Address) {
    $o = $Address.Split('.')
    [void](Get-AddressValue $Address)   # validates
    $a = [int]$o[0]
    $b = [int]$o[1]
    return ($a -eq 10) -or ($a -eq 172 -and $b -ge 16 -and $b -le 31) -or ($a -eq 192 -and $b -eq 168)
}

function Test-SameSubnet([string]$A, [string]$B, [int]$Prefix) {
    [double]$block = [Math]::Pow(2, 32 - $Prefix)
    return [Math]::Floor((Get-AddressValue $A) / $block) -eq [Math]::Floor((Get-AddressValue $B) / $block)
}

function Test-PrefixOverlap([string]$PrefixText, [string]$Address, [int]$Prefix) {
    # PrefixText looks like "10.77.0.0/24". Two prefixes overlap when their addresses agree
    # on the shorter of the two prefix lengths.
    $pieces = $PrefixText.Split('/')
    if ($pieces.Count -ne 2) { return $true }   # unparseable: treat as overlapping (fail closed)
    if ($pieces[0].Contains(':')) { return $false }   # an IPv6 NAT cannot overlap an IPv4 subnet
    $otherPrefix = 0
    if (-not [int]::TryParse($pieces[1], [ref]$otherPrefix)) { return $true }
    return Test-SameSubnet $pieces[0] $Address ([Math]::Min($otherPrefix, $Prefix))
}

function Assert-Inputs {
    foreach ($a in @($HostAddress, $VMAddress)) {
        if (-not (Test-PrivateIPv4 $a)) { throw "Address $a is not a private IPv4 address (10/8, 172.16/12, 192.168/16)." }
    }
    foreach ($a in @($HostAddress,$VMAddress)) {
        $size = [Math]::Pow(2, 32 - $PrefixLength)
        $part = (Get-AddressValue $a) % $size
        if ($part -eq 0 -or $part -eq ($size - 1) -or $a -match '(^|\.)0[0-9]') { throw 'Use canonical unicast host addresses.' }
    }
    if ($HostAddress -eq $VMAddress) { throw 'HostAddress and VMAddress must differ.' }
    if (-not (Test-SameSubnet $HostAddress $VMAddress $PrefixLength)) { throw 'HostAddress and VMAddress are not in the same subnet.' }
}

function Assert-HyperV {
    if (-not (Get-Command New-VMSwitch -ErrorAction SilentlyContinue)) {
        throw 'The Hyper-V PowerShell module is not available. Enable the Hyper-V role and its management tools first.'
    }
}

function Add-Result([System.Collections.Generic.List[object]]$List, [string]$Check, [string]$Result, [string]$Detail) {
    $List.Add([pscustomobject]@{ Check = $Check; Result = $Result; Detail = $Detail })
}

function Get-OverlappingNat {
    $nats = @(Get-NetNat -ErrorAction Stop)
    return @($nats | Where-Object { $_.InternalIPInterfaceAddressPrefix -and (Test-PrefixOverlap $_.InternalIPInterfaceAddressPrefix $HostAddress $PrefixLength) })
}

function Get-VMSingleAdapter([string]$Name) {
    $vm = Get-VM -Name $Name
    $adapters = @(Get-VMNetworkAdapter -VM $vm)
    if ($adapters.Count -ne 1) {
        throw "VM '$Name' has $($adapters.Count) network adapters; exactly one is required so no second path exists."
    }
    return $adapters[0]
}

# ------------------------------------------------------------------- Setup

function Invoke-Setup {
    Assert-Inputs
    Assert-HyperV

    $overlap = @(Get-OverlappingNat)
    if ($overlap.Count -gt 0) {
        throw "A NetNat object overlaps $HostAddress/$PrefixLength ($($overlap[0].Name)). Remove it or choose another subnet: a NAT would route the VM to the internet."
    }
    $sharing = Get-Service -Name SharedAccess -ErrorAction SilentlyContinue
    if ($sharing -and $sharing.Status -eq 'Running') {
        Write-Warning 'Internet Connection Sharing (SharedAccess) is running. Make sure it is not shared to this switch.'
    }

    $ownerTag = 'SecureTunnel isolated LAN v1'
    $existing = Get-VMSwitch -Name $SwitchName -ErrorAction SilentlyContinue
    if ($existing) {
        if ($existing.Notes -ne $ownerTag) { throw 'Switch name already in use. Choose a new switch name.' }
        if ($existing.SwitchType -ne 'Internal') { throw "Switch '$SwitchName' exists and is of type $($existing.SwitchType), not Internal." }
    }
    elseif ($PSCmdlet.ShouldProcess($SwitchName, 'Create Internal virtual switch')) {
        New-VMSwitch -Name $SwitchName -SwitchType Internal -Notes $ownerTag | Out-Null
    }

    if (-not $PSCmdlet.ShouldProcess($HostAlias, 'Configure host adapter (static address, no gateway, no forwarding, no IPv6, no DNS)')) { return }

    # The host adapter can take a moment to appear after the switch is created.
    $adapter = $null
    for ($i = 0; $i -lt 20 -and -not $adapter; $i++) {
        $adapter = Get-NetAdapter -Name $HostAlias -ErrorAction SilentlyContinue
        if (-not $adapter) { Start-Sleep -Milliseconds 500 }
    }
    if (-not $adapter) { throw "Host adapter '$HostAlias' did not appear." }

    $current = @(Get-NetIPAddress -InterfaceAlias $HostAlias -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notlike '169.254.*' })
    foreach ($c in $current) {
        if ($c.IPAddress -ne $HostAddress -or $c.PrefixLength -ne $PrefixLength) { throw 'The host adapter already has a different IP configuration.' }
    }
    if (-not ($current | Where-Object { $_.IPAddress -eq $HostAddress })) {
        # No -DefaultGateway on purpose: this adapter must never become a route to anything.
        New-NetIPAddress -InterfaceAlias $HostAlias -IPAddress $HostAddress -PrefixLength $PrefixLength | Out-Null
    }

    Set-NetIPInterface -InterfaceAlias $HostAlias -AddressFamily IPv4 -Forwarding Disabled
    Set-NetIPInterface -InterfaceAlias $HostAlias -AddressFamily IPv6 -Forwarding Disabled -ErrorAction SilentlyContinue
    Disable-NetAdapterBinding -Name $HostAlias -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue
    Set-DnsClientServerAddress -InterfaceAlias $HostAlias -ResetServerAddresses
    Set-DnsClient -InterfaceAlias $HostAlias -RegisterThisConnectionsAddress $false

    try {
        Set-NetConnectionProfile -InterfaceAlias $HostAlias -NetworkCategory Public
    }
    catch {
        Write-Warning "Could not set the network category of $HostAlias to Public: $($_.Exception.Message)"
    }

    # One narrow allow rule. Windows Firewall blocks all other inbound traffic on a profile whose
    # default inbound action is Block; Verify checks that. No explicit block rule is added because
    # a block rule would also override this allow rule.
    $prior = Get-NetFirewallRule -Name $RuleName -ErrorAction SilentlyContinue
    if ($prior) {
        if ($prior.Group -ne $RuleGroup) { throw 'Firewall rule name already in use.' }
        $prior | Remove-NetFirewallRule -Confirm:$false
    }
    $app=Join-Path (Split-Path (Split-Path $PSScriptRoot)) 'SecureTunnel.Relay.exe'
    New-NetFirewallRule -Program $app -Name $RuleName -DisplayName "SecureTunnel agent proxy ($SwitchName)" -Group $RuleGroup `
        -Direction Inbound -Action Allow -Protocol TCP -LocalAddress $HostAddress -LocalPort $ProxyPort `
        -RemoteAddress $VMAddress -InterfaceAlias $HostAlias -Profile Any | Out-Null

    if ($VMName) { Invoke-VMSetup }

    Write-Host ''
    Write-Host 'The internal switch is ready. Do not enable internet sharing or NAT.'
    Write-Host 'Use the SecureTunnel VM only scope after automatic Windows setup.'
    Write-Host 'The relay requires a session key. Do not configure an HTTP proxy inside the guest.'
}

function Assert-ProxyAcl([object[]]$Rules) {
    if ($Rules.Count -ne 4) { throw 'Expected exactly four Hyper-V port ACLs.' }
    foreach ($d in 'Inbound','Outbound') {
        $allow = @($Rules | Where-Object { $_.Direction -eq $d -and $_.Action -eq 'Allow' -and $_.Weight -eq 100 })
        $deny = @($Rules | Where-Object { $_.Direction -eq $d -and $_.Action -eq 'Deny' -and $_.Weight -eq 1 })
        if ($allow.Count -ne 1 -or $deny.Count -ne 1) { throw "Missing $d ACL." }
        $a = $allow[0]
        if ("$($a.LocalPort)" -notin '','Any','*') { throw 'Unexpected relay source port.' }
        foreach($entry in $a,$deny[0]){
            if($entry.PSObject.Properties['Stateful'] -and "$($entry.Stateful)" -in 'True','On','1'){throw 'Unexpected stateful VM rule.'}
        }
        if ($a.Protocol -notin 'TCP','6' -or "$($a.RemotePort)" -ne "$ProxyPort" -or
            $a.RemoteIPAddress -notin $HostAddress,"$HostAddress/32" -or
            $a.LocalIPAddress -notin $VMAddress,"$VMAddress/32") { throw "Unexpected $d proxy ACL." }
        foreach ($field in 'Protocol','LocalIPAddress','RemoteIPAddress','LocalPort','RemotePort') {
            if ("$($deny[0].$field)" -notin '','Any','*') { throw "Restricted $d deny rule." }
        }
    }
}

function Invoke-VMSetup {
    if ((Get-VM -Name $VMName).State -ne 'Off') { throw 'Power off the VM before changing its network.' }
    $nic = Get-VMSingleAdapter $VMName
    if ($nic.SwitchName -and $nic.SwitchName -ne $SwitchName) { throw 'Adapter belongs to another switch.' }
    if ($PSCmdlet.ShouldProcess($VMName, "Connect its network adapter to '$SwitchName' and restrict it with port ACLs")) {
        if ($nic.SwitchName) { Disconnect-VMNetworkAdapter -VMNetworkAdapter $nic }
        Set-VMNetworkAdapter -VMNetworkAdapter $nic -MacAddressSpoofing Off -DhcpGuard On -RouterGuard On
        $old = @(Get-VMNetworkAdapterExtendedAcl -VMName $VMName -ErrorAction Stop)
        if ($old.Count -eq 0) {
            foreach ($direction in 'Inbound','Outbound') {
                Add-VMNetworkAdapterExtendedAcl -VMName $VMName -Action Deny -Direction $direction -Weight 1
                Add-VMNetworkAdapterExtendedAcl -VMName $VMName -Action Allow -Direction $direction -Protocol TCP -LocalIPAddress $VMAddress -RemoteIPAddress $HostAddress -RemotePort "$ProxyPort" -Weight 100
            }
        }
        Assert-ProxyAcl @(Get-VMNetworkAdapterExtendedAcl -VMName $VMName -ErrorAction Stop)
        Connect-VMNetworkAdapter -VMNetworkAdapter $nic -SwitchName $SwitchName
        Write-Host 'Resulting extended ACLs (review them):'
        Get-VMNetworkAdapterExtendedAcl -VMName $VMName | Format-Table Direction, Action, RemoteIPAddress, Weight, Stateful -AutoSize | Out-Host
    }
}

# ------------------------------------------------------------------ Verify

function Get-RelayBinding {
    $items=@(Get-NetFirewallRule -PolicyStore ActiveStore -Name $RuleName -ErrorAction Stop)
    if($items.Count -ne 1){throw 'Expected one active relay rule.'}
    $r=$items[0]
    if($r.Group -ne $RuleGroup -or $r.Direction -ne 'Inbound' -or $r.Enabled -ne 'True' -or $r.Action -ne 'Allow'){throw 'Relay rule ownership or state changed.'}
    $port=$r|Get-NetFirewallPortFilter -ErrorAction Stop
    $addr=$r|Get-NetFirewallAddressFilter -ErrorAction Stop
    $iface=$r|Get-NetFirewallInterfaceFilter -ErrorAction Stop
    if($port.Protocol -notin 'TCP','6' -or ($port.LocalPort -join ',') -ne "$ProxyPort" -or ($port.RemotePort -join ',') -ne 'Any' -or
       ($addr.LocalAddress -join ',') -notin $HostAddress,"$HostAddress/32" -or ($addr.RemoteAddress -join ',') -notin $VMAddress,"$VMAddress/32" -or
       ($iface.InterfaceAlias -join ',') -ne $HostAlias){throw 'Relay rule scope changed.'}
    $app=$r|Get-NetFirewallApplicationFilter -ErrorAction Stop
    return [Environment]::ExpandEnvironmentVariables([string]$app.Program)
}

function Invoke-Verify {
    Assert-Inputs
    $r = New-Object 'System.Collections.Generic.List[object]'

    if (-not (Get-Command Get-VMSwitch -ErrorAction SilentlyContinue)) {
        Add-Result $r 'Hyper-V module' 'FAIL' 'Get-VMSwitch is not available'
    }
    else {
        $sw = Get-VMSwitch -Name $SwitchName -ErrorAction SilentlyContinue
        if (-not $sw) { Add-Result $r 'Switch' 'FAIL' "No switch named $SwitchName" }
        elseif ($sw.SwitchType -ne 'Internal') { Add-Result $r 'Switch type' 'FAIL' "Type is $($sw.SwitchType); it must be Internal (External would bridge the VM onto the physical network)" }
        else { Add-Result $r 'Switch type' 'PASS' 'Internal' }
    }

    $ip = @(Get-NetIPAddress -InterfaceAlias $HostAlias -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike '169.254.*' })
    if ($ip.Count -eq 1 -and $ip[0].IPAddress -eq $HostAddress) { Add-Result $r 'Host address' 'PASS' $HostAddress }
    else { Add-Result $r 'Host address' 'FAIL' "Expected exactly $HostAddress on $HostAlias, found: $(($ip | ForEach-Object { $_.IPAddress }) -join ', ')" }

    foreach ($family in 'IPv4', 'IPv6') {
        $itf = Get-NetIPInterface -InterfaceAlias $HostAlias -AddressFamily $family -ErrorAction SilentlyContinue
        if (-not $itf) { Add-Result $r "Forwarding $family" 'PASS' 'no interface of this family' }
        elseif ($itf.Forwarding -eq 'Disabled') { Add-Result $r "Forwarding $family" 'PASS' 'Disabled' }
        else { Add-Result $r "Forwarding $family" 'FAIL' "Forwarding is $($itf.Forwarding)" }
    }

    $gw = @(Get-NetRoute -InterfaceAlias $HostAlias -ErrorAction SilentlyContinue | Where-Object { $_.DestinationPrefix -in '0.0.0.0/0', '::/0' })
    if ($gw.Count -eq 0) { Add-Result $r 'Default route' 'PASS' 'none on the VM switch adapter' } else { Add-Result $r 'Default route' 'FAIL' 'a default route points at the VM switch adapter' }

    $nat = @(Get-OverlappingNat)
    if ($nat.Count -eq 0) { Add-Result $r 'NAT' 'PASS' 'no NetNat overlaps the subnet' } else { Add-Result $r 'NAT' 'FAIL' "NetNat '$($nat[0].Name)' overlaps the subnet" }

    $ics = Get-Service -Name SharedAccess -ErrorAction SilentlyContinue
    if ($ics -and $ics.Status -eq 'Running') { Add-Result $r 'Internet Connection Sharing' 'WARN' 'service is running; make sure nothing is shared to this switch' }
    else { Add-Result $r 'Internet Connection Sharing' 'PASS' 'not running' }

    $migrate=$false
    try {
        $binding=Get-RelayBinding
        $install=Split-Path (Split-Path $PSScriptRoot)
        $relay=Join-Path $install 'SecureTunnel.Relay.exe'
        if($binding -ne $relay){
            if(!$UpgradeRelay -or !$VMName -or $binding -ne (Join-Path $install 'sing-box.exe')){throw 'Wrong relay executable.'}
            $migrate=$true
        }
        Add-Result $r 'Proxy allow rule' 'PASS' $RuleName
    }catch{Add-Result $r 'Proxy allow rule' 'FAIL' 'Unverified rule owner, application or network scope.'}

    $conn = Get-NetConnectionProfile -InterfaceAlias $HostAlias -ErrorAction SilentlyContinue
    if ($conn) {
        $profileName = [string]$conn.NetworkCategory
        if ($profileName -eq 'DomainAuthenticated') { $profileName = 'Domain' }
        $fw = Get-NetFirewallProfile -PolicyStore ActiveStore -Name $profileName -ErrorAction SilentlyContinue
        if ($fw -and $fw.Enabled -eq 'True' -and $fw.DefaultInboundAction -eq 'Block') { Add-Result $r 'Firewall inbound default' 'PASS' "$profileName profile: enabled, default inbound Block" }
        else { Add-Result $r 'Firewall inbound default' 'FAIL' "$profileName profile is disabled or its default inbound action is not Block; the VM could reach host services" }
    }
    else {
        $profiles=@(Get-NetFirewallProfile -PolicyStore ActiveStore)
        if($profiles.Count -ne 3 -or ($profiles|Where-Object {$_.Enabled -ne 'True' -or $_.DefaultInboundAction -ne 'Block'})){Add-Result $r 'Firewall inbound default' 'FAIL' 'unverified effective defaults'}
    }

    if ($VMName) {
        try {
            $nic = Get-VMSingleAdapter $VMName
            if ($nic.SwitchName -eq $SwitchName) { Add-Result $r 'VM adapter' 'PASS' "single adapter on $SwitchName" } else { Add-Result $r 'VM adapter' 'FAIL' "adapter is on '$($nic.SwitchName)'" }
            if ($nic.MacAddressSpoofing -eq 'Off' -and $nic.DhcpGuard -eq 'On' -and $nic.RouterGuard -eq 'On') { Add-Result $r 'VM port guards' 'PASS' 'spoofing off, DHCP guard on, router guard on' } else { Add-Result $r 'VM port guards' 'FAIL' 'MAC spoofing, DHCP guard or router guard not as expected' }
            $acls = @(Get-VMNetworkAdapterExtendedAcl -VMName $VMName -ErrorAction SilentlyContinue)
            Assert-ProxyAcl $acls
            Add-Result $r 'VM port ACLs' 'PASS' 'Proxy-only TCP allow and default deny in both directions'
        }
        catch { Add-Result $r 'VM' 'FAIL' $_.Exception.Message }
    }

    $svc = Get-Service -Name SecureTunnelWindows -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -eq 'Running') { Add-Result $r 'SecureTunnel service' 'PASS' 'running' } else { Add-Result $r 'SecureTunnel service' 'WARN' 'not running' }

    if(!$ConnectCheck){
        $r | Format-Table Result, Check, Detail -AutoSize -Wrap | Out-Host
        Write-Host 'These checks inspect configuration only. They do not prove that the VM cannot reach the internet.'
        Write-Host 'Run the manual checks in docs/VM_ISOLATION.md: stop the VPN, kill the engine, and watch the physical adapter.'
    }
    if ($r | Where-Object { $_.Result -eq 'FAIL' }) {
        if($ConnectCheck){throw 'Isolation check failed'}
        exit 1
    }
    if($migrate){
        # A previous RC binds this exact application rule to sing-box.exe.
        # Leave port ACLs, the VM NIC, routing and WFP untouched.
        Assert-HyperV
        if($SwitchName -ne 'AgentLAN' -or $sw.Notes -ne 'SecureTunnel isolated LAN v1' -or
           (Get-VM -Name $VMName).Notes -ne 'SecureTunnel AgentVM v1' -or
           !(Test-Path -LiteralPath $relay -PathType Leaf) -or
           (Get-RelayBinding) -ne (Join-Path $install 'sing-box.exe')){throw 'Unmanaged relay migration.'}
        $local=Get-NetFirewallRule -Name $RuleName -PolicyStore PersistentStore -ErrorAction Stop
        if($local.Group -ne $RuleGroup){throw 'Missing local rule.'}
        $local|Set-NetFirewallRule -Program $relay -Confirm:$false -ErrorAction Stop
        if((Get-RelayBinding) -ne $relay){throw 'Relay migration not confirmed.'}
        if(!$ConnectCheck){Write-Host 'PASS previous scoped relay rule moved to the dedicated application'}
    }
    if($ConnectCheck){return 'isolation-verified'}
}

# ------------------------------------------------------------------ Remove

function Invoke-Remove {
    Assert-HyperV
    $sw = Get-VMSwitch -Name $SwitchName -ErrorAction SilentlyContinue
    if (!$sw -or $sw.SwitchType -ne 'Internal' -or $sw.Notes -ne 'SecureTunnel isolated LAN v1') { throw 'Not a SecureTunnel switch.' }
    $attached = @(Get-VM | Get-VMNetworkAdapter | Where-Object { $_.SwitchName -eq $SwitchName -and $_.VMName -ne $VMName })
    if ($attached.Count) { throw 'Other VMs are attached to this switch.' }
    if ($VMName) {
        $vm = Get-VM -Name $VMName -ErrorAction SilentlyContinue
        if ($vm) {
            if ($vm.State -ne 'Off' -or (Get-VMSingleAdapter $VMName).SwitchName -ne $SwitchName) { throw 'Check VM and switch ownership first.' }
            Assert-ProxyAcl @(Get-VMNetworkAdapterExtendedAcl -VMName $VMName)
        }
        if ($vm -and $PSCmdlet.ShouldProcess($VMName, 'Remove extended ACLs and disconnect its network adapter')) {
            Disconnect-VMNetworkAdapter -VMName $VMName -ErrorAction Stop
            if((Get-VMSingleAdapter $VMName).SwitchName){throw 'Disconnect failed. ACLs remain in place.'}
            Get-VMNetworkAdapterExtendedAcl -VMName $VMName -ErrorAction Stop | Remove-VMNetworkAdapterExtendedAcl
        }
    }
    $rules = @(Get-NetFirewallRule -Name $RuleName -ErrorAction SilentlyContinue)
    if ($rules.Count -eq 1 -and $rules[0].Group -eq $RuleGroup -and $PSCmdlet.ShouldProcess($RuleName, 'Remove firewall rule')) { $rules | Remove-NetFirewallRule }
    $sw = Get-VMSwitch -Name $SwitchName -ErrorAction SilentlyContinue
    if ($sw -and $sw.SwitchType -eq 'Internal' -and $PSCmdlet.ShouldProcess($SwitchName, 'Remove Internal virtual switch')) {
        Remove-VMSwitch -Name $SwitchName -Force
    }
    Write-Host 'Removed. The VPN and SecureTunnel settings were not touched.'
}

switch ($Action) {
    'Setup' { Invoke-Setup }
    'Verify' { Invoke-Verify }
    'Remove' { Invoke-Remove }
}
