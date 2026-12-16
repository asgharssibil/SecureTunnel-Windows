#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Creates (or removes) a Hyper-V virtual machine from a Windows ISO that you provide,
    for use as the isolated "agent" VM or as a disposable lab VM.

.DESCRIPTION
    Status: UNVERIFIED. Never executed (the authoring session had no Windows/Hyper-V).
    Read it first; Create asks for confirmation unless -Force is given.

    Create:
      * Checks that Hyper-V is available and that the ISO is an existing .iso file.
      * Role Agent: makes sure the isolated switch exists by running
        Manage-AgentNetwork.ps1 -Action Setup (Internal switch, no NAT), creates the VM,
        then runs Setup again with -VMName so the VM's single adapter is attached with
        the restricting port ACLs. The VM can only reach the host proxy address.
      * Role Lab: creates the VM with NO network connection (attach one yourself to a
        controlled lab peer, see docs/WFP_RECOVERY_LAB.md).
      * Generation 2, static memory, dynamic-size VHDX, Secure Boot with the Microsoft
        Windows template, virtual TPM (Windows 11 requirement), DVD with your ISO first.
      * Does NOT download Windows, supply a licence key, or install the guest. You
        install Windows from the console (vmconnect) yourself.

    Checkpoint: takes a checkpoint of an existing VM (take it after Windows is installed
    and before any lab experiment: this is the "verified pre-test snapshot").

    Remove: deletes the VM and, only with -DeleteDisk, its VHDX. Never touches the VPN.

.PARAMETER Action   Create, Checkpoint or Remove.
.PARAMETER Name     VM name (letters, digits, space, dot, underscore, hyphen).
.PARAMETER Role     Agent or Lab (Create only).
.PARAMETER IsoPath  Full path of a Windows ISO you obtained yourself (Create only).
.PARAMETER MemoryGB 2-64, default 4.
.PARAMETER DiskGB   32-1024, default 80.
.PARAMETER CpuCount 1-16, default 2.
.PARAMETER SwitchName Isolated switch for Role Agent, default AgentLAN.
.PARAMETER Force    Skip the confirmation prompt.
.PARAMETER Pause    Wait for Enter at the end (used when started from the GUI).
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet('Create', 'Checkpoint', 'Remove')]
    [string]$Action,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9 ._-]{0,62}$')]
    [string]$Name,

    [ValidateSet('Agent', 'Lab')]
    [string]$Role = 'Agent',

    [string]$IsoPath,

    [ValidateRange(2, 64)]
    [int]$MemoryGB = 4,

    [ValidateRange(32, 1024)]
    [int]$DiskGB = 80,

    [ValidateRange(1, 16)]
    [int]$CpuCount = 2,

    [ValidatePattern('^[A-Za-z0-9_-]{1,32}$')]
    [string]$SwitchName = 'AgentLAN',

    [switch]$DeleteDisk,
    [switch]$Force,
    [switch]$Pause
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

function Complete-Script([int]$Code) {
    if ($Pause) { [void](Read-Host 'Press Enter to close this window') }
    exit $Code
}

function Assert-HyperV {
    if (-not (Get-Command New-VM -ErrorAction SilentlyContinue)) {
        throw 'Hyper-V is not available. It needs Windows Pro, Enterprise or Education with the Hyper-V feature enabled (Settings > Optional features, or Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All), then a restart.'
    }
    $svc = Get-Service -Name vmms -ErrorAction SilentlyContinue
    if (-not $svc -or $svc.Status -ne 'Running') { throw 'The Hyper-V Virtual Machine Management service (vmms) is not running.' }
}

function Get-Confirmation([string]$Text) {
    if ($Force) { return $true }
    $answer = Read-Host "$Text Type YES to continue"
    return $answer -ceq 'YES'
}

try {
    Assert-HyperV
    $here = Split-Path -Parent $MyInvocation.MyCommand.Path
    $network = Join-Path $here 'Manage-AgentNetwork.ps1'

    switch ($Action) {
        'Create' {
            if (-not $IsoPath -or $IsoPath -notmatch '\.iso$' -or $IsoPath.Contains('"') -or -not (Test-Path -LiteralPath $IsoPath -PathType Leaf)) {
                throw 'IsoPath must be an existing .iso file.'
            }
            $IsoPath = (Resolve-Path -LiteralPath $IsoPath).ProviderPath
            if (Get-VM -Name $Name -ErrorAction SilentlyContinue) { throw "A VM named '$Name' already exists." }
            if ($Role -eq 'Agent' -and -not (Test-Path -LiteralPath $network -PathType Leaf)) { throw 'Manage-AgentNetwork.ps1 not found next to this script.' }

            $vmPath = (Get-VMHost).VirtualMachinePath
            $diskPath = Join-Path (Join-Path $vmPath $Name) "$Name.vhdx"
            if (Test-Path -LiteralPath $diskPath) { throw "Disk already exists: $diskPath" }
            $free = (Get-Item -LiteralPath $vmPath).PSDrive.Free
            if ($free -lt ([int64]$DiskGB * 1GB)) { throw "Not enough free space in $vmPath for a $DiskGB GB disk." }

            Write-Host "About to create VM '$Name' ($Role): $MemoryGB GB RAM, $CpuCount CPU, $DiskGB GB disk at $diskPath"
            if ($Role -eq 'Agent') { Write-Host "Network: isolated switch '$SwitchName' (no NAT, host-only proxy address)." }
            else { Write-Host 'Network: none (attach it yourself to a controlled lab peer).' }
            if (-not (Get-Confirmation 'This changes Hyper-V settings on this PC.')) { Write-Host 'Cancelled.'; Complete-Script 2 }

            if ($Role -eq 'Agent') {
                & $network -Action Setup -SwitchName $SwitchName -Confirm:$false
            }

            New-Item -ItemType Directory -Path (Split-Path -Parent $diskPath) -Force | Out-Null
            New-VHD -Path $diskPath -SizeBytes ([int64]$DiskGB * 1GB) -Dynamic | Out-Null
            $vm = New-VM -Name $Name -Generation 2 -MemoryStartupBytes ([int64]$MemoryGB * 1GB) -VHDPath $diskPath
            Set-VMMemory -VM $vm -DynamicMemoryEnabled $false
            Set-VMProcessor -VM $vm -Count $CpuCount
            Set-VM -VM $vm -AutomaticCheckpointsEnabled $false -CheckpointType Standard
            # No guest integration that moves data between guest and host that is not needed for the install.
            Disable-VMIntegrationService -VM $vm -Name 'Guest Service Interface' -ErrorAction SilentlyContinue
            Set-VMFirmware -VM $vm -EnableSecureBoot On -SecureBootTemplate MicrosoftWindows
            Set-VMKeyProtector -VM $vm -NewLocalKeyProtector
            Enable-VMTPM -VM $vm
            Add-VMDvdDrive -VM $vm -Path $IsoPath
            $dvd = Get-VMDvdDrive -VM $vm
            Set-VMFirmware -VM $vm -FirstBootDevice $dvd

            if ($Role -eq 'Agent') {
                # Attach the single adapter to the isolated switch and apply the port ACLs.
                & $network -Action Setup -SwitchName $SwitchName -VMName $Name -Confirm:$false
            }
            else {
                Get-VMNetworkAdapter -VM $vm | Disconnect-VMNetworkAdapter
            }

            Start-VM -VM $vm
            Write-Host ''
            Write-Host "VM '$Name' created and started. Open its console with:  vmconnect.exe localhost `"$Name`""
            Write-Host 'Press a key quickly when the VM shows "Press any key to boot from CD or DVD", then install Windows yourself.'
            Write-Host 'When Windows is installed, run:  New-AgentVM.ps1 -Action Checkpoint -Name "<name>"  (this is the pre-test snapshot).'
            Write-Host 'Nothing has been proven about isolation. Follow docs/VM_ISOLATION.md and the manual checks.'
        }
        'Checkpoint' {
            $vm = Get-VM -Name $Name
            $label = 'pre-test ' + (Get-Date -Format 'yyyy-MM-dd HH:mm')
            if ($PSCmdlet.ShouldProcess($Name, "Create checkpoint '$label'")) {
                Checkpoint-VM -VM $vm -SnapshotName $label
                Write-Host "Checkpoint created: $label"
            }
        }
        'Remove' {
            $vm = Get-VM -Name $Name
            $disks = @(Get-VMHardDiskDrive -VM $vm | ForEach-Object { $_.Path })
            if (-not (Get-Confirmation "This deletes VM '$Name'$(if ($DeleteDisk) { ' and its disk files' }).")) { Write-Host 'Cancelled.'; Complete-Script 2 }
            if ($vm.State -ne 'Off') { Stop-VM -VM $vm -TurnOff -Force }
            Get-VMSnapshot -VM $vm -ErrorAction SilentlyContinue | Remove-VMSnapshot
            Remove-VM -VM $vm -Force
            if ($DeleteDisk) { foreach ($d in $disks) { if ($d -and (Test-Path -LiteralPath $d)) { Remove-Item -LiteralPath $d -Force } } }
            Write-Host "VM '$Name' removed."
        }
    }
    Complete-Script 0
}
catch {
    Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
    Complete-Script 1
}
