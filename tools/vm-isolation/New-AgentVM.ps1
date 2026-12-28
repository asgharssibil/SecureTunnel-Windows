#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Creates (or removes) a Hyper-V virtual machine from a Windows ISO that you provide,
    for use as the isolated "agent" VM or as a disposable lab VM. With -Unattended it also
    installs Windows inside the VM without any clicks.

.DESCRIPTION
    Host creation smoke-tested on Windows Server 2022. Guest installation is experimental.
    Read it first; Create asks for confirmation unless -Force is given.

    Create:
      * Checks that Hyper-V is available and that the ISO is an existing .iso file.
      * Role Agent: makes sure the isolated switch exists by running
        Manage-AgentNetwork.ps1 -Action Setup (Internal switch, no NAT)
        after creating the powered-off VM with -VMName so the VM's single adapter is attached with
        the restricting port ACLs. The VM can only reach the host proxy address.
      * Role Lab: creates the VM with NO network connection (attach one yourself to a
        controlled lab peer, see docs/WFP_RECOVERY_LAB.md).
      * Generation 2, static memory, dynamic-size VHDX, Secure Boot with the Microsoft
        Windows template, virtual TPM (Windows 11 requirement), DVD with your ISO first.
      * Without -Unattended: does NOT install the guest; you install Windows from the
        console (vmconnect) yourself.

    -Unattended (Windows 10/11 64-bit ISO that you provide):
      * Mounts the ISO read-only on the host, lists the editions in install.wim/install.esd
        and picks "Windows 10/11 Pro", else "Enterprise (Evaluation)", else the only edition.
        Use -ImageIndex to choose another edition.
      * Generates an answer file (Autounattend.xml) and puts it on a small second ISO that
        is attached as a second DVD drive. The answer file partitions ONLY the new empty
        virtual disk. Setup uses a generated administrator password once. The host
        keeps that credential protected with the enrolling user's Windows DPAPI.
      * Role Agent configures an isolated IPv4 link without a default route.
        The standard Workspace user does not need a system proxy. The temporary
        guest TUN handles IPv4 and IPv6. Role Lab has no network configuration.
      * Presses a key for the "Press any key to boot from CD or DVD" prompt, checks the first-logon marker
        over PowerShell Direct and requests a clean shutdown, removes both DVDs and the answer ISO
        (it contains the password), takes a checkpoint and starts the VM.
      * Does NOT supply a licence key. Windows stays unactivated until you activate it.
        If the ISO asks for a product key, click "I don't have a product key" in the VM
        console; the rest of the answer file still applies.
      * Does NOT start or configure the host-side proxy and does NOT connect a VPN. Until
        a proxy listens on the host address the VM has no internet at all.

    Checkpoint: takes a checkpoint of an existing VM (take it after Windows is installed
    and before any lab experiment: this is the "verified pre-test snapshot").

    Remove: deletes the VM and, only with -DeleteDisk, its VHDX. Never touches the VPN.

.PARAMETER Action   Create, Resume, Checkpoint or Remove.
.PARAMETER Name     VM name (letters, digits, space, dot, underscore, hyphen).
.PARAMETER Role     Agent or Lab (Create only).
.PARAMETER IsoPath  Full path of a Windows ISO you obtained yourself (Create only).
.PARAMETER MemoryGB 2-64, default 4.
.PARAMETER DiskGB   32-1024, default 80.
.PARAMETER CpuCount 1-16, default 2.
.PARAMETER SwitchName Isolated switch for Role Agent, default AgentLAN.
.PARAMETER Unattended Install Windows automatically (see above).
.PARAMETER ImageIndex Windows edition index to install (0 = choose automatically).
.PARAMETER HostAddress, VMAddress, PrefixLength, ProxyPort
    Isolated network values; they must match Manage-AgentNetwork.ps1 (same defaults).
.PARAMETER InstallTimeoutMinutes How long -Unattended waits for the install to finish.
.PARAMETER Force    Skip the confirmation prompt.
.PARAMETER Pause    Wait for Enter at the end (used when started from the GUI).
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet('Create', 'Resume', 'Checkpoint', 'Remove')]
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

    [switch]$Unattended,

    [ValidateRange(0, 64)]
    [int]$ImageIndex = 0,

    [ValidatePattern('^(\d{1,3}\.){3}\d{1,3}$')]
    [string]$HostAddress = '10.77.0.1',

    [ValidatePattern('^(\d{1,3}\.){3}\d{1,3}$')]
    [string]$VMAddress = '10.77.0.2',

    [ValidateRange(8, 30)]
    [int]$PrefixLength = 24,

    [ValidateRange(1024, 65535)]
    [int]$ProxyPort = 7890,

    [ValidateRange(10, 240)]
    [int]$InstallTimeoutMinutes = 90,

    [switch]$DeleteDisk,
    [switch]$Force,
    [switch]$Pause
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$script:CreatedVm = $null
$script:AnswerIso = $null

function Complete-Script([int]$Code) {
    if ($Pause) { [void](Read-Host 'Press Enter to close this window') }
    exit $Code
}

function Assert-HyperV {
    $computer = Get-CimInstance -ClassName Win32_ComputerSystem
    $svc = Get-Service -Name vmms -ErrorAction SilentlyContinue
    if (-not $svc -or -not (Get-Command New-VM -ErrorAction SilentlyContinue)) {
        throw 'Hyper-V is not installed. It needs Windows Pro, Enterprise or Education. Turn on Hyper-V in Windows Features and restart Windows.'
    }
    if ($svc.Status -ne 'Running' -or -not $computer.HypervisorPresent) {
        throw 'Hyper-V is installed but not active yet. Restart Windows once. If it is still not active after the restart, turn on virtualization (Intel VT-x or AMD-V) in the PC firmware settings.'
    }
}

function Get-Confirmation([string]$Text) {
    if ($Force) { return $true }
    $answer = Read-Host "$Text Type YES to continue"
    return $answer -ceq 'YES'
}

function Get-RandomIndex($Rng, [int]$Max) {
    # Rejection sampling: no modulo bias.
    $limit = 256 - (256 % $Max)
    $b = New-Object byte[] 1
    do { $Rng.GetBytes($b) } while ($b[0] -ge $limit)
    return [int]($b[0] % $Max)
}

function New-RandomPassword([int]$Length = 20) {
    # Letters and digits only (no characters that need XML escaping), at least one of each class.
    $sets = @('ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789')
    $all = $sets -join ''
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $chars = New-Object 'System.Collections.Generic.List[char]'
        foreach ($s in $sets) { $chars.Add($s[(Get-RandomIndex $rng $s.Length)]) }
        while ($chars.Count -lt $Length) { $chars.Add($all[(Get-RandomIndex $rng $all.Length)]) }
        for ($i = $chars.Count - 1; $i -gt 0; $i--) {
            $j = Get-RandomIndex $rng ($i + 1)
            $t = $chars[$i]; $chars[$i] = $chars[$j]; $chars[$j] = $t
        }
        return (-join $chars)
    }
    finally { $rng.Dispose() }
}

function Get-WindowsImageChoice([string]$Iso, [int]$Requested) {
    # Mounts the ISO read-only (ISOs always mount read-only), reads the edition list, dismounts.
    $mounted = $false
    try {
        [void](Mount-DiskImage -ImagePath $Iso -StorageType ISO -PassThru)
        $mounted = $true
        $drive = (Get-DiskImage -ImagePath $Iso | Get-Volume).DriveLetter
        if (-not $drive) { throw 'The ISO mounted without a drive letter.' }
        $signature=Get-AuthenticodeSignature -LiteralPath "$($drive):\setup.exe"
        if($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'Microsoft'){throw 'Windows setup publisher not verified.'}
        $sources = "$($drive):\sources"
        $image = Join-Path $sources 'install.wim'
        if (-not (Test-Path -LiteralPath $image -PathType Leaf)) { $image = Join-Path $sources 'install.esd' }
        if (-not (Test-Path -LiteralPath $image -PathType Leaf)) {
            throw 'This ISO has no sources\install.wim or install.esd. Use a Windows 10 or Windows 11 ISO for 64-bit PCs.'
        }
        $images = @(Get-WindowsImage -ImagePath $image)
        if ($images.Count -eq 0) { throw 'The ISO contains no Windows editions.' }

        $pick = $null
        if ($Requested -gt 0) {
            $pick = @($images | Where-Object { $_.ImageIndex -eq $Requested }) | Select-Object -First 1
            if (-not $pick) { throw "The ISO has no edition with index $Requested." }
        }
        else {
            $pick = @($images | Where-Object { $_.ImageName -match '^Windows (10|11) Pro$' }) | Select-Object -First 1
            if (-not $pick) { $pick = @($images | Where-Object { $_.ImageName -match '^Windows (10|11) Enterprise( Evaluation)?$' }) | Select-Object -First 1 }
            if (-not $pick -and $images.Count -eq 1) { $pick = $images[0] }
            if (-not $pick) {
                $list = ($images | ForEach-Object { "$($_.ImageIndex) = $($_.ImageName)" }) -join '; '
                throw "Could not choose a Windows edition automatically. Editions in this ISO: $list. Run again with -ImageIndex <number>."
            }
        }

        $language = 'en-US'
        try {
            $detail = Get-WindowsImage -ImagePath $image -Index ([int]$pick.ImageIndex)
            if ($detail.Languages -and $detail.Languages.Count -gt 0) {
                $candidate = [string]$detail.Languages[[int]$detail.DefaultLanguageIndex]
                if ($candidate -match '^[a-z]{2,3}(-[A-Za-z0-9]+)*$') { $language = $candidate }
            }
        }
        catch { Write-Host 'Could not read the image language; assuming en-US.' }

        return [pscustomobject]@{ Index = [int]$pick.ImageIndex; Name = [string]$pick.ImageName; Language = $language }
    }
    finally {
        if ($mounted) { try { [void](Dismount-DiskImage -ImagePath $Iso) } catch { } }
    }
}

function New-AnswerXml($Choice, [string]$Password) {
    $tz = [System.Security.SecurityElement]::Escape((Get-TimeZone).Id)
    $lang = [System.Security.SecurityElement]::Escape($Choice.Language)
    $template = @'
<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
  <settings pass="windowsPE">
    <component name="Microsoft-Windows-International-Core-WinPE" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <SetupUILanguage><UILanguage>@@LANG@@</UILanguage></SetupUILanguage>
      <InputLocale>@@LANG@@</InputLocale>
      <SystemLocale>@@LANG@@</SystemLocale>
      <UILanguage>@@LANG@@</UILanguage>
      <UserLocale>@@LANG@@</UserLocale>
    </component>
    <component name="Microsoft-Windows-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <DiskConfiguration>
        <Disk wcm:action="add">
          <DiskID>0</DiskID>
          <WillWipeDisk>true</WillWipeDisk>
          <CreatePartitions>
            <CreatePartition wcm:action="add"><Order>1</Order><Type>EFI</Type><Size>260</Size></CreatePartition>
            <CreatePartition wcm:action="add"><Order>2</Order><Type>MSR</Type><Size>16</Size></CreatePartition>
            <CreatePartition wcm:action="add"><Order>3</Order><Type>Primary</Type><Extend>true</Extend></CreatePartition>
          </CreatePartitions>
          <ModifyPartitions>
            <ModifyPartition wcm:action="add"><Order>1</Order><PartitionID>1</PartitionID><Format>FAT32</Format><Label>System</Label></ModifyPartition>
            <ModifyPartition wcm:action="add"><Order>2</Order><PartitionID>2</PartitionID></ModifyPartition>
            <ModifyPartition wcm:action="add"><Order>3</Order><PartitionID>3</PartitionID><Format>NTFS</Format><Label>Windows</Label><Letter>C</Letter></ModifyPartition>
          </ModifyPartitions>
        </Disk>
      </DiskConfiguration>
      <ImageInstall>
        <OSImage>
          <InstallFrom>
            <MetaData wcm:action="add"><Key>/IMAGE/INDEX</Key><Value>@@INDEX@@</Value></MetaData>
          </InstallFrom>
          <InstallTo><DiskID>0</DiskID><PartitionID>3</PartitionID></InstallTo>
        </OSImage>
      </ImageInstall>
      <UserData>
        <AcceptEula>true</AcceptEula>
      </UserData>
    </component>
  </settings>
  <settings pass="specialize">
    <component name="Microsoft-Windows-Deployment" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <RunSynchronous>
        <RunSynchronousCommand wcm:action="add">
          <Order>1</Order>
          <Path>reg.exe add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\OOBE" /v BypassNRO /t REG_DWORD /d 1 /f</Path>
          <Description>Let OOBE finish without a network connection</Description>
        </RunSynchronousCommand>
      </RunSynchronous>
    </component>
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-International-Core" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <InputLocale>@@LANG@@</InputLocale>
      <SystemLocale>@@LANG@@</SystemLocale>
      <UILanguage>@@LANG@@</UILanguage>
      <UserLocale>@@LANG@@</UserLocale>
    </component>
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <OOBE>
        <HideEULAPage>true</HideEULAPage>
        <HideLocalAccountScreen>true</HideLocalAccountScreen>
        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>
        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>
        <ProtectYourPC>3</ProtectYourPC>
        <NetworkLocation>Other</NetworkLocation>
      </OOBE>
      <TimeZone>@@TZ@@</TimeZone>
      <UserAccounts>
        <LocalAccounts>
          <LocalAccount wcm:action="add">
            <Name>agent</Name>
            <DisplayName>agent</DisplayName>
            <Group>Administrators</Group>
            <Password><Value>@@PASSWORD@@</Value><PlainText>true</PlainText></Password>
          </LocalAccount>
        </LocalAccounts>
      </UserAccounts>
      <AutoLogon>
        <Enabled>true</Enabled>
        <LogonCount>1</LogonCount>
        <Username>agent</Username>
        <Password><Value>@@PASSWORD@@</Value><PlainText>true</PlainText></Password>
      </AutoLogon>
      <FirstLogonCommands>
        <SynchronousCommand wcm:action="add">
          <Order>1</Order>
          <CommandLine>cmd.exe /c "for %d in (D E F G H I J K L M N O P Q R S T U V W X Y Z) do @if exist %d:\firstlogon.ps1 powershell.exe -NoProfile -ExecutionPolicy Bypass -File %d:\firstlogon.ps1"</CommandLine>
          <Description>SecureTunnel first-logon setup</Description>
        </SynchronousCommand>
      </FirstLogonCommands>
    </component>
  </settings>
</unattend>
'@
    return $template.Replace('@@LANG@@', $lang).Replace('@@INDEX@@', [string]$Choice.Index).Replace('@@TZ@@', $tz).Replace('@@PASSWORD@@', $Password)
}

function New-FirstLogonScript([bool]$Network) {
    $template = @'
# Written by SecureTunnel New-AgentVM.ps1. Runs once inside the new VM at first logon.
$ErrorActionPreference = 'Stop'
$network = @@NETWORK@@
try {
    Start-Transcript -Path 'C:\Windows\Temp\securetunnel-firstlogon.log' -Force | Out-Null
    $winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    Set-ItemProperty $winlogon -Name AutoLogonCount -Type DWord -Value 0
    Set-ItemProperty $winlogon -Name AutoAdminLogon -Value '0'
    if ((Get-Item $winlogon).GetValueNames() -contains 'DefaultPassword') { Remove-ItemProperty $winlogon -Name DefaultPassword }
    if ($network) {
        $nic = $null
        for ($i = 0; $i -lt 30 -and -not $nic; $i++) {
            $nic = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -like '*Hyper-V*' } | Select-Object -First 1
            if (-not $nic) { Start-Sleep -Seconds 2 }
        }
        if ($nic) {
            Set-NetIPInterface -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -Dhcp Disabled
            Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
            New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress '@@VMADDR@@' -PrefixLength @@PREFIX@@ | Out-Null
            Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ResetServerAddresses
            Disable-NetAdapterBinding -Name $nic.Name -ComponentID ms_tcpip6 -ErrorAction Stop
        }
        else { throw 'No active Hyper-V network adapter.' }

        # No proxy variables. The host supplies a temporary authenticated
        # guest tunnel via PowerShell Direct only after VPN verification.
        # Never configure a public DNS server on the underlay. STGuest sets
        # its own resolver on the TUN. The host ACL enforces isolation even
        # when this extra defense is removed by a guest administrator.
        Set-DnsClient -InterfaceIndex $nic.ifIndex -RegisterThisConnectionsAddress $false
        foreach($proto in 'UDP','TCP'){
            New-NetFirewallRule -DisplayName "SecureTunnel underlay DNS $proto" -InterfaceAlias $nic.Name -Direction Outbound -Protocol $proto -RemotePort 53 -Action Block -Profile Any | Out-Null
        }
        $policy='HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
        New-Item $policy -Force | Out-Null
        foreach($key in 'fDisableCdm','fDisableClip','fDisableCpm','fDisablePNPRedir'){
            New-ItemProperty $policy -Name $key -PropertyType DWord -Value 1 -Force | Out-Null
        }
    }
    Set-Content -LiteralPath 'C:\Windows\Temp\securetunnel-ready.txt' -Value 'setup-v1' -Encoding Ascii
}
catch { Write-Output ('First logon setup error: ' + $_.Exception.Message); exit 1 }
finally {
    try { Stop-Transcript | Out-Null } catch { }

}
'@
    $flag = if ($Network) { '$true' } else { '$false' }
    return $template.Replace('@@NETWORK@@', $flag).Replace('@@VMADDR@@', $VMAddress).Replace('@@PREFIX@@', [string]$PrefixLength).Replace('@@HOST@@', $HostAddress).Replace('@@PORT@@', [string]$ProxyPort)
}

function Protect-SetupFolder([string]$Path) {
    $dir=Get-Item -LiteralPath $Path -ErrorAction Stop
    if(!$dir.PSIsContainer -or ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)){
        throw 'Setup directory is not a local directory'
    }
    # Called only on fresh directories before writing the first byte.
    $acl=[Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true,$false)
    foreach($sid in 'S-1-5-18','S-1-5-32-544'){
        $account=[Security.Principal.SecurityIdentifier]::new($sid)
        $rule=[Security.AccessControl.FileSystemAccessRule]::new($account,'FullControl','ContainerInherit, ObjectInherit','None','Allow')
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop
    if(!(Get-Acl -LiteralPath $Path).AreAccessRulesProtected){throw 'Setup folder ACL was not applied'}
}

function New-AnswerIso([string]$Path, [string]$AnswerXml, [string]$FirstLogon) {
    # Builds a small ISO with IMAPI2 (part of Windows). The folder is deleted afterwards.
    $work = Join-Path ([System.IO.Path]::GetTempPath()) ('st-answer-' + [guid]::NewGuid().ToString('N'))
    [void](New-Item -ItemType Directory -Path $work)
    try {
        Protect-SetupFolder $work
        $utf8 = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText((Join-Path $work 'Autounattend.xml'), $AnswerXml, $utf8)
        [System.IO.File]::WriteAllText((Join-Path $work 'firstlogon.ps1'), $FirstLogon, $utf8)

        if (-not ('SecureTunnel.IsoWriter' -as [type])) {
            Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
namespace SecureTunnel {
    public static class IsoWriter {
        public static void Write(string path, object stream, int blockSize, int totalBlocks) {
            IStream input = (IStream)stream;
            byte[] buffer = new byte[blockSize];
            IntPtr counter = Marshal.AllocHGlobal(sizeof(int));
            try {
                using (FileStream output = new FileStream(path, FileMode.CreateNew, FileAccess.Write)) {
                    for (int i = 0; i < totalBlocks; i++) {
                        input.Read(buffer, blockSize, counter);
                        int read = Marshal.ReadInt32(counter);
                        if (read != blockSize) throw new EndOfStreamException();
                        output.Write(buffer, 0, read);
                    }
                }
            }
            finally { Marshal.FreeHGlobal(counter); }
        }
    }
}
'@
        }

        $fsi = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
        $fsi.FileSystemsToCreate = 4   # UDF
        $fsi.VolumeName = 'STANSWER'
        $fsi.Root.AddTree($work, $false)
        $result = $fsi.CreateResultImage()
        [SecureTunnel.IsoWriter]::Write($Path, $result.ImageStream, [int]$result.BlockSize, [int]$result.TotalBlocks)
    }
    finally { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
}

function Send-BootKeys([string]$VMName, [int]$Seconds) {
    # Answers "Press any key to boot from CD or DVD" through the Hyper-V keyboard device.
    try {
        $computer = Get-CimInstance -Namespace 'root\virtualization\v2' -ClassName Msvm_ComputerSystem -Filter "ElementName='$VMName'"
        $keyboard = Get-CimAssociatedInstance -InputObject $computer -ResultClassName Msvm_Keyboard
        $end = (Get-Date).AddSeconds($Seconds)
        while ((Get-Date) -lt $end) {
            [void](Invoke-CimMethod -InputObject $keyboard -MethodName TypeKey -Arguments @{ keyCode = [uint32]32 })
            Start-Sleep -Milliseconds 700
        }
        return $true
    }
    catch {
        Write-Host "Could not press the key automatically: $($_.Exception.Message)" -ForegroundColor Yellow
        Write-Host "Open the VM console (vmconnect.exe localhost `"$VMName`") and press a key at 'Press any key to boot from CD or DVD'."
        return $false
    }
}

function Wait-GuestInstall([guid]$VMId, [int]$TimeoutMinutes, [pscredential]$Credential) {
    # Never infer success from disk size, heartbeats or a manual power-off.
    $deadline = (Get-Date).AddMinutes($TimeoutMinutes)
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds 10
        $state = Get-VM -Id $VMId
        if ($state.State -eq 'Off') { throw 'The VM was powered off before successful setup was verified.' }
        if ($state.State -ne 'Running' -or "$($state.Heartbeat)" -notlike 'Ok*') { continue }
        $job = $null
        try {
            $job = Invoke-Command -VMId $VMId -Credential $Credential -AsJob -ErrorAction Stop -ScriptBlock {
                Get-Content -LiteralPath 'C:\Windows\Temp\securetunnel-ready.txt' -ErrorAction SilentlyContinue
            }
            if (-not (Wait-Job -Job $job -Timeout 30)) { continue }
            $marker = Receive-Job -Job $job -ErrorAction Stop
        } catch { continue }
        finally { if ($job) { Remove-Job -Job $job -Force -ErrorAction SilentlyContinue } }
        if ($marker -ceq 'setup-v1') { return $true }
    }
    return $false
}

function Finish-Install {
    Write-Host "Waiting for the installation (up to $InstallTimeoutMinutes minutes). Do not close this window."
    $finished = Wait-GuestInstall -VMId $vm.Id -TimeoutMinutes $InstallTimeoutMinutes -Credential $cred
    if (-not $finished) {
        Write-Host ''
        Write-Host "The installation did not report completion within $InstallTimeoutMinutes minutes." -ForegroundColor Yellow
        Write-Host "Check the VM console. The install media is still attached. The file $answerIsoPath contains the generated password: delete it once Windows is installed." -ForegroundColor Yellow
        if($Role -eq 'Agent'){Write-Host 'Use Resume in SecureTunnel with the same VM name and Windows account.'}
        Complete-Script 3
    }

    if($Role -eq 'Agent'){
        $userPass=New-RandomPassword
        $userSecure=ConvertTo-SecureString $userPass -AsPlainText -Force
        Invoke-Command -VMId $vm.Id -Credential $cred -ArgumentList $userSecure -ErrorAction Stop -ScriptBlock {
            param([securestring]$pw)
            $ErrorActionPreference='Stop'
            $u=Get-LocalUser -Name 'Workspace' -ErrorAction SilentlyContinue
            if(!$u){$u=New-LocalUser -Name 'Workspace' -Password $pw -Description 'Standard desktop account'}
            elseif($u.Description -ne 'Standard desktop account'){throw 'Unmanaged guest account'}
            else{Set-LocalUser -Name 'Workspace' -Password $pw}
            $users=Get-LocalGroup -SID 'S-1-5-32-545'
            if(!(Get-LocalGroupMember $users.Name|Where-Object {$_.SID -eq $u.SID})){Add-LocalGroupMember $users.Name -Member $u}
            $admins=Get-LocalGroup -SID 'S-1-5-32-544'
            if(Get-LocalGroupMember $admins.Name|Where-Object {$_.SID -eq $u.SID}){throw 'Unexpected privilege'}
            $win='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\LogonUI'
            Set-ItemProperty $win LastLoggedOnUser '.\Workspace'
            Set-ItemProperty $win LastLoggedOnSAMUser '.\Workspace'
            Set-ItemProperty $win LastLoggedOnUserSID $u.SID.Value

        }
    }
    $saved=Join-Path $env:LOCALAPPDATA 'SecureTunnelWindows'
    $null=New-Item $saved -ItemType Directory -Force
    if((Get-Item -LiteralPath $saved).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected credentials directory'}
    $cred.Password|ConvertFrom-SecureString|Set-Content (Join-Path $saved ("guest-"+$vm.Id+".dpapi")) -Encoding ASCII
    if($Role -eq 'Agent'){$userSecure|ConvertFrom-SecureString|Set-Content (Join-Path $saved ("user-"+$vm.Id+".dpapi")) -Encoding ASCII}
    Stop-VM -VM $vm -Confirm:$false
    $vm = Get-VM -Id $vm.Id
    if ($vm.State -ne 'Off') { throw 'Guest shutdown was not confirmed.' }
    Get-VMDvdDrive -VM $vm | Remove-VMDvdDrive -Confirm:$false
    Remove-Item -LiteralPath $answerIsoPath -Force -ErrorAction Stop
    $disk = Get-VMHardDiskDrive -VM $vm | Select-Object -First 1
    Set-VMFirmware -VM $vm -FirstBootDevice $disk
    $label = if ($Role -eq 'Lab') { 'pre-test ' } else { 'clean install ' }
    $label += (Get-Date -Format 'yyyy-MM-dd HH:mm')
    Checkpoint-VM -VM $vm -SnapshotName $label -Confirm:$false
    if($Role -eq 'Agent'){
        & "$PSHOME\powershell.exe" -NoProfile -File $network -Action Verify -VMName $Name -SwitchName $SwitchName
        if($LASTEXITCODE){throw 'Isolation recheck failed. The VM remains off.'}
        Remove-Item -LiteralPath $pending -Force
    }
    Start-VM -VM $vm

    Write-Host ''
    Write-Host "VM '$Name' is installed and running. A checkpoint '$label' was taken before first use."
    if($Role -eq 'Agent'){
        if($Pause){
            Add-Type -AssemblyName System.Windows.Forms
            [void][System.Windows.Forms.MessageBox]::Show("Sign in as Workspace. Save this password now. "+$userPass,"Standard guest account")
        }else{
            $userSecure|ConvertFrom-SecureString|Set-Content (Join-Path $saved ("user-"+$vm.Id+".dpapi")) -Encoding ASCII
        }
    }elseif($Pause){
        Add-Type -AssemblyName System.Windows.Forms
        [void][System.Windows.Forms.MessageBox]::Show("Lab setup administrator (agent) "+$password,"Save the lab password")
    }
    Write-Host 'Automatic sign-in for setup is disabled now.'
    if ($Role -eq 'Agent') {
        Write-Host "Network: the VM address is $VMAddress and it can reach only $HostAddress`:$ProxyPort (the authenticated relay)."
        Write-Host 'Select VM only in SecureTunnel to start the guest VPN.' -ForegroundColor Yellow
    }
    Write-Host 'Windows is not activated. Nothing has been proven about isolation: follow docs/VM_ISOLATION.md and the manual checks.'
}

try {
    if ($Name -match '[. ]$|^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\.|$)') { throw 'Choose a valid Windows VM and folder name.' }
    if ($WhatIfPreference) { Write-Host "What if: $Action VM $Name"; Complete-Script 0 }
    Assert-HyperV
    $here = Split-Path -Parent $MyInvocation.MyCommand.Path
    $network = Join-Path $here 'Manage-AgentNetwork.ps1'

    switch ($Action) {
        'Resume' {
            $vm=Get-VM -Name $Name
            if($Role -ne 'Agent' -or $vm.Notes -ne 'SecureTunnel AgentVM v1'){throw 'Not a managed Agent VM'}
            $folder=Join-Path (Get-VMHost).VirtualMachinePath $Name
            $pending=Join-Path $folder ("pending-"+$vm.Id+".dpapi")
            $answerIsoPath=Join-Path $folder "$Name-answer.iso"
            foreach($item in $folder,$pending,$answerIsoPath){
                if((Get-Item -LiteralPath $item).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected setup path'}
            }
            $disks=@(Get-VMHardDiskDrive -VM $vm)
            if($disks.Count -ne 1 -or $disks[0].Path -ne (Join-Path $folder "$Name.vhdx") -or
                @((Get-VMDvdDrive -VM $vm)|Where-Object Path -eq $answerIsoPath).Count -ne 1){throw 'Pending setup media changed'}
            $cred=[pscredential]::new('agent',(ConvertTo-SecureString (Get-Content -LiteralPath $pending -Raw).Trim()))
            & "$PSHOME\powershell.exe" -NoProfile -File $network -Action Verify -VMName $Name -SwitchName $SwitchName
            if($LASTEXITCODE){throw 'Isolation verification failed'}
            if($vm.State -eq 'Off'){Start-VM -VM $vm}
            Finish-Install
        }
        'Create' {
            if (-not $IsoPath -or $IsoPath -notmatch '\.iso$' -or $IsoPath.Contains('"') -or -not (Test-Path -LiteralPath $IsoPath -PathType Leaf)) {
                throw 'IsoPath must be an existing .iso file.'
            }
            $IsoPath = (Resolve-Path -LiteralPath $IsoPath).ProviderPath
            if (Get-VM -Name $Name -ErrorAction SilentlyContinue) { throw "A VM named '$Name' already exists." }
            if ($Role -eq 'Agent' -and -not (Test-Path -LiteralPath $network -PathType Leaf)) { throw 'Manage-AgentNetwork.ps1 not found next to this script.' }

            $choice = $null
            if ($Unattended) {
                if (-not (Get-Command Invoke-Command).Parameters.ContainsKey('VMId')) { throw 'PowerShell Direct is required for automatic installation.' }
                $choice = Get-WindowsImageChoice -Iso $IsoPath -Requested $ImageIndex
                Write-Host "Windows edition that will be installed: $($choice.Name) (image $($choice.Index), language $($choice.Language))"
            }

            $vmPath = (Get-VMHost).VirtualMachinePath
            $diskPath = Join-Path (Join-Path $vmPath $Name) "$Name.vhdx"
            $answerIsoPath = Join-Path (Join-Path $vmPath $Name) "$Name-answer.iso"
            if (Test-Path -LiteralPath $diskPath) { throw "Disk already exists: $diskPath" }
            if (Test-Path -LiteralPath $answerIsoPath) { throw "File already exists: $answerIsoPath" }
            $psDrive = (Get-Item -LiteralPath $vmPath).PSDrive
            if ($psDrive -and $null -ne $psDrive.Free -and $psDrive.Free -lt ([int64]$DiskGB * 1GB)) {
                throw "Not enough free space in $($vmPath): the virtual disk may grow to $DiskGB GB."
            }

            Write-Host "About to create VM '$Name' ($Role): $MemoryGB GB RAM, $CpuCount CPU, $DiskGB GB disk at $diskPath"
            if ($Role -eq 'Agent') { Write-Host "Network: isolated switch '$SwitchName' (no NAT, host-only proxy address $HostAddress`:$ProxyPort)." }
            else { Write-Host 'Network: none (attach it yourself to a controlled lab peer).' }
            if ($Unattended) { Write-Host 'Windows will be installed automatically onto the new empty virtual disk only (not on this PC). This can take 20 to 40 minutes.' }
            if (-not (Get-Confirmation 'This changes Hyper-V settings on this PC.')) { Write-Host 'Cancelled.'; Complete-Script 2 }


            $folder = Split-Path -Parent $diskPath
            if (Test-Path -LiteralPath $folder) { throw 'The VM folder already exists. Choose a different name.' }
            New-Item -ItemType Directory -Path $folder | Out-Null
            Protect-SetupFolder $folder
            New-VHD -Path $diskPath -SizeBytes ([int64]$DiskGB * 1GB) -Dynamic | Out-Null
            $vm = New-VM -Name $Name -Generation 2 -MemoryStartupBytes ([int64]$MemoryGB * 1GB) -VHDPath $diskPath
            $script:CreatedVm = $Name
            Set-VM -VM $vm -Notes 'SecureTunnel AgentVM v1' -AutomaticStartAction Nothing
            Set-VMMemory -VM $vm -DynamicMemoryEnabled $false
            Set-VMProcessor -VM $vm -Count $CpuCount
            Set-VM -VM $vm -AutomaticCheckpointsEnabled $false -CheckpointType Standard
            # No guest integration that moves data between guest and host that is not needed for the install.
            Disable-VMIntegrationService -VM $vm -Name 'Guest Service Interface' -ErrorAction SilentlyContinue
            Set-VMFirmware -VM $vm -EnableSecureBoot On -SecureBootTemplate MicrosoftWindows
            Set-VMKeyProtector -VM $vm -NewLocalKeyProtector
            Enable-VMTPM -VM $vm
            $installDvd = Add-VMDvdDrive -VM $vm -Path $IsoPath -Passthru
            Set-VMFirmware -VM $vm -FirstBootDevice $installDvd

            $password = $null
            if ($Unattended) {
                $password = New-RandomPassword
                $script:AnswerIso = $answerIsoPath
                $answerXml = New-AnswerXml -Choice $choice -Password $password
                $firstLogon = New-FirstLogonScript -Network ($Role -eq 'Agent')
                New-AnswerIso -Path $answerIsoPath -AnswerXml $answerXml -FirstLogon $firstLogon
                Add-VMDvdDrive -VM $vm -Path $answerIsoPath
            }

            if ($Role -eq 'Agent') {
                # Attach the single adapter to the isolated switch and apply the port ACLs.
                & $network -Action Setup -SwitchName $SwitchName -VMName $Name -HostAddress $HostAddress -VMAddress $VMAddress -PrefixLength $PrefixLength -ProxyPort $ProxyPort -Confirm:$false
            }
            else {
                Get-VMNetworkAdapter -VM $vm | Disconnect-VMNetworkAdapter
            }

            if($Unattended){
                $cred=[pscredential]::new('agent',(ConvertTo-SecureString $password -AsPlainText -Force))
                if($Role -eq 'Agent'){
                    $pending=Join-Path $folder ("pending-"+$vm.Id+".dpapi")
                    $cred.Password|ConvertFrom-SecureString|Out-File -LiteralPath $pending -Encoding ASCII -NoClobber
                }
            }
            Start-VM -VM $vm

            if (-not $Unattended) {
                Write-Host ''
                Write-Host "VM '$Name' created and started. Open its console with:  vmconnect.exe localhost `"$Name`""
                Write-Host 'Press a key quickly when the VM shows "Press any key to boot from CD or DVD", then install Windows yourself.'
                Write-Host 'When Windows is installed, run:  New-AgentVM.ps1 -Action Checkpoint -Name "<name>"  (this is the pre-test snapshot).'
                Write-Host 'Nothing has been proven about isolation. Follow docs/VM_ISOLATION.md and the manual checks.'
            }
            else {
                Write-Host ''
                Write-Host "VM '$Name' started. Windows installs by itself; you can watch it with:  vmconnect.exe localhost `"$Name`""
                Start-Sleep -Seconds 2
                [void](Send-BootKeys -VMName $Name -Seconds 25)
                Finish-Install
            }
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
            if ($vm.Notes -ne 'SecureTunnel AgentVM v1') { throw 'Refusing to remove an unmarked VM.' }
            $folder = Join-Path (Get-VMHost).VirtualMachinePath $Name
            $ownDisk = Join-Path $folder "$Name.vhdx"
            $answer = Join-Path $folder "$Name-answer.iso"
            if ($DeleteDisk -and ((Get-Item -LiteralPath $folder).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unexpected folder junction.' }
            if (-not (Get-Confirmation "This deletes VM '$Name'$(if ($DeleteDisk) { ' and its disk files' }).")) { Write-Host 'Cancelled.'; Complete-Script 2 }
            if ($vm.State -ne 'Off') { Stop-VM -VM $vm -TurnOff -Force }
            Get-VMSnapshot -VM $vm -ErrorAction SilentlyContinue | Remove-VMSnapshot
            if ($DeleteDisk) {
                $disks = @(Get-VMHardDiskDrive -VM $vm)
                if ($disks.Count -ne 1 -or $disks[0].Path -ne $ownDisk) { throw 'Check virtual disk ownership and wait for checkpoint merging.' }
            }
            $ownedId=$vm.Id
            Remove-VM -VM $vm -Force
            foreach($key in 'guest','user'){
                Remove-Item -LiteralPath (Join-Path $env:LOCALAPPDATA "SecureTunnelWindows\$key-$ownedId.dpapi") -ErrorAction SilentlyContinue
            }
            if ($DeleteDisk) {
                foreach ($d in @($ownDisk,$answer,(Join-Path $folder "pending-$ownedId.dpapi"))) { if (Test-Path -LiteralPath $d -PathType Leaf) { Remove-Item -LiteralPath $d -Force } }
            }
            Write-Host "VM '$Name' removed."
        }
    }
    Complete-Script 0
}
catch {
    Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
    if ($script:CreatedVm) {
        Write-Host "A partly created VM named '$($script:CreatedVm)' may exist. Remove it with:  New-AgentVM.ps1 -Action Remove -Name `"$($script:CreatedVm)`" -DeleteDisk" -ForegroundColor Yellow
    }
    if ($script:AnswerIso -and (Test-Path -LiteralPath $script:AnswerIso)) {
        Write-Host "Also delete $($script:AnswerIso) once the VM is no longer using it: it contains the generated password." -ForegroundColor Yellow
    }
    Complete-Script 1
}
