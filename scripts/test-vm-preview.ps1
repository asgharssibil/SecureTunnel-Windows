# Runs against the installed scripts. Never turns on Hyper-V or downloads an OS.
param([Parameter(Mandatory)][string]$Root)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$folder = Join-Path $Root 'tools\vm-isolation'
$vmScript = Join-Path $folder 'New-AgentVM.ps1'
$network = Join-Path $folder 'Manage-AgentNetwork.ps1'
$HostAddress='10.77.0.1'
$VMAddress='10.77.0.2'
$PrefixLength=24
$ProxyPort=7890
foreach ($file in $network,$vmScript) {
    $tokens=$null; $errors=$null
    $ast=[System.Management.Automation.Language.Parser]::ParseFile($file,[ref]$tokens,[ref]$errors)
    if ($errors.Count) { throw $errors[0] }
    # Import the real function declarations without calling the script entry points.
    foreach ($node in $ast.EndBlock.Statements) {
        if ($node -is [System.Management.Automation.Language.FunctionDefinitionAst]) {
            . ([scriptblock]::Create($node.Extent.Text))
        }
    }
}
function Expect-Rejection([scriptblock]$Body) {
    try { & $Body } catch { return }
    throw 'Expected a rejection'
}
Assert-Inputs
Expect-Rejection { $VMAddress='10.77.0.255'; Assert-Inputs }
Expect-Rejection { $VMAddress=$HostAddress; Assert-Inputs }
Expect-Rejection { $VMAddress='10.78.0.2'; Assert-Inputs }
function Get-NetNat { [CmdletBinding()]param() return $script:nats }
$script:nats=@()
if (@(Get-OverlappingNat).Count -ne 0) { throw 'Empty NAT result' }
$script:nats=@([pscustomobject]@{InternalIPInterfaceAddressPrefix='10.77.0.0/16'})
if (@(Get-OverlappingNat).Count -ne 1) { throw 'Supernet NAT missed' }
$rules = foreach ($d in 'Inbound','Outbound') {
    [pscustomobject]@{Direction=$d;Action='Deny';Weight=1;RemoteIPAddress='Any';LocalIPAddress='Any';RemotePort='Any';LocalPort='Any';Protocol='Any'}
    [pscustomobject]@{Direction=$d;Action='Allow';Weight=100;RemoteIPAddress=$HostAddress;LocalIPAddress=$VMAddress;RemotePort=7890;LocalPort='Any';Protocol=6}
}
Assert-ProxyAcl $rules
$rules[1].RemotePort=7891
Expect-Rejection { Assert-ProxyAcl $rules }
$rules[1].RemotePort=7890
$rules[0].RemoteIPAddress='10.0.0.0/8'
Expect-Rejection { Assert-ProxyAcl $rules }
Write-Output 'PASS VM subnet, empty NAT, overlap and ACL fixtures'
$work = Join-Path ([IO.Path]::GetTempPath()) ('st-vm-ci-'+[guid]::NewGuid().ToString('N'))
New-Item $work -ItemType Directory | Out-Null
try {
    $xml = New-AnswerXml -Choice ([pscustomobject]@{Language='en-US';Index=2}) -Password (New-RandomPassword)
    if ($xml.Contains('@@') -or ([xml]$xml).SelectSingleNode("//*[local-name()='LogonCount']").InnerText -ne '1') { throw 'Invalid answer file' }
    foreach ($agent in $true,$false) {
        $scriptText=New-FirstLogonScript -Network $agent
        if ($scriptText.Contains('@@')) { throw 'Unresolved placeholder' }
        [void][scriptblock]::Create($scriptText)
    }
    Write-Output 'PASS VM unattended XML and both generated guest scripts'
    $iso=Join-Path $work 'answer.iso'
    if ($null -ne [type]::GetTypeFromProgID('IMAPI2FS.MsftFileSystemImage')) {
        New-AnswerIso $iso $xml $scriptText
        if ((Get-Item $iso).Length -lt 32768) { throw 'Bad ISO size' }
        $bytes=[IO.File]::ReadAllBytes($iso)
        if (![Text.Encoding]::ASCII.GetString($bytes).Contains('BEA01')) { throw 'Missing UDF descriptor' }
        Write-Output 'PASS IMAPI2 generated a real UDF answer ISO'
    } else { Write-Output 'SKIP IMAPI2 not installed' }
    $vhd=Join-Path $work 'fixture.vhdx'
    $dp=Join-Path $work 'disk.txt'
    ('create vdisk file="'+$vhd+'" maximum=512 type=expandable') | Set-Content -LiteralPath $dp -Encoding Ascii
    & "$env:SystemRoot\System32\diskpart.exe" /s $dp
    if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $vhd)) { throw 'Virtual disk creation failed' }
    $stream=[IO.File]::OpenRead($vhd)
    try { $header=New-Object byte[] 8; [void]$stream.Read($header,0,8)
        if ([Text.Encoding]::ASCII.GetString($header) -cne 'vhdxfile') { throw 'Bad VHDX signature' }
    } finally { $stream.Dispose() }
    Write-Output 'PASS real dynamic VHDX created and header verified'
    $svc=Get-Service vmms -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -eq 'Running' -and (Get-Command New-VM -ErrorAction SilentlyContinue) -and (Test-Path $iso)) {
        $name='STLab'+[guid]::NewGuid().ToString('N')
        try {
            & $PSHOME\powershell.exe -NoProfile -File $vmScript -Action Create -Role Lab -Name $name -IsoPath $iso -MemoryGB 2 -DiskGB 32 -Force
            if ($LASTEXITCODE) { throw 'Hyper-V creation failed' }
            $guest=Get-VM -Name $name
            if ($guest.State -ne 'Running' -or $guest.Generation -ne 2 -or (Get-VMNetworkAdapter -VM $guest).SwitchName) { throw 'Bad VM configuration' }
            Write-Output 'PASS Hyper-V Lab VM created, started and disconnected. No OS install.'
        } finally {
            $guest=Get-VM -Name $name -ErrorAction SilentlyContinue
            if ($guest -and $guest.Notes -eq 'SecureTunnel AgentVM v1') {
                & $PSHOME\powershell.exe -NoProfile -File $vmScript -Action Remove -Name $name -DeleteDisk -Force
                if ($LASTEXITCODE) { throw 'Hyper-V cleanup failed' }
            }
        }
    } else { Write-Output 'SKIP live Hyper-V creation (requires running vmms, cmdlets and ISO)' }
} finally { Remove-Item -LiteralPath $work -Recurse -Force }
