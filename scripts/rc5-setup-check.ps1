# Disposable CI only, scoped to the new VM and the installer in this job.
if($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:GITHUB_ACTIONS -ne 'true' -or
   $agent -notmatch '^GuardLab[a-f0-9]{8}$' -or (Get-VM -Name $agent -ErrorAction SilentlyContinue)){
    throw 'Expected a fresh lab'
}
function Port-Snapshot {
    $v=Get-VM -Name $agent
    if($v.Notes -ne 'SecureTunnel AgentVM v1' -or $v.State -ne 'Running'){throw 'Wrong guest'}
    $nic=@(Get-VMNetworkAdapter -VM $v)
    if($nic.Count -ne 1 -or $nic[0].SwitchName -ne 'AgentLAN'){throw 'Unexpected network'}
    if($nic[0].MacAddressSpoofing -ne 'Off' -or $nic[0].DhcpGuard -ne 'On' -or $nic[0].RouterGuard -ne 'On'){throw 'Missing host guards'}
    $acl=@(Get-VMNetworkAdapterExtendedAcl -VMName $agent)
    if($acl.Count -ne 4){throw 'Unexpected ACL count'}
    $null=& $windowsPS -NoProfile -File $netScript -Action Verify -VMName $agent -SwitchName AgentLAN
    if($LASTEXITCODE){throw 'Installed verifier rejected policy'}
    $acl|Sort-Object Direction,Weight|Select-Object Direction,Weight,Protocol,Action,LocalIPAddress,RemoteIPAddress,LocalPort,RemotePort|ConvertTo-Json -Compress
}
$baseArgs=@('-NoProfile','-File',('"'+$vmScript+'"'),'-Name',$agent,'-Role','Agent','-Force')
$createArgs=$baseArgs+@('-Action','Create','-IsoPath',('"'+$iso+'"'),'-MemoryGB','4','-DiskGB','64','-CpuCount','2','-SwitchName','AgentLAN')
if($env:ST_LAB_MODE -eq 'manual'){
    $manual=Start-Process $windowsPS -ArgumentList $createArgs -Wait -PassThru
    if($manual.ExitCode){throw 'Manual VM creation failed'}
    $null=Port-Snapshot
    $dvd=@(Get-VMDvdDrive -VMName $agent)
    if($dvd.Count -ne 1 -or $dvd[0].Path -ne $iso){throw 'Unexpected media'}
    Write-Output 'PASS manual VM creation, selected ISO mounted alone and single isolated NIC enforced before Windows setup'
    return
}
$log=Join-Path $work 'private.log'
$err=Join-Path $work 'private.err'
$installer=Start-Process $windowsPS -ArgumentList ($createArgs+@('-Unattended','-ImageIndex',[string]$index)) -PassThru -RedirectStandardOutput $log -RedirectStandardError $err
$deadline=(Get-Date).AddMinutes(6)
do{
    if($installer.HasExited){throw 'Installer ended before interruption'}
    Start-Sleep 5
    $active=Get-VM -Name $agent -ErrorAction SilentlyContinue
}while((!$active -or $active.State -ne 'Running' -or $active.Uptime.TotalSeconds -lt 55) -and (Get-Date) -lt $deadline)
if(!$active -or $active.Uptime.TotalSeconds -lt 55){throw 'No initial running VM'}
$folder=Join-Path (Get-VMHost).VirtualMachinePath $agent
$pending=Join-Path $folder ("pending-"+$active.Id+".dpapi")
$answer=Join-Path $folder "$agent-answer.iso"
if(!(Test-Path $answer) -or !(Test-Path $pending)){throw 'Missing protected setup state'}
$initial=Port-Snapshot
if($installer.HasExited -or $installer.Path -ne $windowsPS){throw 'Unexpected installer owner'}
$installer.Kill()
if(!$installer.WaitForExit(15000)){throw 'Owner has not exited'}
if((Port-Snapshot) -ne $initial){throw 'Policy changed on interruption'}
Write-Output 'PASS interrupted only the owning setup process with live VM, ACL retained'
$bad=Start-Process $windowsPS -ArgumentList ($baseArgs+@('-Action','Resume','-SwitchName','WrongLab')) -Wait -PassThru -RedirectStandardOutput $log -RedirectStandardError $err
if(!$bad.ExitCode -or (Port-Snapshot) -ne $initial -or !(Test-Path $pending)){throw 'Unexpected recovery on mismatched switch'}
Write-Output 'PASS mismatched switch refused without changing VM policy'
$recovery=Start-Process $windowsPS -ArgumentList ($baseArgs+@('-Action','Resume','-SwitchName','AgentLAN','-InstallTimeoutMinutes','42')) -Wait -PassThru -RedirectStandardOutput $log -RedirectStandardError $err
if($recovery.ExitCode){
    Get-Content $log | Where-Object {$_ -match '^ERROR: (Isolation verification failed|Pending setup media changed|Not a managed Agent VM|The VM was powered off)'} | Write-Host
    throw "Recovery exit code $($recovery.ExitCode)"
}
if((Port-Snapshot) -ne $initial -or (Get-VM $agent).Id -ne $active.Id){throw 'Isolation or VM identity changed during recovery'}
if((Test-Path $pending) -or (Test-Path $answer) -or @(Get-VMDvdDrive -VMName $agent).Count){throw 'Temporary media left behind'}
if(!(Get-VMSnapshot -VMName $agent)){throw 'Missing clean checkpoint'}
Write-Output 'PASS Resume preserved VM identity and ACL, removed answer ISO and pending credentials, created checkpoint'
