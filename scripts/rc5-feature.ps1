# Dot-sourced by powerlab.ps1 after a clean boot with virtualization extensions.
# All actions are limited to the offline Windows 11 evaluation VM.
if($role -ne 'Lab' -or $id -ne (Get-VM -Name $agent).Id -or
   (Get-VMNetworkAdapter -VMName $agent).SwitchName){throw 'Expected isolated feature lab'}
$localSetup='C:\STFeature\Setup.exe'
Invoke-Command -Session $session -ScriptBlock {
    $ErrorActionPreference='Stop'
    if((Get-CimInstance Win32_OperatingSystem).Caption -notmatch 'Windows 11' -or
       (Get-CimInstance Win32_ComputerSystem).Model -ne 'Virtual Machine'){throw 'Not a Windows 11 Lab VM'}
    if((Get-Service vmms -ErrorAction SilentlyContinue) -or
       (Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All).State -ne 'Disabled'){
        throw 'BLOCKED expected disabled Hyper-V feature'
    }
    if((Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce' -ErrorAction SilentlyContinue).SecureTunnelResume){
        throw 'Unexpected previous startup value'
    }
    New-Item 'C:\STFeature' -ItemType Directory|Out-Null
    Write-Output 'PASS Windows 11 started without Hyper-V or a previous resume entry'
}
Copy-Item -LiteralPath $setup -Destination $localSetup -ToSession $session
Copy-Item -Path "$harness\GuestWindow.*" -Destination 'C:\STFeature' -ToSession $session
Invoke-Command -Session $session -ArgumentList $localSetup,$expected -ScriptBlock {
    param($path,$sha)
    $ErrorActionPreference='Stop'
    if((Get-FileHash $path).Hash -ne $sha){throw 'Unexpected nested installer digest'}
    $p=Start-Process $path -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/SP-','/TASKS=native,hyperv','/EnableHyperV=1') -Wait -PassThru
    if($p.ExitCode){throw "Installer failed $($p.ExitCode)"}
    $exe=Join-Path $env:ProgramFiles 'SecureTunnel Development\SecureTunnel.Desktop.exe'
    $v=Get-ItemPropertyValue 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce' -Name SecureTunnelResume
    if(!(Test-Path $exe) -or $v -cne ('"'+$exe+'" --resume-vm')){throw 'Wrong RunOnce command'}
    $status=(Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All).State
    if($status -notin 'Enabled','EnablePending'){throw "Unexpected feature status $status"}
    Write-Output 'PASS pinned EXE requested Hyper-V and registered exact per-user resume command'
}
Reboot-HostLab
Invoke-Command -Session $session -ArgumentList $env:RUNNER_ENVIRONMENT -ScriptBlock {
    param($runner)
    $ErrorActionPreference='Stop'
    (Get-Service vmms).WaitForStatus('Running',[TimeSpan]::FromMinutes(3))
    (Get-Service SecureTunnelWindows).WaitForStatus('Running',[TimeSpan]::FromMinutes(2))
    if((Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All).State -ne 'Enabled'){
        throw 'Hyper-V did not commit on reboot'
    }
    $probe=New-VM -Name 'STPreflight' -Generation 2 -NoVHD -MemoryStartupBytes 2GB
    try {
        Start-VM -VM $probe
        if((Get-VM -Id $probe.Id).State -ne 'Running'){throw 'Nested VM did not run'}
    } finally {
        if((Get-VM -Id $probe.Id).State -ne 'Off'){Stop-VM -VM $probe -TurnOff -Force}
        Remove-VM -VM $probe -Force
    }
    Write-Output 'PASS rebooted Windows 11 starts an inner Hyper-V VM and the SecureTunnel service'
    $appRoot=Join-Path $env:ProgramFiles 'SecureTunnel Development'
    # No interactive sign-in on PowerShell Direct. Exercise the validated command explicitly.
    $env:RUNNER_ENVIRONMENT=$runner
    Copy-Item 'C:\STFeature\GuestWindow.*' -Destination $appRoot
    & (Join-Path $appRoot 'GuestWindow.exe') --resume-vm x y Feature
    if($LASTEXITCODE){throw 'Resume controls did not verify'}
    function Test-DesktopWindow([string]$mode) {
        $info=[Diagnostics.ProcessStartInfo]::new()
        $info.FileName=Join-Path $appRoot 'SecureTunnel.Desktop.exe'
        $info.WorkingDirectory=$appRoot
        $info.UseShellExecute=$false
        if($mode -eq 'Resume'){$info.Arguments='--resume-vm'}
        $p=[Diagnostics.Process]::Start($info)
        try {
            for($i=0;$i -lt 70;$i++){
                Start-Sleep -Milliseconds 500
                $p.Refresh()
                if($p.HasExited){throw "Desktop exited early in $mode"}
                $handle=$p.MainWindowHandle.ToInt64() -ne 0
                $title=$p.MainWindowTitle -like 'SecureTunnel*'
                if($handle -and $title -and $p.Responding){break}
            }
            $idle=$p.WaitForInputIdle(10000)
            Write-Host "EVIDENCE desktop $mode handle=$handle title=$title responding=$($p.Responding) inputIdle=$idle"
            if(!$idle){throw "No UI message pump in $mode"}
            if(!$handle){return $false}
            if(!$title -or !$p.Responding){throw "Unresponsive window in $mode"}
            if(!$p.CloseMainWindow()){throw "No close request in $mode"}
            if(!$p.WaitForExit(15000)){throw "Timeout closing $mode"}
            if($p.ExitCode){throw "Exit failure in $mode"}
            return $true
        }finally{if(!$p.HasExited){$p.Kill()};$p.Dispose()}
    }
    $normal=Test-DesktopWindow Normal
    $resume=Test-DesktopWindow Resume
    if($resume){
        Write-Output 'PASS installed desktop resume command opened and closed normally after reboot'
    }elseif($normal){
        throw 'Normal desktop opened but resume had no window'
    }else{
        Write-Output 'BLOCKED desktop handles inaccessible for both normal and resume under PowerShell Direct'
    }
    Write-Output 'BLOCKED interactive RunOnce invocation and UAC prompt under PowerShell Direct'
}
# Outside PowerShell Direct the runner has its own usable desktop.
$p=Start-Process (Join-Path $root 'SecureTunnel.Desktop.exe') -ArgumentList '--resume-vm' -PassThru
try {
    for($i=0;$i -lt 100;$i++){
        Start-Sleep -Milliseconds 500
        $p.Refresh()
        if($p.HasExited){throw 'Desktop exited during resume'}
        $opened=$p.MainWindowHandle.ToInt64() -ne 0 -and $p.MainWindowTitle -like 'SecureTunnel*' -and $p.Responding
        if($opened){break}
    }
    if(!$opened -or !$p.CloseMainWindow() -or !$p.WaitForExit(15000) -or $p.ExitCode){throw 'Host desktop resume failed'}
    Write-Output 'PASS installed desktop resume command opened and closed normally on the Windows Server runner'
}finally{if(!$p.HasExited){$p.Kill()};$p.Dispose()}
