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

# Independent test-only observer in the disposable, disconnected Windows 11 Lab.
# The one-time autologon uses ONLY the lab's generated account and no user credentials.
$observer=@'
$ErrorActionPreference='Stop'
$dst='C:\STFeature\interactive.json'
$result=[ordered]@{session=[Diagnostics.Process]::GetCurrentProcess().SessionId;desktop=$false;runOnceConsumed=$false;resumeProcess=$false;resumeWindow=$false;consentSeen=$false;normalWindow=$false;normalClosed=$false;error=$null}
try{
    $winlogon='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    Set-ItemProperty $winlogon -Name AutoAdminLogon -Value '0'
    Remove-ItemProperty $winlogon -Name DefaultPassword -ErrorAction SilentlyContinue
    $app=Join-Path $env:ProgramFiles 'SecureTunnel Development\SecureTunnel.Desktop.exe'
    $result.desktop=($result.session -gt 0 -and @(Get-Process explorer -ErrorAction SilentlyContinue|Where-Object SessionId -eq $result.session).Count -gt 0)
    $deadline=(Get-Date).AddSeconds(130)
    while((Get-Date) -lt $deadline){
        $result.desktop=$result.desktop -or ($result.session -gt 0 -and @(Get-Process explorer -ErrorAction SilentlyContinue|Where-Object SessionId -eq $result.session).Count -gt 0)
        $result.runOnceConsumed=-not [bool](Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce' -ErrorAction SilentlyContinue).SecureTunnelResume
        $result.consentSeen=$result.consentSeen -or (@(Get-Process consent -ErrorAction SilentlyContinue|Where-Object SessionId -eq $result.session).Count -gt 0)
        $c=@(Get-CimInstance Win32_Process -Filter "Name='SecureTunnel.Desktop.exe'"|Where-Object {$_.SessionId -eq $result.session -and $_.ExecutablePath -eq $app -and $_.CommandLine -match '(?i)--resume-vm(?:\s|$)'})
        if($c.Count){
            $result.resumeProcess=$true
            $p=Get-Process -Id $c[0].ProcessId -ErrorAction SilentlyContinue
            if($p){$p.Refresh();if($p.MainWindowHandle.ToInt64() -ne 0 -and $p.MainWindowTitle -like 'SecureTunnel*' -and $p.Responding){$result.resumeWindow=$true;break}}
        }
        Start-Sleep 2
    }
    # If the resume window actually appeared, close it before the ordinary launch.
    if($result.resumeWindow -and $p){
        if($p.CloseMainWindow()){$null=$p.WaitForExit(15000)}
        if(!$p.HasExited){Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue}
    }
    # Never attempt to approve a UAC prompt or dismiss it from automation.
    # This ordinary launch is an elevated interactive observer test, not a UAC test.
    if($result.desktop -and -not $result.consentSeen -and -not @(Get-Process 'SecureTunnel.Desktop' -ErrorAction SilentlyContinue|Where-Object SessionId -eq $result.session).Count){
        $p=Start-Process $app -WorkingDirectory (Split-Path $app) -PassThru
        try{
            for($i=0;$i -lt 60;$i++){
                Start-Sleep 1;$p.Refresh()
                if($p.HasExited){break}
                if($p.MainWindowHandle.ToInt64() -ne 0 -and $p.MainWindowTitle -like 'SecureTunnel*' -and $p.Responding){$result.normalWindow=$true;break}
            }
            if($result.normalWindow -and $p.CloseMainWindow()){$result.normalClosed=$p.WaitForExit(15000) -and $p.ExitCode -eq 0}
        }finally{if(!$p.HasExited){Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue}}
    }
}catch{$result.error=$_.Exception.GetType().Name}
finally{
    $result|ConvertTo-Json -Compress|Set-Content -LiteralPath ($dst+'.tmp') -Encoding UTF8
    Move-Item -LiteralPath ($dst+'.tmp') -Destination $dst -Force
}
'@
Invoke-Command -Session $session -ArgumentList $cred,$observer -ScriptBlock {
    param([pscredential]$account,[string]$body)
    $ErrorActionPreference='Stop'
    if((Get-CimInstance Win32_OperatingSystem).Caption -notmatch 'Windows 11' -or
       (Get-CimInstance Win32_ComputerSystem).Model -ne 'Virtual Machine' -or
       @(Get-NetAdapter|Where-Object Status -eq 'Up').Count){throw 'Expected offline disposable Windows 11 VM'}
    $file='C:\STFeature\ObserveInteractive.ps1'
    Set-Content -LiteralPath $file -Value $body -Encoding UTF8
    $user="$env:COMPUTERNAME\agent"
    $principal=New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest
    $trigger=New-ScheduledTaskTrigger -AtLogOn -User $user
    $action=New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument '-NoProfile -ExecutionPolicy Bypass -File C:\STFeature\ObserveInteractive.ps1'
    $settings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 6) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName 'STDotObserveInteractive' -Action $action -Trigger $trigger -Principal $principal -Settings $settings|Out-Null
    $winlogon='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    Set-ItemProperty $winlogon -Name DefaultUserName -Value 'agent'
    Set-ItemProperty $winlogon -Name DefaultDomainName -Value $env:COMPUTERNAME
    Set-ItemProperty $winlogon -Name DefaultPassword -Value ($account.GetNetworkCredential().Password)
    Set-ItemProperty $winlogon -Name AutoAdminLogon -Value '1'
    New-ItemProperty $winlogon -Name AutoLogonCount -PropertyType DWord -Value 1 -Force|Out-Null
    Write-Output 'PASS registered independent interactive observer and one-time lab-only sign-in'
}
try{
    Reboot-HostLab
    Invoke-Command -Session $session -ScriptBlock {
        $ErrorActionPreference='Stop'
        (Get-Service vmms).WaitForStatus('Running',[TimeSpan]::FromMinutes(3))
        (Get-Service SecureTunnelWindows).WaitForStatus('Running',[TimeSpan]::FromMinutes(2))
        if((Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All).State -ne 'Enabled'){throw 'Hyper-V did not commit on reboot'}
        $probe=New-VM -Name 'STPreflight' -Generation 2 -NoVHD -MemoryStartupBytes 2GB
        try{Start-VM -VM $probe;if((Get-VM -Id $probe.Id).State -ne 'Running'){throw 'Nested VM did not run'}}
        finally{if((Get-VM -Id $probe.Id).State -ne 'Off'){Stop-VM -VM $probe -TurnOff -Force};Remove-VM -VM $probe -Force}
        Write-Output 'PASS Windows 11 rebooted, original service and inner Hyper-V VM running'
        $deadline=(Get-Date).AddMinutes(5)
        while(!(Test-Path 'C:\STFeature\interactive.json') -and (Get-Date) -lt $deadline){Start-Sleep 5}
        if(!(Test-Path 'C:\STFeature\interactive.json')){
            Write-Output 'BLOCKED no result from interactive logon observer'
            return
        }
        $r=Get-Content 'C:\STFeature\interactive.json' -Raw|ConvertFrom-Json
        Write-Output ('EVIDENCE interactive: '+($r|ConvertTo-Json -Compress))
        if($r.desktop -and $r.session -gt 0){Write-Output 'PASS real interactive Windows 11 desktop session observed'}else{Write-Output 'BLOCKED interactive session not confirmed'}
        if($r.desktop -and $r.resumeProcess -and $r.resumeWindow -and $r.runOnceConsumed){
            Write-Output 'PASS actual RunOnce resumed original installed WPF window after reboot and logon'
        }elseif($r.consentSeen){
            Write-Output 'BLOCKED interactive consent prompt was observed; no approval automated'
        }else{Write-Output 'BLOCKED actual automatic resume window not confirmed'}
        if($r.normalWindow -and $r.normalClosed){Write-Output 'PASS normal installed WPF window open and close on Windows 11 interactive desktop'}
        else{Write-Output 'BLOCKED ordinary window open-close not confirmed'}
        Write-Output 'BLOCKED human UAC approval path and physical sleep/network hardware not exercised'
    }
}finally{
    if($session){
        Invoke-Command -Session $session -ScriptBlock {
            $w='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
            Set-ItemProperty $w -Name AutoAdminLogon -Value '0' -ErrorAction SilentlyContinue
            Remove-ItemProperty $w -Name DefaultPassword -ErrorAction SilentlyContinue
            Remove-ItemProperty $w -Name AutoLogonCount -ErrorAction SilentlyContinue
            Unregister-ScheduledTask -TaskName 'STDotObserveInteractive' -Confirm:$false -ErrorAction SilentlyContinue
        } -ErrorAction SilentlyContinue
    }
}
