$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$external=$env:DOT_RC2_REAL_PROFILE
Remove-Item Env:DOT_RC2_REAL_PROFILE -ErrorAction SilentlyContinue
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Disposable hosted runner required' }
# Start with the actual installer and shipped unattended VM creation script.
$direct=$true
$role=if($direct){'Lab'}else{'Agent'}
$tag=[guid]::NewGuid().ToString('N').Substring(0,8)
$agent="GuardLab$tag"; $agentSwitch='AgentLAN'
$root=Join-Path $env:ProgramFiles 'SecureTunnel Development'
$work=Join-Path $env:RUNNER_TEMP "guard-work-$tag"
New-Item -ItemType Directory -Path $work|Out-Null
$setup=(Resolve-Path .\dot-setup\SecureTunnel-Windows-x64-DEVELOPMENT-Setup.exe).Path
$expected=(Get-Content ($setup+'.sha256') -Raw).Trim()
if ((Get-FileHash $setup -Algorithm SHA256).Hash -ne $expected) { throw 'Original build checksum mismatch' }
$windowsPS="$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$vmScript=Join-Path $root 'tools\vm-isolation\New-AgentVM.ps1'
$netScript=Join-Path $root 'tools\vm-isolation\Manage-AgentNetwork.ps1'
$iso=Join-Path $work 'win11-ltsc-eval.iso'
$proxy=$null;$session=$null;$guestPassword=$null
$originalVmPath=(Get-VMHost).VirtualMachinePath
$changedVmPath=$false
$block="GuardLabBlock$tag"
function Open-Guest {
    $limit=(Get-Date).AddMinutes(14)
    do{
        try{
            $script:session=New-PSSession -VMName $agent -Credential $cred -ErrorAction Stop
            return
         } catch {
           $v=Get-VM -Name $agent
           Write-Host ("DIAGNOSTIC host state={0} heartbeat={1} uptime={2} error={3}" -f $v.State,$v.Heartbeat,$v.Uptime,$_.Exception.GetType().Name)
           if($v.State -eq 'Off'){throw 'Lab stopped during nested hypervisor boot'}
           Start-Sleep -Seconds 15
        }
    }while((Get-Date) -lt $limit)
    throw 'PowerShell Direct guest session unavailable'
}
try {

    if ((Get-Service vmms -ErrorAction SilentlyContinue).Status -ne 'Running'){throw 'Hyper-V unavailable'}
    if (!(Get-Command New-PSSession).Parameters.ContainsKey('VMName')){throw 'PowerShell Direct unavailable'}
    if ((Test-Path $root) -or (Get-Service SecureTunnelWindows -ErrorAction SilentlyContinue)){throw 'Existing installation'}
    $sys=Get-CimInstance Win32_ComputerSystem
    $avail=@(Get-PSDrive -PSProvider FileSystem|Where-Object {$_.Free -ge 64GB}|Sort-Object Free -Descending)
    Write-Output ("Host capacity: RAM={0:N1}GB, volumes with at least 64GB free={1}" -f ($sys.TotalPhysicalMemory/1GB),$avail.Count)
    if($sys.TotalPhysicalMemory -lt 6GB -or !$avail.Count){throw 'Hosted runner cannot meet Windows 11 guest resource requirements'}
    $p=Start-Process $setup -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/SP-','/TASKS=native') -Wait -PassThru
    if($p.ExitCode -ne 0){throw 'Original preview installer failed'}

    $harness=Join-Path $work 'harness'
    & dotnet publish scripts/guest-window -c Release -r win-x64 --self-contained true "-p:Installed=$root" -o $harness
    if($LASTEXITCODE){throw 'Harness build error'}
    Copy-Item "$harness\GuestWindow.*" $root
    $credRoot=Join-Path $env:LOCALAPPDATA 'SecureTunnelWindows'
    function Snapshot {
        $routes=@(Get-NetRoute -ErrorAction SilentlyContinue -DestinationPrefix '0.0.0.0/0','::/0'|Sort-Object InterfaceIndex|ForEach-Object{"$($_.InterfaceIndex) $($_.NextHop)"})
        $dns=@(Get-DnsClientServerAddress|Where-Object {$_.InterfaceAlias -notlike '*AgentLAN*' -and $_.ServerAddresses}|Sort-Object InterfaceIndex,AddressFamily|ForEach-Object{"$($_.InterfaceIndex) "+($_.ServerAddresses -join ',')})
        $result=@(& curl.exe --noproxy '*' -fs --max-time 10 https://1.1.1.1/cdn-cgi/trace)
        if($LASTEXITCODE -or !($result -match '^ip=')){throw 'No host baseline'}
        return ($routes+$dns+@($result -match '^ip=')) -join '|'
    }
    $base=Snapshot
    $pi=[Diagnostics.ProcessStartInfo]::new()
    $pi.FileName="$root\GuestWindow.exe";$pi.WorkingDirectory=$root;$pi.Arguments='test x y Smoke'
    $pi.UseShellExecute=$false;$pi.RedirectStandardInput=$true
    $smoke=[Diagnostics.Process]::Start($pi)
    $smoke.StandardInput.WriteLine('ss://aes-256-gcm:test-only@192.0.2.9:8443')
    $smoke.StandardInput.Close()
    if(!$smoke.WaitForExit(60000)){$smoke.Kill();throw 'WPF startup timeout'}
    if($smoke.ExitCode){throw 'WPF profile test failed'}
    Write-Output "Downloading official Windows $env:GUEST_RELEASE evaluation"
    & "$root\GuestWindow.exe" $iso x y Media
    if($LASTEXITCODE -or (Get-FileHash $iso).Hash -ne '67cec5865eaa037a72ddc633a717a10a2bed50778862267223ddb9c60ef5da68'){throw 'Windows 11 ISO failed verification'}
    $mounted=$false
    try {
        $null=Mount-DiskImage -ImagePath $iso -StorageType ISO
        $mounted=$true
        $drive=(Get-DiskImage -ImagePath $iso|Get-Volume).DriveLetter
        $sig=Get-AuthenticodeSignature "$($drive):\setup.exe"
        if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Microsoft'){throw 'Windows installer signature unverified'}
        $wim="$($drive):\sources\install.wim"
        if(!(Test-Path $wim)){$wim="$($drive):\sources\install.esd"}
        $images=@(Get-WindowsImage -ImagePath $wim)
        $image=$images|Where-Object{$_.ImageName -match 'Enterprise.*(LTSC|Evaluation)' -and $_.ImageName -notmatch '\bN\b'}|Select-Object -First 1
        if(!$image -and $images.Count -eq 1){$image=$images[0]}
        if(!$image){throw 'No appropriate evaluation edition found'}
        $index=$image.ImageIndex
        Write-Output ("PASS signed Microsoft installer and guest edition: {0}" -f $image.ImageName)
    }finally{if($mounted){Dismount-DiskImage -ImagePath $iso|Out-Null}}
    # Preserve the product check for enough free space; use another disposable runner drive only if necessary.
    $vmDrive=(Get-Item -LiteralPath $originalVmPath).PSDrive
    if($vmDrive.Free -lt 64GB){
        $use=Get-PSDrive -PSProvider FileSystem|Where-Object Free -ge 64GB|Sort-Object Free -Descending|Select-Object -First 1
        if(!$use){throw 'Not enough host disk capacity for original 64GB guest creation check'}
        $other=Join-Path $use.Root "DotHyperV-$tag";New-Item -ItemType Directory -Path $other|Out-Null
        Set-VMHost -VirtualMachinePath $other
        $changedVmPath=$true
    }
    Write-Output 'Starting ORIGINAL shipped automatic Windows guest installation (no prebuilt guest substituted)'
    $log=Join-Path $work 'vm-setup-private.log';$err=Join-Path $work 'vm-setup-private.err'
    $args=@('-NoProfile','-File',('"'+$vmScript+'"'),'-Action','Create','-Role',$role,'-Name',$agent,'-IsoPath',('"'+$iso+'"'),'-MemoryGB','9','-DiskGB','64','-CpuCount','4','-SwitchName',$agentSwitch,'-Unattended','-ImageIndex',[string]$index,'-InstallTimeoutMinutes','42','-Force')
    try{
        $vmrun=Start-Process $windowsPS -ArgumentList $args -Wait -PassThru -RedirectStandardOutput $log -RedirectStandardError $err
        $out=@(Get-Content -LiteralPath $log)
        $out|Where-Object{$_ -match 'Windows edition that will be installed:|Windows installs by itself|Waiting for the installation|is installed and running|The installation did not report completion|^ERROR:'}|ForEach-Object{Write-Host $_}
        if($vmrun.ExitCode -ne 0){throw "Shipped unattended install failed, exit=$($vmrun.ExitCode)"}
    }finally{
        $out=$null
        Remove-Item -LiteralPath $log,$err -Force -ErrorAction SilentlyContinue
    }

    $id=(Get-VM $agent).Id
    $cred=[pscredential]::new('agent',(ConvertTo-SecureString (Get-Content (Join-Path $credRoot "guest-$id.dpapi") -Raw).Trim()))
    Open-Guest
    $marker=Invoke-Command -Session $session -ScriptBlock {Get-Content -LiteralPath C:\Windows\Temp\securetunnel-ready.txt}
    if($marker -ne 'setup-v1'){throw 'Original guest automatic setup marker missing'}
    Write-Output 'PASS original unattended Windows installation, guest reached via PowerShell Direct and setup marker verified'

    $build=Invoke-Command -Session $session -ScriptBlock {[Environment]::OSVersion.Version.Build}
    Write-Output "Windows guest build $build"
    if($build -lt 22000){throw 'Unexpected guest version'}
    # All power transitions are confined to this job's disposable Lab VM.
    if($role -ne 'Lab' -or $id -ne (Get-VM -Name $agent).Id){throw 'Wrong Lab VM'}
    Remove-PSSession $session
    $session=$null
    Stop-VM -Name $agent -Confirm:$false
    Set-VMProcessor -VMName $agent -ExposeVirtualizationExtensions $true
    $diskPath=Join-Path $work "data-$tag.vhdx"
    $null=New-VHD -Path $diskPath -SizeBytes 96GB -Dynamic
    Add-VMHardDiskDrive -VMName $agent -Path $diskPath
    Start-VM -Name $agent
    Open-Guest
    function Reboot-HostLab{
        if((Get-VM -Name $agent).Id -ne $id){throw 'Wrong virtual host'}
        $old=Invoke-Command -Session $script:session -ScriptBlock {(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.Ticks}
        Invoke-Command -Session $script:session -ScriptBlock {shutdown.exe /r /t 5 /f}
        Remove-PSSession $script:session
        $script:session=$null
        Start-Sleep 65
        Open-Guest
        $new=Invoke-Command -Session $script:session -ScriptBlock {(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.Ticks}
        if(!$new -or $new -eq $old){throw 'Reboot not established'}
    }
    if($env:ST_LAB_MODE -eq 'feature'){
        . (Join-Path $PSScriptRoot 'rc5-feature.ps1')
        return
    }
    Invoke-Command -Session $session -ScriptBlock {
        $ErrorActionPreference='Stop'
        $os=Get-CimInstance Win32_OperatingSystem
        if($os.Caption -notmatch 'Windows 11' -or (Get-CimInstance Win32_ComputerSystem).Model -ne 'Virtual Machine'){throw 'Not a Windows 11 Lab VM'}
        Write-Output ("Nested lab host "+$os.Caption+" "+$os.BuildNumber)
        powercfg /a
        Write-Output ("DIAGNOSTIC VMX and SLAT capabilities "+((Get-CimInstance Win32_Processor|Select-Object VMMonitorModeExtensions,VirtualizationFirmwareEnabled,SecondLevelAddressTranslationExtensions|ConvertTo-Json -Compress)))
        $data=@(Get-Disk|Where-Object {$_.PartitionStyle -eq 'RAW' -and !$_.IsBoot -and !$_.IsSystem -and $_.Size -eq 96GB})
        if($data.Count -ne 1){throw 'Scratch volume not found'}
        $data[0]|Initialize-Disk -PartitionStyle GPT -PassThru|New-Partition -UseMaximumSize -AssignDriveLetter|Format-Volume -FileSystem NTFS -NewFileSystemLabel 'STLabData' -Confirm:$false|Out-Null
        $null=Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V -All -NoRestart
        Write-Output 'PASS Windows 11 host feature enabled'
    }
    # Retry uses a real interactive desktop rather than the PowerShell Direct
    # noninteractive session for the WPF network controls. Lab remains disconnected.
    if($role -ne 'Lab' -or (Get-VMNetworkAdapter -VMName $agent).SwitchName){throw 'Expected isolated disposable lab before sign-in'}
    Invoke-Command -Session $session -ArgumentList $cred -ScriptBlock {
        param([pscredential]$account)
        $ErrorActionPreference='Stop'
        $w='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
        Set-ItemProperty $w -Name DefaultUserName -Value 'agent'
        Set-ItemProperty $w -Name DefaultDomainName -Value $env:COMPUTERNAME
        Set-ItemProperty $w -Name DefaultPassword -Value ($account.GetNetworkCredential().Password)
        Set-ItemProperty $w -Name AutoAdminLogon -Value '1'
        New-ItemProperty $w -Name AutoLogonCount -PropertyType DWord -Value 1 -Force|Out-Null
    }
    Reboot-HostLab
    Invoke-Command -Session $session -ScriptBlock {
        $ErrorActionPreference='Stop'
        $logged=$false
        $until=(Get-Date).AddMinutes(3)
        try{
            do{
                $logged=@(Get-Process explorer -ErrorAction SilentlyContinue|Where-Object SessionId -gt 0).Count -gt 0
                if(!$logged){Start-Sleep 3}
            }until($logged -or (Get-Date) -gt $until)
        }finally{
            $w='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
            Set-ItemProperty $w -Name AutoAdminLogon -Value '0'
            Remove-ItemProperty $w -Name DefaultPassword -ErrorAction SilentlyContinue
            Remove-ItemProperty $w -Name AutoLogonCount -ErrorAction SilentlyContinue
        }
        if(!$logged){throw 'BLOCKED no interactive Windows 11 session after sign-in'}
        Write-Output 'PASS Windows 11 interactive desktop established; temporary sign-in password removed before networking'
    }
    Invoke-Command -Session $session -ScriptBlock {
        $ErrorActionPreference='Stop'
        $v=Get-Volume -FileSystemLabel STLabData
        $storage=$v.DriveLetter+':\HyperV'
        New-Item $storage -ItemType Directory -Force|Out-Null
        (Get-Service vmms).WaitForStatus('Running',[TimeSpan]::FromMinutes(2))
        Set-VMHost -VirtualMachinePath $storage
        $probe=New-VM -Name 'STPreflight' -Generation 2 -NoVHD -MemoryStartupBytes 2GB
        try{
            Start-VM -VM $probe
            Write-Output 'PASS Windows 11 host starts an inner Hyper-V VM'
        }finally{
            if((Get-VM -Id $probe.Id).State -ne 'Off'){Stop-VM -VM $probe -TurnOff -Force}
            Remove-VM -VM $probe -Force
        }
    }
    # This job has its own Lab VM, never the isolated Agent VM. WinNAT
    # supplies ordinary IP routing, with no VPN endpoint rewriting.
    if($role -ne 'Lab' -or (Get-VMNetworkAdapter -VMName $agent).SwitchName){throw 'Expected disconnected Lab VM'}
    $natName="STLab$tag"
    if(Get-NetNat -ErrorAction Stop){throw 'Nonempty NAT configuration'}
    $sw=New-VMSwitch -SwitchType Internal -Name $natName
    $labIndex=(Get-NetAdapter -Name "vEthernet ($natName)").ifIndex
    $null=New-NetIPAddress -InterfaceIndex $labIndex -IPAddress 10.243.18.1 -PrefixLength 24
    $ownedNat=New-NetNat -Name $natName -InternalIPInterfaceAddressPrefix '10.243.18.0/24'
    Connect-VMNetworkAdapter -VMName $agent -SwitchName $natName
    Start-Sleep 5
    Invoke-Command -Session $session -ScriptBlock {
        $ErrorActionPreference='Stop'
        $nic=@(Get-NetAdapter|Where-Object Status -eq Up)
        if($nic.Count -ne 1){throw 'Expected one active lab NIC'}
        $null=New-NetIPAddress -InterfaceIndex $nic[0].ifIndex -IPAddress 10.243.18.2 -PrefixLength 24 -DefaultGateway 10.243.18.1
        Set-DnsClientServerAddress -InterfaceIndex $nic[0].ifIndex -ServerAddresses ('1.1.1.1','8.8.8.8','168.63.129.16')
        Start-Sleep 6
        if(Get-NetTCPConnection -LocalPort 18992 -State Listen -ErrorAction SilentlyContinue){throw 'Unexpected listener'}
    }
    $labDir='C:\STPower'
    Invoke-Command -Session $session -ScriptBlock {
        $ErrorActionPreference='Stop'
        New-Item -ItemType Directory -Path C:\STPower\dot-setup,C:\STPower\harness -Force|Out-Null
    }
    Copy-Item -Path '.\dot-setup\*' -Destination "$labDir\dot-setup" -ToSession $session
    Copy-Item -Path "$harness\GuestWindow.*" -Destination "$labDir\harness" -ToSession $session
    Copy-Item -Path .\scripts\start-fixture.ps1,.\scripts\inner-reboot.ps1,.\scripts\measure-vless.ps1,.\scripts\rc5-nic.ps1,.\scripts\watch-uplink.ps1 -Destination $labDir -ToSession $session
    Copy-Item -Path .\cmd\stprofiles\trace-roots.pem -Destination "$labDir\roots.pem" -ToSession $session
    # The independent peer lives on the outer hypervisor. It accepts only the
    # lab's Win11 address over this private switch, with fixed test targets.
    if($env:ST_LAB_MODE -eq 'independent'){
        $engine=Join-Path $root 'sing-box.exe'
        [Console]::InputEncoding=[Text.UTF8Encoding]::new($false)
        $pair=& $engine generate reality-keypair
        $priv=($pair -match 'PrivateKey:') -replace '^.*PrivateKey:\s*',''
        $pub=($pair -match 'PublicKey:') -replace '^.*PublicKey:\s*',''
        $priv=("$priv").Trim();$pub=("$pub").Trim()
        $uuid=[guid]::NewGuid().ToString()
        if($priv.Length -ne 43 -or $pub.Length -ne 43){throw 'Ephemeral keys unavailable'}
        $dns='1.1.1.1'
        $public=[bool](Resolve-DnsName example.com. -Type A -DnsOnly -QuickTimeout -TcpOnly -Server $dns -ErrorAction SilentlyContinue|Where-Object IPAddress)
        if(!$public){
            $dns='168.63.129.16'
            if(!(Resolve-DnsName example.com. -Type A -DnsOnly -QuickTimeout -TcpOnly -Server $dns -ErrorAction SilentlyContinue|Where-Object IPAddress)){throw 'BLOCKED no independent DNS control'}
            Write-Output 'BLOCKED public TCP DNS control failed, lab peer uses platform DNS'
        }else{Write-Output 'PASS public TCP DNS positive control on separate server'}
        $cfg=@{
            log=@{disabled=$true}
            inbounds=@(@{type='vless';tag='vl';listen='10.243.18.1';listen_port=18992;users=@(@{uuid=$uuid});tls=@{enabled=$true;server_name='cloudflare-dns.com';reality=@{enabled=$true;handshake=@{server='1.1.1.1';server_port=443};private_key=$priv;short_id=@('aabbccdd')}}})
            outbounds=@(@{type='direct';tag='direct'})
            route=@{rules=@(
                @{ip_cidr=@('1.1.1.1/32');port=53;network='tcp';action='route';outbound='direct';override_address=$dns},
                @{ip_cidr=@('1.1.1.1/32');port=443;network='tcp';action='route';outbound='direct'},
                @{ip_cidr=@('198.18.11.7/32');port=18443;network='tcp';action='route';outbound='direct';override_address='1.1.1.1';override_port=443},
                @{action='reject'}
            )}
        }
        if($public){$cfg.route.rules[0].Remove('override_address')}
        $info=[Diagnostics.ProcessStartInfo]::new()
        $info.FileName=$engine;$info.WorkingDirectory=$root;$info.Arguments='run -c stdin'
        $info.UseShellExecute=$false;$info.RedirectStandardInput=$true;$info.RedirectStandardError=$true
        $extPeer=[Diagnostics.Process]::Start($info)
        $errTask=$extPeer.StandardError.ReadToEndAsync()
        $bytes=[Text.Encoding]::UTF8.GetBytes(($cfg|ConvertTo-Json -Compress -Depth 14))
        $extPeer.StandardInput.BaseStream.Write($bytes,0,$bytes.Length)
        $extPeer.StandardInput.BaseStream.Close()
        [Array]::Clear($bytes,0,$bytes.Length)
        $cfg=$null;$priv=$null;$pair=$null
        Start-Sleep 2
        if($extPeer.HasExited){
            foreach($reason in 'decode','invalid character','unknown field','bind','handshake','listen','tls','unmarshal','permission','routing'){
                if($errTask.Result -match $reason){Write-Output "OBSERVED isolated server error class $reason"}
            }
            throw 'Ephemeral server failed'
        }
        New-NetFirewallRule -DisplayName 'Private VLESS witness' -Group $tag -Direction Inbound -Action Allow -Protocol TCP -Program $engine -LocalAddress 10.243.18.1 -RemoteAddress 10.243.18.2 -LocalPort 18992|Out-Null
        Invoke-Command -Session $session -ArgumentList $pub,$uuid -ScriptBlock {
            param($pub,$uuid)
            $ErrorActionPreference='Stop'
            $blob=ConvertTo-SecureString ($pub+' '+$uuid) -AsPlainText -Force
            $blob|ConvertFrom-SecureString|Set-Content -Encoding ASCII -LiteralPath C:\STPower\test-peer.dpapi
        }
        Write-Output 'PASS isolated external VLESS Reality peer running outside the Windows 11 host'
    }

    # Launch the test harness in the actual interactive user session, not
    # a PowerShell Direct process. Service control and recovery stay out-of-band.
    $taskBody=@'
$ErrorActionPreference='Stop'
$env:GITHUB_ACTIONS='true'
$env:RUNNER_ENVIRONMENT='github-hosted'
$env:RUNNER_TEMP='C:\STPower'
$env:GUEST_RELEASE='11'
$env:PSModulePath="$env:ProgramFiles\WindowsPowerShell\Modules;$env:SystemRoot\System32\WindowsPowerShell\v1.0\Modules"
$ProgressPreference='SilentlyContinue'
Set-Location C:\STPower
$log='C:\STPower\interactive-safe.log'
$code=1
try{
    if([Diagnostics.Process]::GetCurrentProcess().SessionId -le 0){throw 'BLOCKED task started in noninteractive session'}
    Set-Content -LiteralPath $log -Value ('OBSERVED network harness executing in interactive Windows 11 session '+[Diagnostics.Process]::GetCurrentProcess().SessionId) -Encoding UTF8
    & .\inner-reboot.ps1 *>&1|ForEach-Object {
        $line="$_"
        if($line -match '^(PASS|FAIL|BLOCKED|OBSERVED|EVIDENCE|DETAIL|TOTAL|CONTROL|WPF startup|Service diagnostic:|Windows guest build)'){
            Add-Content -LiteralPath $log -Value $line -Encoding UTF8
        }
    }
    $code=0
}catch{
    Add-Content -LiteralPath $log -Value ("OBSERVED nested harness stopped: "+$_.Exception.GetType().Name+" source="+[IO.Path]::GetFileName($_.InvocationInfo.ScriptName)+" line="+$_.InvocationInfo.ScriptLineNumber) -Encoding UTF8
    if($_.Exception.Message -match '^STCHECK-[A-Z-]+$'){Add-Content -LiteralPath $log -Value ("FAIL "+$_.Exception.Message) -Encoding UTF8}
    $message=$_.Exception.Message
    if($message -in 'No fresh verified UI connection','No connected guest positive control','Host baseline not restored','Guest online before Connect','No initial relay','Transfer or DNS failed','Nested host could not arm','Nested host could not disarm','Host internet remained available','DNS while off','Internet without VPN','Host changed'){
        Add-Content -LiteralPath $log -Value ("FAIL "+$message) -Encoding UTF8
    }
}finally{
    Set-Content -LiteralPath 'C:\STPower\interactive-result.tmp' -Value $code -Encoding ASCII
    Move-Item 'C:\STPower\interactive-result.tmp' 'C:\STPower\interactive-result.txt' -Force
}
'@
    Invoke-Command -Session $session -ArgumentList $expected,$taskBody -ScriptBlock {
        param($digest,$body)
        $ErrorActionPreference='Stop'
        if((Get-FileHash C:\STPower\dot-setup\SecureTunnel-Windows-x64-DEVELOPMENT-Setup.exe).Hash -ne $digest){throw 'Installer hash mismatch'}
        $user="$env:COMPUTERNAME\agent"
        $tok=$null;$err=$null
        $null=[Management.Automation.Language.Parser]::ParseInput($body,[ref]$tok,[ref]$err)
        if($err.Count){throw 'Interactive wrapper parser error'}
        Set-Content -LiteralPath C:\STPower\run-interactive.ps1 -Value $body -Encoding UTF8
        $principal=New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest
        $action=New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument '-NoProfile -ExecutionPolicy Bypass -File C:\STPower\run-interactive.ps1'
        $settings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 95)
        Register-ScheduledTask -TaskName 'STDotNestedNetwork' -Action $action -Principal $principal -Settings $settings|Out-Null
        Start-ScheduledTask -TaskName 'STDotNestedNetwork'
    }
    # Use short, read-only PS Direct calls. Do not race the interactive
    # log writer. Only consume its log after the atomic terminal marker.
    $limit=(Get-Date).AddMinutes(95)
    $first=(Get-Date)
    $finished=$false
    $lastState=''
    $tries=0
    try {
        while((Get-Date) -lt $limit){
            try {
                if($session.State -ne 'Opened'){
                    if($session){Remove-PSSession $session -ErrorAction SilentlyContinue}
                    Open-Guest
                }
                $row=Invoke-Command -Session $session -ErrorAction Stop -ScriptBlock {
                    $ErrorActionPreference='Stop'
                    $task=Get-ScheduledTask -TaskName 'STDotNestedNetwork'
                    $path='C:\STPower\interactive-result.txt'
                    $result='waiting'
                    if(Test-Path -LiteralPath $path){$result=[IO.File]::ReadAllText($path).Trim()}
                    [pscustomobject]@{Phase=[string]$task.State;Verdict=$result}
                }
                $tries=0
            }catch{
                $tries++
                Write-Output ("OBSERVED lab polling exception "+$_.Exception.GetType().Name)
                if($tries -gt 3){throw}
                Start-Sleep -Seconds 5
                continue
            }
            if($row.Phase -ne $lastState){
                $lastState=$row.Phase
                Write-Output ("OBSERVED scheduled test state="+$lastState)
            }
            if($row.Verdict -ne 'waiting'){
                $lines=@(Invoke-Command -Session $session -ScriptBlock {
                    [IO.File]::ReadAllLines('C:\STPower\interactive-safe.log')
                })
                foreach($line in $lines){
                    if($line -match '^(PASS|FAIL|BLOCKED|OBSERVED|EVIDENCE|DETAIL|TOTAL|CONTROL|WPF startup|Service diagnostic:|Windows guest build)'){Write-Output $line}
                }
                if($row.Verdict -cne '0'){throw 'Nested interactive harness exited with failure code'}
                if($lines -notcontains 'PASS verified reconnect and final fail-closed checks'){throw 'No complete connected guest positive control'}
                Write-Output 'PASS explicit interactive success and terminal marker'
                $finished=$true
                break
            }
            if($lastState -ne 'Running' -and ((Get-Date)-$first).TotalSeconds -gt 120){
                throw 'No terminal result from interactive task'
            }
            Start-Sleep 10
        }
        if(!$finished){throw 'Nested interactive harness did not finish in time'}
    }catch{
        Write-Output ("OBSERVED terminal status readback stopped at line "+$_.InvocationInfo.ScriptLineNumber+" class="+$_.Exception.GetType().Name)
        throw
    }finally{
        $capture=Join-Path $work 'nested-private.pcapng'
        try {
            $monitor=Invoke-Command -Session $session -ScriptBlock {
                if(Test-Path C:\STPower\capture-token.txt){(Get-Content C:\STPower\capture-token.txt -Raw).Trim()}
            }
            if($monitor -match '^[0-9a-f]{8}$'){
                Copy-Item -FromSession $session -Path C:\STPower\uplink.pcapng -Destination $capture
                & python -B scripts/rc5-witness.py $capture $monitor
                $dnsCode=$LASTEXITCODE
                $ipCode=0
                if($env:ST_LAB_MODE -eq 'independent'){
                    $ports=Invoke-Command -Session $session -ScriptBlock {
                        (Get-Content C:\STPower\host-ports.txt) -join ','
                    }
                    if($ports -notmatch '^401[0-4][0-9](,401[0-4][0-9])+$'){throw 'BLOCKED host control identity'}
                    & python -B scripts/check-private-path.py $capture $ports
                    $ipCode=$LASTEXITCODE
                }
                if($dnsCode -eq 1 -or $ipCode -eq 1){throw 'FAIL plaintext or unexpected direct traffic on Windows 11 uplink'}
                if($dnsCode -or $ipCode){throw 'BLOCKED packet capture lacked controls'}
            }else{throw 'BLOCKED no completed capture'}
        }finally{
            Remove-Item -LiteralPath $capture -Force -ErrorAction SilentlyContinue
        }
    }
} finally {
    $profileRaw=$null; $profileRawCopy=$null; $profileReduced=$null; $chosen=$null
    Remove-Item Env:DOT_RC2_REAL_PROFILE -ErrorAction SilentlyContinue
    Get-NetFirewallRule -DisplayName $block -ErrorAction SilentlyContinue|Remove-NetFirewallRule
    if($ui -and !$ui.HasExited){$ui.Kill();$ui.WaitForExit()}
    if($credRoot){Remove-Item -LiteralPath (Join-Path $credRoot 'profiles.dpapi') -Force -ErrorAction SilentlyContinue}
    if($native -and !$native.HasExited){$native.Kill()}
    if($dnsPeer -and !$dnsPeer.HasExited){$dnsPeer.Kill()}
    if($udpJob){Stop-Job $udpJob;Remove-Job $udpJob}
    Get-NetFirewallRule -Group $tag -ErrorAction SilentlyContinue|Remove-NetFirewallRule
    if(Test-Path $root){Remove-Item "$root\GuestWindow.*" -Force -ErrorAction SilentlyContinue}
    if($extPeer -and !$extPeer.HasExited){$extPeer.Kill()}
    if($peer -and !$peer.HasExited){$peer.Kill()}
    if($echoJob){Stop-Job $echoJob;Remove-Job $echoJob}
    if($logPeer -and (Test-Path $logPeer)){Write-Output ("Peer observed connections: "+@(Select-String -Path $logPeer -Pattern 'inbound connection').Count)}
    if($listener -is [Net.Sockets.TcpListener]){$listener.Stop()}
    $guestPassword=$null
    if($session){Remove-PSSession $session -ErrorAction SilentlyContinue}
    $v=Get-VM -Name $agent -ErrorAction SilentlyContinue
    if($v -and $v.Notes -eq 'SecureTunnel AgentVM v1'){
        $ownedFolder=Join-Path (Get-VMHost).VirtualMachinePath $agent
        if($v.State -ne 'Off'){Stop-VM -VM $v -TurnOff -Force}
        Remove-VM -VM $v -Force
        if((Test-Path -LiteralPath $ownedFolder) -and !((Get-Item -LiteralPath $ownedFolder).Attributes -band [IO.FileAttributes]::ReparsePoint)){
            Remove-Item -LiteralPath $ownedFolder -Recurse -Force
        }
    }
    if($ownedNat){Remove-NetNat -Name $natName -Confirm:$false}
    if($sw){Remove-VMSwitch -Name $natName -Force}
    if((Get-VMSwitch -Name $agentSwitch -ErrorAction SilentlyContinue).Notes -eq 'SecureTunnel isolated LAN v1'){
        & $windowsPS -NoProfile -Command ('& ''{0}'' -Action Remove -SwitchName ''{1}'' -Confirm:$false' -f $netScript,$agentSwitch)
    }
    if(Test-Path (Join-Path $root 'unins000.exe')){
        $null=Start-Process (Join-Path $root 'unins000.exe') -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART') -Wait -PassThru
    }
    if($changedVmPath){Set-VMHost -VirtualMachinePath $originalVmPath}
    if(Test-Path -LiteralPath $work){Remove-Item -LiteralPath $work -Recurse -Force}
    Write-Output 'PASS disposed test resources and temporary setup files'
}
