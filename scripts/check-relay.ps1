$ErrorActionPreference='Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Disposable hosted runner required' }
# Start with the actual installer and shipped unattended VM creation script.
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
    $limit=(Get-Date).AddMinutes(4)
    do{
        try{
            $script:session=New-PSSession -VMName $agent -Credential $cred -ErrorAction Stop
            return
        } catch { Start-Sleep -Seconds 5 }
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

    & $windowsPS -NoProfile -Command ('& ''{0}'' -Action Setup -SwitchName AgentLAN -Confirm:$false' -f $netScript)
    if($LASTEXITCODE){throw 'Setup failed'}
    . (Join-Path $PSScriptRoot 'start-fixture.ps1')
    $failed=@();$used=@()
    foreach($kind in 'ss','WireGuard','AmneziaWG','Reality'){
        Write-Output "START $kind"
        $native=$null;$gateway=$null
        try{
                if($kind -eq 'ss'){
                    $profile=@{type='shadowsocks';server='10.77.0.1';server_port=18991;method='aes-256-gcm';password=$key}|ConvertTo-Json -Compress
                }elseif($kind -eq 'Reality'){
                    $profile="vless://$uuid@10.77.0.1:18992?encryption=none&security=reality&sni=cloudflare-dns.com&fp=chrome&pbk=$pub&sid=aabbccdd"
                }else{
                    $native=Start-Tool $fixture $kind $work
                    $lines=@()
                    while($line=$native.StandardOutput.ReadLine()){$lines+=$line}
                    if($native.HasExited -or !$lines.Count){throw 'Peer startup failed'}
                    $profile=$lines -join [Environment]::NewLine
                }

            $helper="$root\SecureTunnel.Profiles.exe"
            $add=Start-Tool $helper 'import' $root
            $bytes=[Text.Encoding]::UTF8.GetBytes($profile)
            $add.StandardInput.BaseStream.Write($bytes,0,$bytes.Length)
            $add.StandardInput.BaseStream.Close()
            $result=$add.StandardOutput.ReadToEnd()|ConvertFrom-Json
            if($result.added -ne 1){throw 'Failed import'}
            $id=($result.profiles|Where-Object {$_.id -notin $used}|Select-Object -First 1).id
            if(!$id){throw 'Bad ID'}
            $used+=@($id)
            $gateway=Start-Tool $helper "vm-gateway $id" $root
            $line=$gateway.StandardOutput.ReadLineAsync()
            if(!$line.Wait(75000) -or $line.Result -notmatch '^[a-f0-9]{64} [0-9.]+$'){
                if($gateway.HasExited){Write-Output ("Worker exit code "+$gateway.ExitCode)}
                throw 'No handshake'
            }
            Write-Output "PASS $kind TLS transfer via installed gateway"
        }catch{
            Write-Output "FAIL $kind at $($_.InvocationInfo.ScriptLineNumber)"
            $failed+=$kind
        }finally{
            if($gateway -and !$gateway.HasExited){$gateway.StandardInput.BaseStream.Close();if(!$gateway.WaitForExit(5000)){$gateway.Kill()}}
            if($native -and !$native.HasExited){$native.Kill();$native.WaitForExit()}
        }
    }
    if($failed.Count){throw 'Failed TLS transfer'}
}finally{
    if($peer -and !$peer.HasExited){$peer.Kill()}
    if(Test-Path (Join-Path $root 'unins000.exe')){
        $null=Start-Process (Join-Path $root 'unins000.exe') -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART') -Wait -PassThru
    }
    if(Test-Path -LiteralPath $work){Remove-Item -LiteralPath $work -Recurse -Force}
}
