param([ValidateSet('Setup','Probe','Cleanup')][string]$Mode='Probe')
$ErrorActionPreference='Stop'
if($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted'){throw 'Disposable hosted runner only'}
$root=Join-Path $env:ProgramFiles 'SecureTunnel Development'
$windowsPS="$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$envPath=$env:PSModulePath
$netScript=Join-Path $root 'tools\vm-isolation\Manage-AgentNetwork.ps1'
$switch="DotVlessDiag"
if($Mode -eq 'Setup'){
    $setup=(Resolve-Path .\dot-setup\SecureTunnel-Windows-x64-DEVELOPMENT-Setup.exe).Path
    $expected=(Get-Content ($setup+'.sha256') -Raw).Trim()
    if((Get-FileHash $setup -Algorithm SHA256).Hash -ne $expected){throw 'RC1 checksum mismatch'}
    $p=Start-Process $setup -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/SP-','/TASKS=native') -Wait -PassThru
    if($p.ExitCode -ne 0){throw 'RC1 native setup failed'}
    & $windowsPS -NoProfile -Command "& '$netScript' -Action Setup -SwitchName '$switch' -Confirm:`$false"
    if($LASTEXITCODE -ne 0){throw 'Isolated switch setup failed'}
    return
}
if($Mode -eq 'Cleanup'){
    if((Get-VMSwitch -Name $switch -ErrorAction SilentlyContinue).Notes -eq 'SecureTunnel isolated LAN v1'){
        & $windowsPS -NoProfile -Command "& '$netScript' -Action Remove -SwitchName '$switch' -Confirm:`$false"
    }
    if(Test-Path (Join-Path $root 'unins000.exe')){
        $null=Start-Process (Join-Path $root 'unins000.exe') -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART') -Wait -PassThru
    }
    return
}
# The test credential below is synthetic, generated here, no live server or personal data.
$bytes=New-Object byte[] 32
$rng=[Security.Cryptography.RandomNumberGenerator]::Create()
try{$rng.GetBytes($bytes)}finally{$rng.Dispose()}
$pk=[Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+','-').Replace('/','_')
$uuid=[guid]::NewGuid().ToString()
$out=@{type='vless';tag='vpn-only';server='192.0.2.1';server_port=443;uuid=$uuid;flow='xtls-rprx-vision';packet_encoding='xudp';tls=@{enabled=$true;server_name='example.com';utls=@{enabled=$true;fingerprint='chrome'};reality=@{enabled=$true;public_key=$pk;short_id='0123456789abcdef'}}}
$doc=@{log=@{disabled=$true};inbounds=@(@{type='mixed';tag='agent-in';listen='10.77.0.1';listen_port=7890});outbounds=@($out);route=@{final='vpn-only'}}
$cfg=$doc|ConvertTo-Json -Depth 12 -Compress
$exe=Join-Path $root 'sing-box.exe'
Write-Output ("PS={0} edition={1}; listener before test={2}; host interface present={3}" -f $PSVersionTable.PSVersion,$PSVersionTable.PSEdition,[bool](Get-NetTCPConnection -LocalPort 7890 -State Listen -ErrorAction SilentlyContinue),[bool](Get-NetIPAddress -IPAddress 10.77.0.1 -ErrorAction SilentlyContinue))
& $exe version
function Probe([string]$name,[string]$cmd,[bool]$raw,[string]$data,[string]$path){
    $info=New-Object Diagnostics.ProcessStartInfo
    $info.FileName=$exe
    $info.Arguments=if($path){$cmd+' -c "'+$path+'"'}else{$cmd+' -c stdin'}
    $info.UseShellExecute=$false
    $info.CreateNoWindow=$true
    $info.RedirectStandardInput=(!$path)
    $info.RedirectStandardOutput=$true
    $info.RedirectStandardError=$true
    $p=[Diagnostics.Process]::Start($info)
    $stdout=$p.StandardOutput.ReadToEndAsync()
    $stderr=$p.StandardError.ReadToEndAsync()
    try{
        if(!$path){
            Write-Output ("{0} stdin encoding: {1} preamble bytes {2}" -f $name,$p.StandardInput.Encoding.WebName,$p.StandardInput.Encoding.GetPreamble().Length)
            if($raw){$b=[Text.Encoding]::UTF8.GetBytes($data);$p.StandardInput.BaseStream.Write($b,0,$b.Length);$p.StandardInput.BaseStream.Flush();$p.StandardInput.BaseStream.Close()}
            else{$p.StandardInput.Write($data);$p.StandardInput.Close()}
        }
        if($cmd -eq 'check'){
            $null=$p.WaitForExit(10000)
            if(!$p.HasExited){throw 'Check did not exit'}
            Write-Output "$name check exit=$($p.ExitCode)"
        }else{
            Start-Sleep -Seconds 3
            if($p.HasExited){Write-Output "$name run exited=$($p.ExitCode)"}
            else{Write-Output "$name run is alive; listener=$([bool](Get-NetTCPConnection -LocalPort 7890 -State Listen -ErrorAction SilentlyContinue))";$p.Kill();$null=$p.WaitForExit(10000)}
        }
        if($stderr.IsCompleted -and $stderr.Result){Write-Output ("$name stderr: "+$stderr.Result.Trim())}
        if($stdout.IsCompleted -and $stdout.Result){Write-Output ("$name stdout: "+$stdout.Result.Trim())}
    }catch{Write-Output "$name diagnostic exception: $($_.Exception.Message)"}finally{if(!$p.HasExited){$p.Kill();$null=$p.WaitForExit(10000)};$p.Dispose()}
    Start-Sleep -Milliseconds 250
}
Probe 'legacy-check' 'check' $false $cfg ''
Probe 'raw-check' 'check' $true $cfg ''
# First test exact disabled-log config as in live run, then display errors with synthetic config.
Probe 'legacy-run-disabled' 'run' $false $cfg ''
$doc.log=@{level='error'}
$visible=$doc|ConvertTo-Json -Depth 12 -Compress
Probe 'legacy-run-diagnostic' 'run' $false $visible ''
Probe 'raw-run-diagnostic' 'run' $true $visible ''
$path=Join-Path $env:RUNNER_TEMP 'dot-synthetic-only.json'
try{[IO.File]::WriteAllText($path,$visible,(New-Object System.Text.UTF8Encoding($false)));Probe 'file-run-diagnostic' 'run' $false '' $path}finally{Remove-Item $path -Force -ErrorAction SilentlyContinue}
# Windows PowerShell inherited a UTF-8 BOM. Confirm in-memory remediation instead of storing a real config.
$originalInputEncoding=[Console]::InputEncoding
try {
    [Console]::InputEncoding=New-Object System.Text.UTF8Encoding($false)
    Write-Output ("No-BOM input requested; effective Console preamble bytes {0}" -f [Console]::InputEncoding.GetPreamble().Length)
    Probe 'no-bom-console-check' 'check' $false $cfg ''
    Probe 'no-bom-console-run' 'run' $false $cfg ''
} finally {[Console]::InputEncoding=$originalInputEncoding}
Write-Output 'Synthetic diagnostic finished; no external VPN connection attempted.'
