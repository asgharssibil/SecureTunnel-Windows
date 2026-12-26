# Test exact installed GUI backend/SCM using synthetic profiles only. No user VPN secrets and no public tunnels.
$ErrorActionPreference='Stop'
if($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted'){throw 'Disposable hosted runner required'}
$Root=Join-Path $env:ProgramFiles 'SecureTunnel Development'
$setup=(Resolve-Path .\dot-setup\SecureTunnel-Windows-x64-DEVELOPMENT-Setup.exe).Path
if((Get-FileHash $setup -Algorithm SHA256).Hash -ne (Get-Content ($setup+'.sha256') -Raw).Trim()){throw 'Original build checksum mismatch'}
$base=Join-Path $env:RUNNER_TEMP ('st-native-ui-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $base | Out-Null
$exe=Join-Path $Root 'SecureTunnel.Profiles.exe'
function Call-Control([string]$Op,[string]$Id=''){
    $pipe=[IO.Pipes.NamedPipeClientStream]::new('.','SecureTunnel.Windows.Control.v1',[IO.Pipes.PipeDirection]::InOut,[IO.Pipes.PipeOptions]::Asynchronous,[Security.Principal.TokenImpersonationLevel]::Identification)
    try{
        $pipe.Connect(5000)
        $body=@{version=1;operation=$Op}
        if ($Id) { $body.profileId=$Id }
        $bytes=[Text.Encoding]::UTF8.GetBytes(($body|ConvertTo-Json -Compress)+[char]10)
        $pipe.Write($bytes,0,$bytes.Length)
        $reader=[IO.StreamReader]::new($pipe,[Text.Encoding]::UTF8)
        $job=$reader.ReadLineAsync()
        if (!$job.Wait(5000)) {throw 'Control timeout'}
        return ($job.Result|ConvertFrom-Json)
    }finally{$pipe.Dispose()}
}
function Wait-State([string]$State){
    $limit=(Get-Date).AddSeconds(65)
    do{
        Start-Sleep -Milliseconds 400
        $result=Call-Control status
        if (!$result.busy -and $result.state -eq $State) {return $result}
        if (!$result.busy -and $result.errorCode) {throw "Transition to $State failed, $($result.state) $($result.errorCode)"}
    }while ((Get-Date) -lt $limit)
    throw "Timeout waiting for $State, last state $($result.state) $($result.errorCode)"
}

function Run-Helper([string]$op,[string]$inputData='', [string]$id=''){
 $info=[Diagnostics.ProcessStartInfo]::new($exe)
 $info.UseShellExecute=$false;$info.CreateNoWindow=$true
 $info.RedirectStandardInput=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
 $info.StandardInputEncoding=[Text.UTF8Encoding]::new($false)
 $info.Environment['LOCALAPPDATA']=$base
 $info.ArgumentList.Add($op)
 if($id){$info.ArgumentList.Add($id)}
 $p=[Diagnostics.Process]::Start($info)
 try{
  $outTask=$p.StandardOutput.ReadToEndAsync();$errTask=$p.StandardError.ReadToEndAsync()
  if($inputData){$p.StandardInput.Write($inputData)}
  $p.StandardInput.Close()
  if(!$p.WaitForExit(35000)){$p.Kill($true);throw 'UI helper timeout'}
  $null=$errTask.GetAwaiter().GetResult()
  if($p.ExitCode -ne 0){throw 'UI helper failed'}
  return ($outTask.GetAwaiter().GetResult()|ConvertFrom-Json)
 }finally{$p.Dispose()}
}
function Add-Profile([string]$raw,[string]$protocol){
 $r=Run-Helper 'import' $raw
 if($r.error -or $r.added -ne 1){throw "UI import failed for $protocol"}
 $p=@($r.profiles|Where-Object protocol -eq $protocol)
 if($p.Count -ne 1){throw "Unexpected UI profile list for $protocol"}
 Write-Host "PASS GUI profile helper imported $protocol"
 return $p[0].id
}
function Wire-Fixture([string]$protocol,[int]$suffix){
 $a=[Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32));$b=[Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
 $extra=if($protocol -eq 'AmneziaWG'){"Jc = 3`nJmin = 50`nJmax = 100`n"}else{''}
 return "[Interface]`nPrivateKey = $a`nAddress = 198.18.$suffix.1/32`n${extra}[Peer]`nPublicKey = $b`nAllowedIPs = 198.18.$suffix.2/32`nEndpoint = 192.0.2.1:51820`n"
}
function Expect-Provision([string]$id,[bool]$accepted,[string]$label){
 $r=Run-Helper 'provision' '' $id
 if(([bool]$r.error) -eq $accepted){throw "Unexpected GUI provisioning result for $label"}
 Write-Host ("PASS GUI provisioning {0}: {1}" -f $label,$(if($accepted){'accepted'}else{'rejected as currently unsupported'}))
}
$p=Start-Process $setup -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/SP-','/TASKS=native') -Wait -PassThru
if($p.ExitCode -ne 0){throw 'Original installer failed'}
try{
 $r=Call-Control status
 if(!$r.routePreview -or $r.state -ne 'Disconnected'){throw 'Native service not available'}
 Write-Host 'PASS original installed application control service reachable'
 $uid=[guid]::NewGuid()
 $pbk=[Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)).TrimEnd('=').Replace('+','-').Replace('/','_')
 $json=@{outbounds=@(@{type='vless';tag='synthetic';server='192.0.2.1';server_port=443;uuid=$uid.ToString();flow='xtls-rprx-vision';tls=@{enabled=$true;server_name='example.test';utls=@{enabled=$true;fingerprint='chrome'};reality=@{enabled=$true;public_key=$pbk;short_id='01234567'}}})}|ConvertTo-Json -Depth 10 -Compress
 $jid=Add-Profile $json 'sing-box JSON'
 Expect-Provision $jid $false 'Hiddify-shaped raw JSON'
 $null=Run-Helper 'delete' '' $jid
 $hostLink="vless://$uid@vpn.example.test:443?security=reality&type=tcp&encryption=none&flow=xtls-rprx-vision&sni=example.test&fp=chrome&pbk=$pbk&sid=01234567"
 $hid=Add-Profile $hostLink 'vless'
 Expect-Provision $hid $false 'hostname VLESS/REALITY'
 $null=Run-Helper 'delete' '' $hid
 $numeric=$hostLink.Replace('vpn.example.test','192.0.2.1')
 $nid=Add-Profile $numeric 'vless'
 Expect-Provision $nid $true 'numeric VLESS/REALITY (provision only; no external peer)'
 $null=Run-Helper 'delete' '' $nid
 $awgId=Add-Profile (Wire-Fixture 'AmneziaWG' 2) 'AmneziaWG'
 Expect-Provision $awgId $true 'AmneziaWG fixture'
 if(!(Call-Control connect $awgId).busy){throw 'GUI backend AWG Connect not accepted'}
 $r=Wait-State Connected
 if($r.engine -ne 'AmneziaWG'){throw 'Unexpected engine'}
 Write-Host 'PASS GUI backend Connect activated AmneziaWG synthetic /32 route; not real external tunnel'
 if(!(Call-Control disconnect).busy){throw 'AWG Disconnect was rejected'}
 $null=Wait-State Disconnected
 $wgId=Add-Profile (Wire-Fixture WireGuard 1) 'WireGuard'
 $wgExe=Join-Path $env:ProgramFiles 'WireGuard\wireguard.exe'
 if(!(Test-Path $wgExe)){
  Expect-Provision $wgId $false 'WireGuard without separate official client'
  $msi=Join-Path $Root 'wireguard-amd64-1.1.1.msi'
  if(!(Test-Path $msi)){throw 'Bundled official WireGuard MSI not found'}
  $sig=Get-AuthenticodeSignature $msi
  if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'WireGuard'){throw 'WireGuard package publisher unverified'}
  $m=Start-Process msiexec.exe -ArgumentList @('/i',('"'+$msi+'"'),'/qn','/norestart','DO_NOT_LAUNCH=1') -Wait -PassThru
  if($m.ExitCode -ne 0){throw "WireGuard prerequisite install failed ($($m.ExitCode))"}
  Write-Host 'PASS separate signed WireGuard prerequisite installed'
 }else{Write-Host 'WireGuard prerequisite already present on runner'}
 Expect-Provision $wgId $true 'WireGuard fixture with official client'
 if(!(Call-Control connect $wgId).busy){throw 'GUI backend WG Connect not accepted'}
 $r=Wait-State Connected
 if($r.engine -ne 'WireGuard'){throw 'Unexpected engine'}
 Write-Host 'PASS GUI backend Connect activated WireGuard synthetic /32 route; not real external tunnel'
 if(!(Call-Control disconnect).busy){throw 'WG Disconnect was rejected'}
 $null=Wait-State Disconnected
 Write-Host 'RESULT installed GUI backend import/provision limitations and WG/AWG synthetic routes verified'
}finally{
 try{if((Call-Control status).state -ne 'Disconnected'){$null=Call-Control disconnect; $null=Wait-State Disconnected}}catch{}
 $p=Start-Process (Join-Path $Root 'unins000.exe') -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART') -Wait -PassThru
 if($p.ExitCode -ne 0){throw 'Original uninstall failed'}
 Remove-Item -LiteralPath $base -Recurse -Force
 Write-Host 'PASS installed app removed and temporary test profile vault deleted'
}
